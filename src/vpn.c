#include "vpn.h"
#include "charm.h"
#include "os.h"

#include <pthread.h>
#include <usrsctp.h>

#define FRAME_HEADER_LEN (2 + TAG_LEN)

static const int POLLFD_TUN = 0, POLLFD_WAKE = 1, POLLFD_COUNT = 2;

typedef struct Context_ {
    const char     *wanted_if_name;
    const char     *local_tun_ip;
    const char     *remote_tun_ip;
    const char     *local_tun_ip6;
    const char     *remote_tun_ip6;
    const char     *server_ip_or_name;
    const char     *server_port;
    const char     *ext_if_name;
    const char     *wanted_ext_gw_ip;
    char            client_ip[NI_MAXHOST];
    char            ext_gw_ip[64];
    char            server_ip[64];
    char            if_name[IFNAMSIZ];
    int             is_server;
    int             tun_fd;
    int             firewall_rules_set;
    int             wake_fd[2];
    struct socket  *sock;
    unsigned char   tx_buf[FRAME_HEADER_LEN + MAX_PACKET_LEN];
    unsigned char   rx_buf[FRAME_HEADER_LEN + MAX_PACKET_LEN];
    size_t          tx_off;
    size_t          tx_len;
    size_t          rx_pos;
    struct pollfd   fds[2];
    pthread_mutex_t lock;
    pthread_cond_t  cond;
    int             kx_done;
    int             kx_ok;
    int             authenticated;
    int             client_closed;
    int             client_error;
    sctp_assoc_t    client_assoc_id;
    uint32_t        uc_kx_st[12];
    uint32_t        uc_kx_st_current[12];
    uint32_t        uc_st[2][12];
} Context;

static Context *active_context;

volatile sig_atomic_t exit_signal_received;

static void signal_handler(int sig)
{
    signal(sig, SIG_DFL);
    exit_signal_received = 1;
}

static void wake_main(Context *context)
{
    unsigned char byte = 1;
    ssize_t       ret;

    if (context->wake_fd[1] == -1) {
        return;
    }
    ret = write(context->wake_fd[1], &byte, sizeof byte);
    (void) ret;
}

static void drain_wake(Context *context)
{
    unsigned char buf[64];

    while (read(context->wake_fd[0], buf, sizeof buf) > 0)
        ;
}

static socklen_t sockstore_len(const union sctp_sockstore *addr)
{
    switch (addr->sa.sa_family) {
    case AF_INET:
        return (socklen_t) sizeof addr->sin;
    case AF_INET6:
        return (socklen_t) sizeof addr->sin6;
    default:
        return (socklen_t) sizeof addr->sa;
    }
}

static int sockstore_to_ip(char ip[NI_MAXHOST], const union sctp_sockstore *addr)
{
    return getnameinfo((const struct sockaddr *) (const void *) &addr->sa, sockstore_len(addr), ip,
                       NI_MAXHOST, NULL, 0, NI_NUMERICHOST | NI_NUMERICSERV);
}

static ssize_t sctp_send_msg(Context *context, const void *buf, size_t len, sctp_assoc_t assoc_id)
{
    if (context->sock == NULL) {
        errno = ENOTCONN;
        return (ssize_t) -1;
    }
    if (context->is_server) {
        struct sctp_sndinfo sndinfo;

        memset(&sndinfo, 0, sizeof sndinfo);
        sndinfo.snd_assoc_id = assoc_id;
        return usrsctp_sendv(context->sock, buf, len, NULL, 0, &sndinfo, (socklen_t) sizeof sndinfo,
                             SCTP_SENDV_SNDINFO, 0);
    }
    return usrsctp_sendv(context->sock, buf, len, NULL, 0, NULL, 0, SCTP_SENDV_NOINFO, 0);
}

static ssize_t sctp_send_all(Context *context, const void *buf, size_t len, sctp_assoc_t assoc_id,
                             int timeout)
{
    /*
     * SCTP is message-oriented: usrsctp_sendv() queues the whole message or
     * fails with EWOULDBLOCK, so a message is never split across calls.
     */
    for (;;) {
        ssize_t writenb = sctp_send_msg(context, buf, len, assoc_id);
        if (writenb == (ssize_t) len) {
            return writenb;
        }
        if (writenb >= 0) {
            errno = EIO;
            return -1;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (timeout <= 0) {
                return -1;
            }
            (void) poll(NULL, 0, 1);
            timeout--;
            continue;
        }
        return -1;
    }
}

static int try_tx_drain_locked(Context *context)
{
    ssize_t writenb;
    size_t  remaining;

    if (context->tx_len == 0 || context->sock == NULL || !context->authenticated) {
        return 0;
    }
    remaining = context->tx_len - context->tx_off;
    writenb   = sctp_send_msg(context, context->tx_buf + context->tx_off, remaining,
                              context->client_assoc_id);
    if (writenb < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return -1;
    }
    if (writenb != (ssize_t) remaining) {
        return -1;
    }
    context->tx_off = 0;
    context->tx_len = 0;

    return 0;
}

static int try_tx_drain(Context *context)
{
    int ret;

    pthread_mutex_lock(&context->lock);
    ret = try_tx_drain_locked(context);
    pthread_mutex_unlock(&context->lock);

    return ret;
}

static void session_error(Context *context, int closed, const char *message)
{
    if (message != NULL) {
        fprintf(stderr, "%s\n", message);
    }
    context->authenticated = 0;
    if (closed) {
        context->client_closed = 1;
    } else {
        context->client_error = 1;
    }
    pthread_cond_broadcast(&context->cond);
    wake_main(context);
}

static int server_key_exchange(Context *context, const unsigned char *pkt1,
                               const union sctp_sockstore *addr, sctp_assoc_t assoc_id)
{
    uint32_t st[12];
    uint8_t  pkt2[32 + 32];
    uint8_t  h[32];
    uint8_t  k[32];
    uint8_t  iv[16] = { 0 };
    char     client_ip[NI_MAXHOST];
    uint64_t ts, now;

    if (sockstore_to_ip(client_ip, addr) != 0) {
        return -1;
    }
    if (context->authenticated && context->client_ip[0] != 0 &&
        assoc_id != context->client_assoc_id && strcmp(context->client_ip, client_ip) != 0) {
        fprintf(stderr, "Ignoring: a session from [%s] is already active\n", context->client_ip);
        return -1;
    }
    memcpy(st, context->uc_kx_st, sizeof st);
    uc_hash(st, h, pkt1, 32 + 8);
    if (memcmp(h, pkt1 + 32 + 8, 32) != 0) {
        return -1;
    }
    memcpy(&ts, pkt1 + 32, 8);
    ts  = endian_swap64(ts);
    now = time(NULL);
    if ((ts > now && ts - now > TS_TOLERANCE) || (now > ts && now - ts > TS_TOLERANCE)) {
        fprintf(stderr,
                "Clock difference is too large: %" PRIu64 " (client) vs %" PRIu64 " (server)\n", ts,
                now);
        return -1;
    }
    uc_randombytes_buf(pkt2, 32);
    uc_hash(st, pkt2 + 32, pkt2, 32);
    if (sctp_send_all(context, pkt2, sizeof pkt2, assoc_id, 100) != (ssize_t) sizeof pkt2) {
        return -1;
    }
    uc_hash(st, k, NULL, 0);
    iv[0] = 1;
    uc_state_init(context->uc_st[0], k, iv);
    iv[0] ^= 1;
    uc_state_init(context->uc_st[1], k, iv);

    context->client_assoc_id = assoc_id;
    snprintf(context->client_ip, sizeof context->client_ip, "%s", client_ip);
    context->authenticated = 1;
    context->client_closed = 0;
    context->client_error  = 0;
    context->rx_pos        = 0;
    context->tx_off        = 0;
    context->tx_len        = 0;

    return 0;
}

static int client_key_exchange_finish(Context *context, const unsigned char *pkt2)
{
    uint32_t st[12];
    uint8_t  h[32];
    uint8_t  k[32];
    uint8_t  iv[16] = { 0 };

    memcpy(st, context->uc_kx_st_current, sizeof st);
    uc_hash(st, h, pkt2, 32);
    if (memcmp(h, pkt2 + 32, 32) != 0) {
        return -1;
    }
    uc_hash(st, k, NULL, 0);
    iv[0] = 0;
    uc_state_init(context->uc_st[0], k, iv);
    iv[0] ^= 1;
    uc_state_init(context->uc_st[1], k, iv);

    return 0;
}

static void process_incoming_stream(Context *context, const unsigned char *data, size_t datalen)
{
    if (datalen > sizeof context->rx_buf - context->rx_pos) {
        session_error(context, 0, "Corrupted stream");
        return;
    }
    memcpy(context->rx_buf + context->rx_pos, data, datalen);
    context->rx_pos += datalen;
    while (context->rx_pos >= FRAME_HEADER_LEN) {
        uint16_t binlen;
        size_t   len, len_with_header;

        memcpy(&binlen, context->rx_buf, 2);
        len = (size_t) endian_swap16(binlen);
        if (len > MAX_PACKET_LEN) {
            session_error(context, 0, "Corrupted stream");
            return;
        }
        len_with_header = FRAME_HEADER_LEN + len;
        if (context->rx_pos < len_with_header) {
            break;
        }
        if (uc_decrypt(context->uc_st[1], context->rx_buf + FRAME_HEADER_LEN, len,
                       context->rx_buf + 2, TAG_LEN) != 0) {
            session_error(context, 0, "Corrupted stream");
            return;
        }
        if (tun_write(context->tun_fd, context->rx_buf + FRAME_HEADER_LEN, len) != (ssize_t) len) {
            perror("tun_write");
        }
        if (context->rx_pos > len_with_header) {
            memmove(context->rx_buf, context->rx_buf + len_with_header,
                    context->rx_pos - len_with_header);
        }
        context->rx_pos -= len_with_header;
    }
}

/*
 * The association id in an SCTP_ASSOC_CHANGE notification is the only way to
 * tell which association went away. The data == NULL callback carries no id,
 * and an abrupt failure (timeout/ABORT) only produces a notification.
 */
static void handle_assoc_change(Context *context, const struct sctp_assoc_change *sac)
{
    int lost;

    switch (sac->sac_state) {
    case SCTP_COMM_UP:
        return;
    case SCTP_SHUTDOWN_COMP:
    case SCTP_COMM_LOST:
    case SCTP_RESTART:
    case SCTP_CANT_STR_ASSOC:
        break;
    default:
        return;
    }
    lost = sac->sac_state != SCTP_SHUTDOWN_COMP;
    if (context->is_server) {
        if (context->client_assoc_id != 0 && sac->sac_assoc_id == context->client_assoc_id) {
            context->authenticated   = 0;
            context->client_assoc_id = 0;
            context->client_error    = lost;
            context->client_closed   = !lost;
            context->rx_pos          = 0;
            pthread_cond_broadcast(&context->cond);
            wake_main(context);
        }
        return;
    }
    context->authenticated = 0;
    context->client_error  = lost;
    context->client_closed = !lost;
    context->rx_pos        = 0;
    pthread_cond_broadcast(&context->cond);
    wake_main(context);
}

static void handle_notification(Context *context, const void *data, size_t datalen)
{
    const union sctp_notification *notification = (const union sctp_notification *) data;

    if (datalen < sizeof notification->sn_header) {
        return;
    }
    if (notification->sn_header.sn_type == SCTP_ASSOC_CHANGE &&
        datalen >= sizeof(struct sctp_assoc_change)) {
        handle_assoc_change(context, &notification->sn_assoc_change);
    }
}

/*
 * libusrsctp delivers data from its own thread. The server uses a one-to-many
 * (SOCK_SEQPACKET) socket, so this single callback handles every association;
 * the client uses a one-to-one (SOCK_STREAM) socket.
 */
static int sctp_receive_cb(struct socket *sock, union sctp_sockstore addr, void *data,
                           size_t datalen, struct sctp_rcvinfo rcv, int flags, void *ulp_info)
{
    Context *context = ulp_info != NULL ? (Context *) ulp_info : active_context;

    if (context == NULL) {
        free(data);
        return 1;
    }
    if (data == NULL) {
        /*
         * Only graceful shutdowns reach this path, and they do not identify
         * the association. The server relies on notifications instead.
         */
        if (!context->is_server) {
            pthread_mutex_lock(&context->lock);
            if (sock == context->sock) {
                context->authenticated = 0;
                context->client_closed = 1;
                context->rx_pos        = 0;
                pthread_cond_broadcast(&context->cond);
                wake_main(context);
            }
            pthread_mutex_unlock(&context->lock);
        }
        return 1;
    }
    pthread_mutex_lock(&context->lock);
    if (sock != context->sock) {
        pthread_mutex_unlock(&context->lock);
        free(data);
        return 1;
    }
    if (flags & MSG_NOTIFICATION) {
        handle_notification(context, data, datalen);
    } else if (context->is_server) {
        if (!context->authenticated || rcv.rcv_assoc_id != context->client_assoc_id) {
            if (datalen == 32 + 8 + 32) {
                (void) server_key_exchange(context, (const unsigned char *) data, &addr,
                                           rcv.rcv_assoc_id);
            }
        } else {
            process_incoming_stream(context, (const unsigned char *) data, datalen);
        }
    } else {
        if (!context->authenticated) {
            if (datalen == 32 + 32 &&
                client_key_exchange_finish(context, (const unsigned char *) data) == 0) {
                context->authenticated = 1;
                context->rx_pos        = 0;
                context->kx_done       = 1;
                context->kx_ok         = 1;
                pthread_cond_broadcast(&context->cond);
            } else {
                context->kx_done      = 1;
                context->kx_ok        = 0;
                context->client_error = 1;
                pthread_cond_broadcast(&context->cond);
                wake_main(context);
            }
        } else {
            process_incoming_stream(context, (const unsigned char *) data, datalen);
        }
    }
    pthread_mutex_unlock(&context->lock);
    free(data);

    return 1;
}

static int firewall_rules(Context *context, int set, int silent)
{
    const char        *substs[][2] = { { "$LOCAL_TUN_IP6", context->local_tun_ip6 },
                                       { "$REMOTE_TUN_IP6", context->remote_tun_ip6 },
                                       { "$LOCAL_TUN_IP", context->local_tun_ip },
                                       { "$REMOTE_TUN_IP", context->remote_tun_ip },
                                       { "$EXT_IP", context->server_ip },
                                       { "$EXT_PORT", context->server_port },
                                       { "$EXT_IF_NAME", context->ext_if_name },
                                       { "$EXT_GW_IP", context->ext_gw_ip },
                                       { "$IF_NAME", context->if_name },
                                       { NULL, NULL } };
    const char *const *cmds;
    size_t             i;

    if (context->firewall_rules_set == set) {
        return 0;
    }
    if ((cmds = (set ? firewall_rules_cmds(context->is_server).set
                     : firewall_rules_cmds(context->is_server).unset)) == NULL) {
        fprintf(stderr,
                "Routing commands for that operating system have not been "
                "added yet.\n");
        return 0;
    }
    for (i = 0; cmds[i] != NULL; i++) {
        if (shell_cmd(substs, cmds[i], silent) != 0) {
            fprintf(stderr, "Unable to run [%s]: [%s]\n", cmds[i], strerror(errno));
            return -1;
        }
    }
#ifdef __linux__
    if (!context->is_server) {
        const char *extra_cmd = strchr(context->server_ip, ':') != NULL
                                    ? (set ? "ip -6 rule add to $EXT_IP table main pref 100"
                                           : "ip -6 rule delete to $EXT_IP table main pref 100")
                                    : (set ? "ip rule add to $EXT_IP table main pref 100"
                                           : "ip rule delete to $EXT_IP table main pref 100");
        if (shell_cmd(substs, extra_cmd, silent) != 0) {
            fprintf(stderr, "Unable to run [%s]: [%s]\n", extra_cmd, strerror(errno));
            return -1;
        }
    }
#endif
    context->firewall_rules_set = set;
    return 0;
}

static int sctp_enable_events(struct socket *sock)
{
    struct sctp_event event;

    memset(&event, 0, sizeof event);
    event.se_assoc_id = SCTP_ALL_ASSOC;
    event.se_type     = SCTP_ASSOC_CHANGE;
    event.se_on       = 1;
    return usrsctp_setsockopt(sock, IPPROTO_SCTP, SCTP_EVENT, &event, (socklen_t) sizeof event);
}

static struct socket *sctp_client(Context *context, const char *address, const char *port)
{
    struct addrinfo hints, *res;
    struct socket  *sock;
    int             eai;
    int             err;
    int             on = 1;

    printf("Connecting to %s:%s...\n", address, port);
    memset(&hints, 0, sizeof hints);
    hints.ai_flags    = 0;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_addr     = NULL;
    if ((eai = getaddrinfo(address, port, &hints, &res)) != 0 ||
        (res->ai_family != AF_INET && res->ai_family != AF_INET6)) {
        fprintf(stderr, "Unable to create the client socket: [%s]\n", gai_strerror(eai));
        errno = EINVAL;
        return NULL;
    }
    if ((sock = usrsctp_socket(res->ai_family, SOCK_STREAM, IPPROTO_SCTP, sctp_receive_cb, NULL, 0,
                               context)) == NULL) {
        freeaddrinfo(res);
        return NULL;
    }
    (void) usrsctp_setsockopt(sock, IPPROTO_SCTP, SCTP_NODELAY, &on, (socklen_t) sizeof on);
    if (sctp_enable_events(sock) != 0) {
        fprintf(stderr, "Unable to subscribe to SCTP events: [%s]\n", strerror(errno));
        err = errno;
        (void) usrsctp_close(sock);
        freeaddrinfo(res);
        errno = err;
        return NULL;
    }
    if (usrsctp_connect(sock, (struct sockaddr *) res->ai_addr, (socklen_t) res->ai_addrlen) != 0) {
        freeaddrinfo(res);
        err = errno;
        (void) usrsctp_close(sock);
        errno = err;
        return NULL;
    }
    freeaddrinfo(res);

    return sock;
}

static struct socket *sctp_listener(Context *context, const char *address, const char *port)
{
    struct addrinfo hints, *res;
    struct socket  *sock;
    int             eai, err;
    int             on = 1;

    memset(&hints, 0, sizeof hints);
    hints.ai_flags    = AI_PASSIVE;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_addr     = NULL;
#if defined(__OpenBSD__) || defined(__DragonFly__)
    if (address == NULL) {
        hints.ai_family = AF_INET;
    }
#endif
    if ((eai = getaddrinfo(address, port, &hints, &res)) != 0 ||
        (res->ai_family != AF_INET && res->ai_family != AF_INET6)) {
        fprintf(stderr, "Unable to create the listening socket: [%s]\n", gai_strerror(eai));
        errno = EINVAL;
        return NULL;
    }
    if ((sock = usrsctp_socket(res->ai_family, SOCK_SEQPACKET, IPPROTO_SCTP, sctp_receive_cb, NULL,
                               0, context)) == NULL) {
        freeaddrinfo(res);
        return NULL;
    }
    (void) usrsctp_setsockopt(sock, IPPROTO_SCTP, SCTP_NODELAY, &on, (socklen_t) sizeof on);
    (void) usrsctp_setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &on, (socklen_t) sizeof on);
    if (sctp_enable_events(sock) != 0) {
        fprintf(stderr, "Unable to subscribe to SCTP events: [%s]\n", strerror(errno));
        err = errno;
        (void) usrsctp_close(sock);
        freeaddrinfo(res);
        errno = err;
        return NULL;
    }
#ifdef SCTP_I_WANT_MAPPED_V4_ADDR
    if (res->ai_family == AF_INET6) {
        (void) usrsctp_setsockopt(sock, IPPROTO_SCTP, SCTP_I_WANT_MAPPED_V4_ADDR, &on,
                                  (socklen_t) sizeof on);
    }
#endif
    printf("Listening to %s:%s\n", address == NULL ? "*" : address, port);
    if (usrsctp_bind(sock, (struct sockaddr *) res->ai_addr, (socklen_t) res->ai_addrlen) != 0 ||
        usrsctp_listen(sock, 1) != 0) {
        err = errno;
        (void) usrsctp_close(sock);
        freeaddrinfo(res);
        errno = err;
        return NULL;
    }
    freeaddrinfo(res);

    return sock;
}

static void reset_session(Context *context)
{
    pthread_mutex_lock(&context->lock);
    context->authenticated   = 0;
    context->kx_done         = 0;
    context->kx_ok           = 0;
    context->client_closed   = 0;
    context->client_error    = 0;
    context->client_assoc_id = 0;
    context->client_ip[0]    = 0;
    context->rx_pos          = 0;
    memcpy(context->uc_kx_st_current, context->uc_kx_st, sizeof context->uc_kx_st_current);
    memset(context->uc_st, 0, sizeof context->uc_st);
    pthread_mutex_unlock(&context->lock);
    context->tx_off = 0;
    context->tx_len = 0;
}

static void client_disconnect(Context *context)
{
    struct socket *sock;

    pthread_mutex_lock(&context->lock);
    sock          = context->sock;
    context->sock = NULL;
    pthread_mutex_unlock(&context->lock);
    if (sock != NULL) {
        usrsctp_close(sock);
    }
    reset_session(context);
}

static int client_key_exchange(Context *context)
{
    uint32_t        st[12];
    uint8_t         pkt1[32 + 8 + 32];
    uint64_t        now;
    int             ok;
    struct timespec deadline;

    memcpy(st, context->uc_kx_st, sizeof st);
    uc_randombytes_buf(pkt1, 32);
    now = endian_swap64(time(NULL));
    memcpy(pkt1 + 32, &now, 8);
    uc_hash(st, pkt1 + 32 + 8, pkt1, 32 + 8);
    /*
     * uc_hash() advances the state. The server hashes pkt1 before creating
     * pkt2, so the client must keep that advanced state to verify pkt2 and
     * derive the same session keys.
     */
    pthread_mutex_lock(&context->lock);
    memcpy(context->uc_kx_st_current, st, sizeof st);
    pthread_mutex_unlock(&context->lock);
    if (sctp_send_all(context, pkt1, sizeof pkt1, 0, KX_TIMEOUT) != (ssize_t) sizeof pkt1) {
        return -1;
    }
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += KX_TIMEOUT / 1000;
    deadline.tv_nsec += (long) (KX_TIMEOUT % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&context->lock);
    while (!context->kx_done && !context->client_closed && !context->client_error) {
        if (pthread_cond_timedwait(&context->cond, &context->lock, &deadline) == ETIMEDOUT) {
            break;
        }
    }
    ok = context->kx_done && context->kx_ok && context->authenticated && !context->client_closed &&
         !context->client_error;
    pthread_mutex_unlock(&context->lock);

    return ok ? 0 : -1;
}

static int client_connect(Context *context)
{
    const char    *ext_gw_ip = NULL;
    struct socket *sock;

    context->rx_pos = 0;
#ifndef NO_DEFAULT_ROUTES
    if (context->wanted_ext_gw_ip == NULL && (ext_gw_ip = get_default_gw_ip()) != NULL &&
        strcmp(ext_gw_ip, context->ext_gw_ip) != 0) {
        printf("Gateway changed from [%s] to [%s]\n", context->ext_gw_ip, ext_gw_ip);
        firewall_rules(context, 0, 0);
        snprintf(context->ext_gw_ip, sizeof context->ext_gw_ip, "%s", ext_gw_ip);
        firewall_rules(context, 1, 0);
    }
#endif
    reset_session(context);
    if ((sock = sctp_client(context, context->server_ip, context->server_port)) == NULL) {
        perror("Client connection failed");
        return -1;
    }
    pthread_mutex_lock(&context->lock);
    context->sock = sock;
    pthread_mutex_unlock(&context->lock);
    if (client_key_exchange(context) != 0) {
        fprintf(stderr, "Authentication failed\n");
        client_disconnect(context);
        sleep(1);
        return -1;
    }
    firewall_rules(context, 1, 0);
    puts("Connected");

    return 0;
}

static int client_reconnect(Context *context)
{
    unsigned int i;

    if (context->is_server) {
        reset_session(context);
        return 0;
    }
    client_disconnect(context);
    for (i = 0; exit_signal_received == 0 && i < RECONNECT_ATTEMPTS; i++) {
        puts("Trying to reconnect");
        sleep(i > 3 ? 3 : i);
        if (client_connect(context) == 0) {
            return 0;
        }
    }
    return -1;
}

static int event_loop(Context *context)
{
    struct pollfd *const fds = context->fds;
    ssize_t              len;
    int                  found_fds;
    int                  timeout;
    int                  closed, error, send_error = 0;

    if (exit_signal_received != 0) {
        return -2;
    }
    fds[POLLFD_TUN].events = (context->tx_len == 0) ? POLLIN : 0;
    timeout                = (context->tx_len != 0) ? 20 : 1500;
    if ((found_fds = poll(fds, POLLFD_COUNT, timeout)) == -1) {
        return errno == EINTR ? 0 : -1;
    }
    (void) found_fds;
    if (fds[POLLFD_WAKE].revents & POLLIN) {
        drain_wake(context);
    }
    pthread_mutex_lock(&context->lock);
    closed                 = context->client_closed;
    error                  = context->client_error;
    context->client_closed = 0;
    context->client_error  = 0;
    pthread_mutex_unlock(&context->lock);
    if (closed || error) {
        if (error) {
            fputs("SCTP session lost\n", stderr);
        } else {
            puts("Client disconnected");
        }
        return client_reconnect(context);
    }
    if ((fds[POLLFD_TUN].revents & POLLERR) || (fds[POLLFD_TUN].revents & POLLHUP)) {
        puts("HUP (tun)");
        return -1;
    }
    if (fds[POLLFD_TUN].revents & POLLIN) {
        len = tun_read(context->tun_fd, context->tx_buf + FRAME_HEADER_LEN,
                       sizeof context->tx_buf - FRAME_HEADER_LEN);
        if (len <= 0) {
            perror("tun_read");
            return -1;
        }
        pthread_mutex_lock(&context->lock);
        if (context->sock != NULL && context->authenticated) {
            unsigned char tag_full[16];
            uint16_t      binlen = endian_swap16((uint16_t) len);

            memcpy(context->tx_buf, &binlen, 2);
            uc_encrypt(context->uc_st[0], context->tx_buf + FRAME_HEADER_LEN, (size_t) len,
                       tag_full);
            memcpy(context->tx_buf + 2, tag_full, TAG_LEN);
            context->tx_off = 0;
            context->tx_len = FRAME_HEADER_LEN + (size_t) len;
            if (try_tx_drain_locked(context) != 0) {
                send_error = 1;
            }
        }
        pthread_mutex_unlock(&context->lock);
        if (send_error) {
            perror("Unable to write data to the SCTP socket");
            return client_reconnect(context);
        }
    }
    if (context->tx_len != 0) {
        if (try_tx_drain(context) != 0) {
            perror("Unable to write data to the SCTP socket");
            return client_reconnect(context);
        }
    }

    return 0;
}

static int doit(Context *context)
{
    context->sock = NULL;
    context->fds[POLLFD_TUN] =
        (struct pollfd) { .fd = context->tun_fd, .events = POLLIN, .revents = 0 };
    context->fds[POLLFD_WAKE] =
        (struct pollfd) { .fd = context->wake_fd[0], .events = POLLIN, .revents = 0 };
    if (context->is_server) {
        if ((context->sock = sctp_listener(context, context->server_ip_or_name,
                                           context->server_port)) == NULL) {
            perror("Unable to set up an SCTP server");
            return -1;
        }
    }
    if (!context->is_server && client_reconnect(context) != 0) {
        fprintf(stderr, "Unable to connect to server: [%s]\n", strerror(errno));
        return -1;
    }
    while (event_loop(context) == 0)
        ;
    if (context->sock != NULL) {
        usrsctp_close(context->sock);
        context->sock = NULL;
    }
    return 0;
}

static int load_key_file(Context *context, const char *file)
{
    unsigned char key[32];
    int           fd;

    if ((fd = open(file, O_RDONLY)) == -1) {
        return -1;
    }
    if (safe_read(fd, key, sizeof key, -1) != sizeof key) {
        (void) close(fd);
        return -1;
    }
    uc_state_init(context->uc_kx_st, key, (const unsigned char *) "VPN Key Exchange");
    uc_memzero(key, sizeof key);

    return close(fd);
}

__attribute__((noreturn)) static void usage(void)
{
    puts("DSVPN " VERSION_STRING
         " usage:\n"
         "\n"
         "dsvpn\t\"server\"\n\t<key file>\n\t<vpn server ip or name>|\"auto\"\n\t<vpn "
         "server port>|\"auto\"\n\t<tun interface>|\"auto\"\n\t<local tun "
         "ip>|\"auto\"\n\t<remote tun ip>|\"auto\"\n\t<external ip>|\"auto\""
         "\n\n"
         "dsvpn\t\"client\"\n\t<key file>\n\t<vpn server ip or name>\n\t<vpn server "
         "port>|\"auto\"\n\t<tun interface>|\"auto\"\n\t<local tun "
         "ip>|\"auto\"\n\t<remote tun ip>|\"auto\"\n\t<gateway ip>|\"auto\"\n\n"
         "Example:\n\n[server]\n\tdd if=/dev/urandom of=vpn.key count=1 bs=32\t# create key\n"
         "\tbase64 < vpn.key\t\t# copy key as a string\n\tsudo ./dsvpn server vpn.key\t# listen on "
         "443\n\n[client]\n\techo ohKD...W4= | base64 --decode > vpn.key\t# paste key\n"
         "\tsudo ./dsvpn client vpn.key 34.216.127.34\n");
    exit(254);
}

static void get_tun6_addresses(Context *context)
{
    static char local_tun_ip6[40], remote_tun_ip6[40];

    snprintf(local_tun_ip6, sizeof local_tun_ip6, "64:ff9b::%s", context->local_tun_ip);
    snprintf(remote_tun_ip6, sizeof remote_tun_ip6, "64:ff9b::%s", context->remote_tun_ip);
    context->local_tun_ip6  = local_tun_ip6;
    context->remote_tun_ip6 = remote_tun_ip6;
}

static int resolve_ip(char *ip, size_t sizeof_ip, const char *ip_or_name)
{
    struct addrinfo hints, *res = NULL;
    int             eai;

    memset(&hints, 0, sizeof hints);
    hints.ai_flags    = 0;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_addr     = NULL;
    if ((eai = getaddrinfo(ip_or_name, NULL, &hints, &res)) != 0 ||
        (res->ai_family != AF_INET && res->ai_family != AF_INET6) ||
        (eai = getnameinfo(res->ai_addr, res->ai_addrlen, ip, (socklen_t) sizeof_ip, NULL, 0,
                           NI_NUMERICHOST | NI_NUMERICSERV)) != 0) {
        fprintf(stderr, "Unable to resolve [%s]: [%s]\n", ip_or_name, gai_strerror(eai));
        if (res != NULL) {
            freeaddrinfo(res);
        }
        return -1;
    }
    freeaddrinfo(res);
    return 0;
}

int main(int argc, char *argv[])
{
    Context     context;
    const char *ext_gw_ip;
    int         ret;
    int         i;

    if (argc < 3) {
        usage();
    }
    memset(&context, 0, sizeof context);
    context.tun_fd     = -1;
    context.wake_fd[0] = -1;
    context.wake_fd[1] = -1;
    pthread_mutex_init(&context.lock, NULL);
    pthread_cond_init(&context.cond, NULL);
    if (pipe(context.wake_fd) != 0) {
        perror("pipe");
        return 1;
    }
    (void) fcntl(context.wake_fd[0], F_SETFL, fcntl(context.wake_fd[0], F_GETFL, 0) | O_NONBLOCK);
    (void) fcntl(context.wake_fd[1], F_SETFL, fcntl(context.wake_fd[1], F_GETFL, 0) | O_NONBLOCK);
    context.is_server = strcmp(argv[1], "server") == 0;
    if (load_key_file(&context, argv[2]) != 0) {
        fprintf(stderr, "Unable to load the key file [%s]\n", argv[2]);
        return 1;
    }
    context.server_ip_or_name = (argc <= 3 || strcmp(argv[3], "auto") == 0) ? NULL : argv[3];
    if (context.server_ip_or_name == NULL && !context.is_server) {
        usage();
    }
    context.server_port      = (argc <= 4 || strcmp(argv[4], "auto") == 0) ? DEFAULT_PORT : argv[4];
    context.wanted_if_name   = (argc <= 5 || strcmp(argv[5], "auto") == 0) ? NULL : argv[5];
    context.local_tun_ip     = (argc <= 6 || strcmp(argv[6], "auto") == 0)
                                   ? (context.is_server ? DEFAULT_SERVER_IP : DEFAULT_CLIENT_IP)
                                   : argv[6];
    context.remote_tun_ip    = (argc <= 7 || strcmp(argv[7], "auto") == 0)
                                   ? (context.is_server ? DEFAULT_CLIENT_IP : DEFAULT_SERVER_IP)
                                   : argv[7];
    context.wanted_ext_gw_ip = (argc <= 8 || strcmp(argv[8], "auto") == 0) ? NULL : argv[8];
    ext_gw_ip = context.wanted_ext_gw_ip ? context.wanted_ext_gw_ip : get_default_gw_ip();
    snprintf(context.ext_gw_ip, sizeof context.ext_gw_ip, "%s", ext_gw_ip == NULL ? "" : ext_gw_ip);
    if (ext_gw_ip == NULL && !context.is_server) {
        fprintf(stderr, "Unable to automatically determine the gateway IP\n");
        return 1;
    }
    if ((context.ext_if_name = get_default_ext_if_name()) == NULL && context.is_server) {
        fprintf(stderr, "Unable to automatically determine the external interface\n");
        return 1;
    }
    get_tun6_addresses(&context);
    context.tun_fd = tun_create(context.if_name, context.wanted_if_name);
    if (context.tun_fd == -1) {
        perror("tun device creation");
        return 1;
    }
    printf("Interface: [%s]\n", context.if_name);
    if (tun_set_mtu(context.if_name, DEFAULT_MTU) != 0) {
        perror("mtu");
    }
    active_context = &context;
    usrsctp_init(0, NULL, NULL);
#ifdef __OpenBSD__
    pledge("stdio proc exec dns inet dns pf error", NULL);
#endif
    context.firewall_rules_set = -1;
    if (context.server_ip_or_name != NULL &&
        resolve_ip(context.server_ip, sizeof context.server_ip, context.server_ip_or_name) != 0) {
        firewall_rules(&context, 0, 1);
        return 1;
    }
    if (context.is_server) {
        if (firewall_rules(&context, 1, 0) != 0) {
            return -1;
        }
#ifdef __OpenBSD__
        printf("\nAdd the following rule to /etc/pf.conf:\npass out from %s nat-to egress\n\n",
               context.remote_tun_ip);
#endif
    } else {
        firewall_rules(&context, 0, 1);
    }
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGPIPE, SIG_IGN);
    ret = doit(&context);
    firewall_rules(&context, 0, 0);
    for (i = 0; i < 500; i++) {
        if (usrsctp_finish() == 0) {
            break;
        }
        (void) poll(NULL, 0, 10);
    }
    if (usrsctp_finish() != 0) {
        /* The stack is still running; do not tear down state under it. */
        _exit(ret != 0 ? 1 : 0);
    }
    close(context.wake_fd[0]);
    close(context.wake_fd[1]);
    pthread_cond_destroy(&context.cond);
    pthread_mutex_destroy(&context.lock);
    if (ret != 0) {
        return -1;
    }
    puts("Done.");

    return 0;
}
