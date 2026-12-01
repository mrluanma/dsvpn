# ![DSVPN](https://raw.github.com/jedisct1/dsvpn/master/logo.png)

[![GitHub CI status](https://github.com/jedisct1/dsvpn/workflows/CI/badge.svg)](https://github.com/jedisct1/dsvpn/actions)
![CodeQL scan](https://github.com/jedisct1/dsvpn/workflows/CodeQL%20scan/badge.svg)

DSVPN is a Dead Simple VPN, designed to address the most common use case for using a VPN:

```text
[client device] ---- (untrusted/restricted network) ---- [vpn server] ---- [the Internet]
```

Features:

* Runs on SCTP, with the stack chosen at compile time: the Linux kernel SCTP stack (`SCTP_BACKEND=kernel`) or [libusrsctp](https://github.com/sctplab/usrsctp) (`SCTP_BACKEND=usrsctp`). SCTP is message-oriented, supports multiple streams, and avoids TCP-over-TCP meltdown. The network must allow SCTP (IP protocol 132).
* Uses only modern cryptography, with formally verified implementations.
* Small and constant memory footprint in the VPN itself.
* Small and readable code base. The only external dependency is libusrsctp, and only when building the `usrsctp` backend.
* Works out of the box. No lousy documentation to read. No configuration file. No post-configuration. Run a single-line command on the server, a similar one on the client and you're done. No firewall and routing rules to manually mess with.
* Works on Linux, macOS and OpenBSD, as well as DragonFly BSD, FreeBSD and NetBSD in client and point-to-point modes. Adding support for other operating systems is trivial.
* Doesn't leak between reconnects if the network doesn't change. Blocks IPv6 on the client to prevent IPv6 leaks.

## Installation

The SCTP stack is chosen at compile time with `SCTP_BACKEND=kernel` (the Linux kernel stack) or `SCTP_BACKEND=usrsctp` ([libusrsctp](https://github.com/sctplab/usrsctp)). The default is `kernel` on Linux and `usrsctp` everywhere else, since the kernel backend only exists on Linux.

For the `kernel` backend, install the kernel SCTP headers and load the module if it isn't already available:

```sh
sudo apt install libsctp-dev
sudo modprobe sctp
```

For the `usrsctp` backend, install libusrsctp first. On macOS:

```sh
brew install libusrsctp
```

On Debian/Ubuntu:

```sh
sudo apt install libusrsctp-dev
```

Then build DSVPN:

```sh
make
```

To pick the backend explicitly, for example libusrsctp on Linux:

```sh
make SCTP_BACKEND=usrsctp
```

With zig, the equivalent option is `-Dsctp-backend=kernel` or `-Dsctp-backend=usrsctp`.

If libusrsctp is installed in a non-standard location, pass its flags explicitly:

```sh
make USRSCTP_CFLAGS=-I/path/include USRSCTP_LIBS="-L/path/lib -lusrsctp"
```

On Raspberry Pi 3 and 4, use the following command instead to enable NEON optimizations:

```sh
env OPTFLAGS=-mfpu=neon make
```

Alternatively, if you have [zig](https://ziglang.org) installed, it can be used to compile DSVPN:

```sh
zig build -Drelease
```

Note: the Homebrew `dsvpn` formula refers to the original TCP-based version and does not apply to this SCTP build.

## Secret key

DSVPN uses a shared secret. Create it with the following command:

```sh
dd if=/dev/urandom of=vpn.key count=1 bs=32
```

And copy it on the server and the client.

If required, keys can be exported and imported in printable form:

```sh
base64 < vpn.key
echo 'HK940OkWcFqSmZXnCQ1w6jhQMZm0fZoEhQOOpzJ/l3w=' | base64 --decode > vpn.key
```

## Example usage on the server

```sh
sudo ./dsvpn server vpn.key auto 1959
```

Here, I use port `1959`. Everything else is set to the default values. If you want to use the default port (`443`), it doesn't even have to be specified, so the parameters can just be `server vpn.key`

## Example usage on the client

```sh
sudo ./dsvpn client vpn.key 34.216.127.34 1959
```

This is a macOS client, connecting to the VPN server `34.216.127.34` on port `1959`. The port number is optional here as well. And the IP can be replaced by a host name.

## That's it

You are connected. Just hit `Ctrl`-`C` to disconnect.

Evaggelos Balaskas wrote a great blog post walking through the whole procedure: [A Dead Simple VPN](https://balaskas.gr/blog/2019/07/20/a-dead-simple-vpn/).

He also maintains [systemd service files for DSVPN](https://github.com/ebal/scripts/tree/master/dsvpn). Thank you Evaggelos!

## A note on DNS

If you were previously using a DNS resolver only accessible from the local network, it won't be accessible through the VPN. That might be the only thing you may have to change. Use a public resolver, a local resolver, or DNSCrypt.

Or send a pull request implementing the required commands to change and revert the DNS settings, or redirect DNS queries to another resolver, for all supported operating systems.

## Advanced configuration

```text
dsvpn   "server"
        <key file>
        <vpn server ip or name>|"auto"
        <vpn server port>|"auto"
        <tun interface>|"auto"
        <local tun ip>|"auto"
        <remote tun ip>|"auto"
        <external ip>|"auto"

dsvpn   "client"
        <key file>
        <vpn server ip or name>
        <vpn server port>|"auto"
        <tun interface>|"auto"
        <local tun ip>|"auto"
        <remote tun ip>|"auto"
        <gateway ip>|"auto"
```

* `server`|`client`: use `server` on the server, and `client` on clients.
* `<key file>`: path to the file with the secret key (e.g. `vpn.key`).
* `<vpn server ip or name>`: on the client, it should be the IP address or the hostname of the server. On the server, it doesn't matter, so you can just use `auto`.
* `<vpn server port>`: the SCTP port to listen to/connect to for the VPN. Use 443 or anything else. `auto` will use `443`.
* `<tun interface>`: this is the name of the VPN interface. On Linux, you can set it to anything. Or macOS, it has to follow a more boring pattern. If you feel lazy, just use `auto` here.
* `<local tun ip>`: local IP address of the tunnel. Use any private IP address that you don't use here.
* `<remote tun ip>`: remote IP address of the tunnel. See above. The local and remote tunnel IPs must the same on the client and on the server, just reversed. For some reason, I tend to pick `192.168.192.254` for the server, and `192.168.192.1` for the client. These values will be used if you put `auto` for the local and remote tunnel IPs.
* `<external ip>` (server only): the external IP address of the server. Can be left to `"auto"`.
* `<gateway ip>` (client only): the internal router IP address. The first line printed by `netstat -rn` will tell you (`gateway`).

If all the remaining parameters of a command would be `auto`, they don't have to be specified.

## Testing

An end-to-end test runs the server and client in separate Linux network namespaces connected by a veth pair, checks traffic in both directions through the tunnel, and verifies a reconnect. It requires root, `iproute2`, `iputils-ping` and `iptables`, and runs automatically in CI on Linux with both backends:

```sh
make
sudo bash tests/linux-netns.sh
```

To test the `usrsctp` backend instead:

```sh
make SCTP_BACKEND=usrsctp
sudo bash tests/linux-netns.sh
```

## Related projects

* [Twice](https://github.com/jedisct1/twice) is a high-performance UDP-based alternative to DSVPN
* [dsvpn-ios](https://github.com/jedisct1/dsvpn-ios) is an iOS client for DSVPN
* [dsvpn-Android](https://github.com/dongyuwei/dsvpn-Android) is an Android client for DSVPN
* Robert Debock maintains [an Ansible role for DSVPN](https://github.com/robertdebock/ansible-role-dsvpn)
* [OpenMPTCProuter](http://www.openmptcprouter.com/) is an OpenWrt-based router OS that supports DSVPN
* Yecheng Fu maintains a [Docker image for DSVPN](https://github.com/cofyc/dsvpn-docker)

## Why

I wanted a simple VPN that did not suffer from TCP-over-TCP meltdown, and that could use a standards-based transport with multi-stream support.

WireGuard doesn't work over SCTP.

[GloryTun](https://github.com/angt/glorytun) is excellent, but requires post-configuration and the maintained branch uses UDP.

OpenVPN is horribly difficult to set up.

Sshuttle is very nice and I've been using it a lot in the past, but it's not a VPN. It doesn't tunnel non-TCP traffic. It also requires a full Python install, which I'd rather avoid on my router.

Everything else I looked at was either too difficult to use, slow, bloated, didn't work on macOS, didn't work on small devices, was complicated to cross-compile due to dependencies, wasn't maintained, or didn't feel secure.

SCTP provides reliable, message-oriented transport without the head-of-line blocking that TCP imposes across independent streams. DSVPN sends each encrypted packet as an SCTP message, and stops reading from the tunnel interface while the outer SCTP socket is congested so packets queue up at the interface instead of piling up in the outer socket.

## Cryptography

The cryptographic primitives used in DSVPN are available as a standalone project: [Charm](https://github.com/jedisct1/charm).

## Guarantees, support, feature additions

None.

This is what I use, because it solves a problem I had. Extending it to solve different problems is not planned, but feel free to fork it and tailor it to your needs!
