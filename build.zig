const std = @import("std");

/// The SCTP stack, chosen at compile time. Mirrors SCTP_BACKEND in the Makefile.
const SctpBackend = enum { kernel, usrsctp };

pub fn build(b: *std.Build) !void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSmall });

    const is_linux = target.result.os.tag == .linux;
    const default_backend: SctpBackend = if (is_linux) .kernel else .usrsctp;
    const backend = b.option(SctpBackend, "sctp-backend", "SCTP stack to use") orelse default_backend;
    if (backend == .kernel and !is_linux) {
        std.debug.panic("-Dsctp-backend=kernel requires a Linux target", .{});
    }

    const root_module = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .strip = true,
    });
    root_module.addIncludePath(b.path("include"));
    root_module.addCMacro("_GNU_SOURCE", "1");
    if (backend == .kernel) {
        root_module.addCMacro("USE_KERNEL_SCTP", "1");
    } else {
        root_module.linkSystemLibrary("usrsctp", .{});
    }
    const source_files = &.{ "src/charm.c", "src/os.c", "src/vpn.c" };
    root_module.addCSourceFiles(.{ .files = source_files });

    const dsvpn = b.addExecutable(.{
        .name = "dsvpn",
        .root_module = root_module,
    });
    b.installArtifact(dsvpn);

    const run_cmd = b.addRunArtifact(dsvpn);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run the app");
    run_step.dependOn(&run_cmd.step);
}
