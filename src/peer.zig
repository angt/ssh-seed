const std = @import("std");
const os = @import("builtin").os.tag;
const Io = std.Io;
const posix = std.posix;
const Pid = posix.pid_t;

pub fn check(io: Io) !void {
    switch (os) {
        .linux => {
            // SO_PEERCRED and /proc must use the same PID namespace.
            var buf: [16]u8 = undefined;
            const n = try Io.Dir.readLinkAbsolute(io, "/proc/self", &buf);
            if (try std.fmt.parseInt(Pid, buf[0..n], 10) != posix.system.getpid())
                return error.WrongPidNamespace;
        },
        .macos => {},
        else => return error.UnsupportedPlatform,
    }
}

pub fn allowed(io: Io, fd: posix.fd_t, child: Pid) bool {
    const pid = peerPid(fd) orelse return false;
    if (!inTree(io, pid, child, posix.system.getpid())) return false;
    return os != .linux or stillAlive(fd);
}

// On Linux 6.5+ the peer pidfd identifies the original connector even
// if it exited and the kernel recycled its PID during the walk.
fn stillAlive(fd: posix.fd_t) bool {
    const linux = std.os.linux;
    const SO_PEERPIDFD = if (@import("builtin").cpu.arch.isSparc()) 0x56 else 77;
    var pidfd: posix.fd_t = undefined;
    var len: posix.socklen_t = @sizeOf(posix.fd_t);
    switch (linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, SO_PEERPIDFD, std.mem.asBytes(&pidfd), &len))) {
        .SUCCESS => {},
        .NOPROTOOPT => return true,
        else => return false,
    }
    if (len != @sizeOf(posix.fd_t)) return false;
    defer _ = linux.close(pidfd);
    var fds = [_]linux.pollfd{.{ .fd = pidfd, .events = linux.POLL.IN }};
    return linux.poll(&fds, 1, 0) == 0;
}

fn inTree(io: Io, peer: Pid, child: Pid, agent: Pid) bool {
    var pid = peer;
    // Bound the work per connection, even if the tree changes under us.
    for (0..256) |_| {
        if (pid <= 1 or pid == agent) return false;
        const ppid = parent(io, pid) orelse return false;
        if (pid == child) return ppid == agent;
        pid = ppid;
    }
    return false;
}

fn peerPid(fd: posix.fd_t) ?Pid {
    switch (os) {
        .linux => {
            const linux = std.os.linux;
            var cred: extern struct { pid: Pid, uid: posix.uid_t, gid: posix.gid_t } = undefined;
            var len: posix.socklen_t = @sizeOf(@TypeOf(cred));
            if (linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, std.mem.asBytes(&cred), &len) != 0)
                return null;
            if (len != @sizeOf(@TypeOf(cred)) or cred.uid != linux.geteuid()) return null;
            return cred.pid;
        },
        .macos => {
            var uid: posix.uid_t = undefined;
            var gid: posix.gid_t = undefined;
            if (getpeereid(fd, &uid, &gid) != 0 or uid != std.c.geteuid()) return null;
            var pid: Pid = undefined;
            var len: posix.socklen_t = @sizeOf(Pid);
            const SOL_LOCAL = 0;
            const LOCAL_PEERPID = 2;
            if (std.c.getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) != 0 or len != @sizeOf(Pid)) return null;
            return pid;
        },
        else => return null,
    }
}

fn parent(io: Io, pid: Pid) ?Pid {
    switch (os) {
        .linux => {
            var path: [32]u8 = undefined;
            const name = std.fmt.bufPrint(&path, "/proc/{d}/stat", .{pid}) catch return null;
            var buf: [1024]u8 = undefined;
            const stat = Io.Dir.cwd().readFile(io, name, &buf) catch return null;
            return statParent(stat);
        },
        .macos => {
            const PROC_PIDT_SHORTBSDINFO = 13; // struct proc_bsdshortinfo
            var info: extern struct { pid: Pid, ppid: Pid, rest: [56]u8 } = undefined;
            const size = @sizeOf(@TypeOf(info));
            if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, size) != size or info.pid != pid) return null;
            return info.ppid;
        },
        else => return null,
    }
}

extern "c" fn getpeereid(fd: c_int, uid: *posix.uid_t, gid: *posix.gid_t) c_int;
extern "c" fn proc_pidinfo(pid: Pid, flavor: c_int, arg: u64, buf: *anyopaque, size: c_int) c_int;

fn statParent(stat: []const u8) ?Pid {
    // The process name can itself contain spaces, newlines and ')'.
    _, const tail = std.mem.cutLast(u8, stat, ") ") orelse return null;
    const state, const fields = std.mem.cutScalar(u8, tail, ' ') orelse return null;
    if (state.len != 1) return null;
    const ppid, _ = std.mem.cutScalar(u8, fields, ' ') orelse return null;
    return std.fmt.parseInt(Pid, ppid, 10) catch null;
}

test "stat parent follows the entire process name" {
    const t = std.testing;
    try t.expectEqual(@as(?Pid, 42), statParent("17 (a) S 99 \nb) R 42 17 1"));
    try t.expectEqual(null, statParent("17 (a) S 42"));
    try t.expectEqual(null, statParent("17 (a) S ? 1"));
}

test "only the launched child and its descendants match" {
    if (os != .linux and os != .macos) return error.SkipZigTest;
    const t = std.testing;
    try check(t.io);
    const pid = posix.system.getpid();
    const ppid = posix.getppid();
    var child = try std.process.spawn(t.io, .{ .argv = &.{"/bin/cat"}, .stdin = .pipe });
    defer child.kill(t.io);
    try t.expect(inTree(t.io, pid, pid, ppid));
    try t.expect(inTree(t.io, child.id.?, pid, ppid));
    try t.expect(!inTree(t.io, pid, child.id.?, pid));
    try t.expect(!inTree(t.io, child.id.?, child.id.?, ppid));
    try t.expect(!allowed(t.io, -1, child.id.?));
}

test "Unix socket reports the connecting process" {
    if (os != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    var pair: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, &pair));
    defer for (pair) |fd| {
        _ = linux.close(fd);
    };
    try std.testing.expectEqual(linux.getpid(), peerPid(pair[0]));
    try std.testing.expect(stillAlive(pair[0]));
}
