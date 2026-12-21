const std = @import("std");
const agent = @import("agent.zig");
const input = @import("seed.zig");
const Key = @import("key.zig");
const ssh = @import("ssh.zig");
const mem = std.mem;
const has_posix = input.has_posix;

fn usage(io: std.Io) !u8 {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: ssh-seed [-- command [args...]]
        \\       ssh-seed [algo] [-s|-e|-S|-d] [-C comment] [name]...
        \\       ssh-seed [algo] -x [-C comment]
        \\       ssh-seed -D
        \\
        \\With no arguments, start $SHELL with the SSH agent.
        \\Use -- to run a command with the agent instead.
        \\
        \\Read the first 32 bytes from stdin. With empty input, public keys use
        \\the running ssh-seed agent first, then the passphrase prompt.
        \\Give one or more names to derive a key. Their order, spelling and case matter.
        \\
        \\Algorithms:
        \\  mldsa44-ed25519  ML-DSA-44 + Ed25519 hybrid (default)
        \\  mldsa87-p384     ML-DSA-87 + P-384 hybrid
        \\  p384             ECDSA P-384
        \\
        \\Options:
        \\  -s               print the private key instead of the public key
        \\  -e               expose for SSH login and print the public key
        \\  -S               expose for SSH signatures and print the public key
        \\  -d               remove this key from the agent
        \\  -x               print keys for the last host (all unless algo is given)
        \\  -D               remove all exposed keys from the agent
        \\  -C <comment>     attach a comment to the key
        \\  -h, --help       show this help
        \\
    );
    return 0;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;

    if (has_posix) {
        std.posix.setrlimit(.CORE, .{ .cur = 0, .max = 0 }) catch {};
    }

    const argv = try init.minimal.args.toSlice(init.arena.allocator());
    const args = argv[@min(1, argv.len)..];
    if (args.len == 0) {
        if (has_posix) return agent.run(init, &.{});
        if (try std.Io.File.stdin().isTty(io)) return usage(io);
    } else if (mem.eql(u8, args[0], "--")) {
        if (!has_posix) return error.UnsupportedPlatform;
        return agent.run(init, args[1..]);
    }

    var selected: ?ssh.Algo = null;
    var want_private = false;
    var action: agent.Action = .public;
    var comment: []const u8 = "";
    var names: Key.Names = .{};
    var named = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (mem.eql(u8, arg, "-h") or mem.eql(u8, arg, "--help")) return usage(io);
        if (mem.eql(u8, arg, "-C")) {
            i += 1;
            if (i == args.len) return error.MissingComment;
            comment = args[i];
            if (mem.findAny(u8, comment, "\r\n") != null) return error.InvalidComment;
            continue;
        }
        if (action == .last or arg.len == 0) return error.InvalidArgument;
        if (arg[0] == '-') {
            if (arg.len != 2) return error.InvalidArgument;
            if (arg[1] == 's') {
                want_private = true;
                continue;
            }
            if (action != .public) return error.InvalidArgument;
            action = switch (arg[1]) {
                'e' => .expose,
                'S' => .sign,
                'd' => .remove,
                'x' => if (named) return error.InvalidArgument else .last,
                'D' => if (args.len == 1) .clear else return error.InvalidArgument,
                else => return error.InvalidArgument,
            };
        } else if (std.meta.stringToEnum(ssh.Algo, arg)) |algo| {
            selected = algo;
        } else {
            // Never interpret the removed algorithm as a key name.
            if (mem.eql(u8, arg, "rsa4096")) return error.UnsupportedAlgorithm;
            named = true;
            names.add(arg);
        }
    }
    if (!has_posix and action == .clear) return error.UnsupportedPlatform;
    if (action != .public and want_private) return error.InvalidArgument;

    const algo = selected orelse .@"mldsa44-ed25519";
    const hash = names.hash.finalResult();
    const stdout = std.Io.File.stdout();
    var line: [Key.line_size]u8 = undefined;
    var master: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &master);
    const from_stdin = switch (action) {
        .remove, .clear, .last => false,
        else => try input.readStdin(io, &master),
    };
    if (action.registers() and from_stdin) return error.InvalidArgument;
    if (has_posix and !from_stdin and !want_private) {
        var buf: [agent.keys_size]u8 = undefined;
        if (try agent.requestKeys(init, if (action == .last) selected else algo, &hash, action, &buf)) |keys| {
            for (ssh.algorithms) |id| {
                const blob = keys.get(id) orelse continue;
                try stdout.writeStreamingAll(io, try Key.publicLine(id, blob, comment, &line));
            }
            return 0;
        }
    }
    if (action != .public) return error.NoAgent;
    if (!from_stdin) {
        if (try input.readPassphrase(io, &master)) |status| return status;
    }

    var k = Key.derive(&master, &hash);
    defer k.deinit();
    if (want_private) {
        var check: u32 = undefined;
        io.random(mem.asBytes(&check));
        var pem: [Key.pem_size]u8 = undefined;
        defer std.crypto.secureZero(u8, &pem);
        try stdout.writeStreamingAll(io, try k.privatePem(algo, check, comment, &pem));
    } else {
        var buf: [Key.public_size]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        const blob = try k.public(algo, &w);
        try stdout.writeStreamingAll(io, try Key.publicLine(algo, blob, comment, &line));
    }
    return 0;
}

test {
    _ = input;
    _ = Key;
    if (has_posix) _ = agent;
}
