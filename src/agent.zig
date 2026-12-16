const std = @import("std");
const key = @import("main.zig");
const ssh = @import("ssh.zig");
const input = @import("seed.zig");
const Io = std.Io;
const mem = std.mem;
const Packet = ssh.Packet;
const List = std.ArrayList(u8);
const algorithms = [_]key.Algo{ .mldsa87_p384, .mldsa44_ed25519, .p384 };
const public_extension = "ssh-seed-public@angt.github.io";

const Agent = struct {
    io: Io,
    home: []const u8,
    master: [32]u8,
    clients: std.atomic.Value(u32) = .init(0),

    // A host key may have several pins, but must name exactly one identity.
    fn hostname(a: *const Agent, hostkey: []const u8, buf: []u8) ![]const u8 {
        var pk: Packet = .{ .bytes = hostkey };
        const kind = try pk.string();
        var encoded: [4096]u8 = undefined;
        const encoder = std.base64.standard.Encoder;
        if (encoder.calcSize(hostkey.len) > encoded.len) return error.HostKeyTooLong;
        const b64 = encoder.encode(&encoded, hostkey);
        var name: []const u8 = "";
        for ([_][]const u8{ "known_hosts", "git_known_hosts" }) |file| {
            var path_buf: [std.fs.max_path_bytes]u8 = undefined;
            const path = try std.fmt.bufPrint(&path_buf, "{s}/.ssh/{s}", .{ a.home, file });
            const f = Io.Dir.openFileAbsolute(a.io, path, .{}) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            defer f.close(a.io);
            var line_buf: [16384]u8 = undefined;
            var reader = f.readerStreaming(a.io, &line_buf);
            while (try reader.interface.takeDelimiter('\n')) |line| {
                var fields = mem.tokenizeAny(u8, line, " \t\r");
                const first = fields.next() orelse continue;
                if (first[0] == '#') continue;
                const host = if (first[0] == '@') fields.next() orelse continue else first;
                if (!mem.eql(u8, fields.next() orelse continue, kind)) continue;
                if (!mem.eql(u8, fields.next() orelse continue, b64)) continue;
                if (mem.eql(u8, first, "@revoked")) return error.RevokedHost;
                if (first[0] == '@' or host[0] == '|') continue;
                if (host.len > buf.len or mem.findAny(u8, host, "*,?!/\\\x00") != null)
                    return error.AmbiguousHost;
                if (name.len != 0 and !mem.eql(u8, name, host)) return error.AmbiguousHost;
                @memcpy(buf[0..host.len], host);
                name = buf[0..host.len];
            }
        }
        if (name.len == 0) return error.UnknownHost;
        return name;
    }

    fn listen(a: *Agent, server: *Io.net.Server) void {
        var group: Io.Group = .init;
        defer group.cancel(a.io);
        while (true) {
            const stream = server.accept(a.io) catch |err| switch (err) {
                error.ConnectionAborted => continue,
                error.Canceled => return,
                else => {
                    std.log.err("ssh-seed: accept: {t}", .{err});
                    return;
                },
            };
            if (a.clients.fetchAdd(1, .monotonic) < 32) {
                if (group.concurrent(a.io, client, .{ a, stream })) |_| continue else |_| {}
            }
            _ = a.clients.fetchSub(1, .monotonic);
            stream.close(a.io);
        }
    }

    fn client(a: *Agent, stream: Io.net.Stream) void {
        defer _ = a.clients.fetchSub(1, .monotonic);
        defer stream.close(a.io);
        var rb: [1024]u8 = undefined;
        var reader = stream.reader(a.io, &rb);
        var writer = stream.writer(a.io, &.{});
        exchange(a, &reader.interface, &writer.interface) catch |err| switch (err) {
            error.EndOfStream, error.ReadFailed, error.WriteFailed => return,
            else => {
                std.log.warn("ssh-seed agent refused request ({t})", .{err});
                send(&writer.interface, &.{5}) catch {};
            },
        };
    }

    // One direct OpenSSH authentication per connection. Keep the original
    // binding and the keys we offered alive until the signature request.
    fn exchange(a: *const Agent, r: *Io.Reader, w: *Io.Writer) !void {
        var binding: [8192]u8 = undefined;
        var bind = try receive(r, &binding);
        switch (try bind.byte()) {
            11 => {
                try bind.end();
                return send(w, &.{ 12, 0, 0, 0, 0 }); // unbound list
            },
            27 => {
                const ext = try bind.string();
                if (mem.eql(u8, ext, public_extension)) {
                    var buf: [3072]u8 = undefined;
                    const reply = a.publicReply(&bind, &buf) catch return send(w, &.{28});
                    return send(w, reply);
                }
                if (!mem.eql(u8, ext, "session-bind@openssh.com")) return error.UnknownExtension;
            },
            else => return error.ExpectedBinding,
        }
        const hostkey = try bind.string();
        const session = try bind.string();
        const proof = try bind.string();
        if (try bind.byte() != 0) return error.Forwarded;
        try bind.end();
        if (session.len < 32 or session.len > 64) return error.InvalidSession;

        var name_buf: [512]u8 = undefined;
        const host = try a.hostname(hostkey, &name_buf);
        try ssh.verifyHost(hostkey, proof, session);
        try send(w, &.{6});

        var request: [16384]u8 = undefined;
        var list = try receive(r, &request);
        if (try list.byte() != 11) return error.ExpectedList;
        try list.end();

        var names: key.Names = .{};
        names.add(host);
        var seed = key.deriveSeed(&a.master, &names.hash.finalResult());
        defer std.crypto.secureZero(u8, &seed);

        var public_buf: [3072]u8 = undefined;
        var reply_buf: [8192]u8 = undefined;
        var reply: List = .initBuffer(&reply_buf);
        var offered: [algorithms.len][]const u8 = undefined;
        try reply.appendBounded(12);
        try key.appendU32BE(&reply, algorithms.len);
        for (algorithms, &offered) |algo, *pubkey| {
            var blob: List = .initBuffer(&public_buf);
            try key.buildKeyBlobs(a.io, algo, seed, &blob, .public);
            try key.appendSshBytes(&reply, blob.items);
            pubkey.* = reply.items[reply.items.len - blob.items.len ..];
            try key.appendSshBytes(&reply, host);
        }
        try send(w, reply.items);

        var sign = try receive(r, &request);
        if (try sign.byte() != 13) return error.ExpectedSign;
        const requested = try sign.string();
        const data = try sign.string();
        if (try sign.int() != 0) return error.InvalidFlags;
        try sign.end();
        const algo = for (offered, algorithms) |pubkey, algo| {
            if (mem.eql(u8, requested, pubkey)) break algo;
        } else return error.UnknownIdentity;
        try checkAuth(data, session, hostkey, algo.sshName(), requested);

        var signature_buf: [4864]u8 = undefined;
        var signature: List = .initBuffer(&signature_buf);
        try key.buildKeyBlobs(a.io, algo, seed, &signature, .{ .sign = data });
        reply.clearRetainingCapacity();
        try reply.appendBounded(14);
        try key.appendU32BE(&reply, @intCast(8 + algo.sshName().len + signature.items.len));
        try key.appendSshBytes(&reply, algo.sshName());
        try key.appendSshBytes(&reply, signature.items);
        try send(w, reply.items);
    }

    // This extension returns one public blob and ends the exchange.
    fn publicReply(a: *const Agent, p: *Packet, buf: []u8) ![]const u8 {
        const kind = try p.string();
        const algo = for (std.enums.values(key.Algo)) |algo| {
            if (mem.eql(u8, kind, algo.sshName())) break algo;
        } else return error.UnsupportedAlgorithm;
        const hash = try p.take(32);
        try p.end();
        var seed = key.deriveSeed(&a.master, hash[0..32]);
        defer std.crypto.secureZero(u8, &seed);
        var reply: List = .initBuffer(buf);
        try reply.appendBounded(29); // SSH_AGENT_EXTENSION_RESPONSE
        try key.appendSshBytes(&reply, public_extension);
        try key.buildKeyBlobs(a.io, algo, seed, &reply, .public);
        return reply.items;
    }
};

pub fn publicKey(init: std.process.Init, algo: key.Algo, name_hash: *const [32]u8, buf: *[3072]u8) !?[]const u8 {
    const io = init.io;
    const path = init.environ_map.get("SSH_AUTH_SOCK") orelse return null;
    if (path.len == 0) return null;
    const addr = Io.net.UnixAddress.init(path) catch return null;
    const stream = addr.connect(io) catch |err| switch (err) {
        error.Canceled => return err,
        else => return null,
    };
    defer stream.close(io);
    var request: List = .initBuffer(buf);
    try request.appendBounded(27); // SSH_AGENTC_EXTENSION
    try key.appendSshBytes(&request, public_extension);
    try key.appendSshBytes(&request, algo.sshName());
    try request.appendSliceBounded(name_hash);
    var writer = stream.writer(io, &.{});
    try send(&writer.interface, request.items);

    var rb: [4]u8 = undefined;
    var reader = stream.reader(io, &rb);
    var reply = try receive(&reader.interface, buf);
    switch (try reply.byte()) {
        5 => return null, // Agent does not support this extension.
        29 => try reply.expect(public_extension),
        else => return error.AgentRefused,
    }
    const blob = reply.bytes;
    try reply.expect(algo.sshName());
    return blob;
}

fn checkAuth(data: []const u8, session: []const u8, hostkey: []const u8, algo: []const u8, requested: []const u8) !void {
    var p: Packet = .{ .bytes = data };
    try p.expect(session);
    if (try p.byte() != 50) return error.ExpectedUserAuth;
    if ((try p.string()).len == 0) return error.MissingUsername;
    try p.expect("ssh-connection");
    const method = try p.string();
    const bound = mem.eql(u8, method, "publickey-hostbound-v00@openssh.com");
    if (!bound and !mem.eql(u8, method, "publickey")) return error.InvalidMethod;
    if (try p.byte() != 1) return error.MissingSignature;
    try p.expect(algo);
    try p.expect(requested);
    if (bound) try p.expect(hostkey);
    try p.end();
}

fn receive(r: *Io.Reader, buf: []u8) !Packet {
    const n = try r.takeInt(u32, .big);
    if (n == 0 or n > buf.len) return error.InvalidLength;
    try r.readSliceAll(buf[0..n]);
    return .{ .bytes = buf[0..n] };
}

fn send(w: *Io.Writer, bytes: []const u8) !void {
    try w.writeInt(u32, @intCast(bytes.len), .big);
    try w.writeAll(bytes);
    try w.flush();
}

fn interrupt(_: std.posix.SIG) callconv(.c) void {}

fn spriteRow(id: u8, y: usize) [9]u8 {
    const sheet: [2][5][8][12]u8 = @bitCast((
        \\|    o         () ()      /\   /\     ()   ()       ___        v V v        ___        _____  |
        \\|  __|__       /   \      / `-' \     / `-' \     .'   '.      |___|       /___\      _|___|_ |
        \\| ( o.o )     [ ^_^ ]    =( @w@ )=   d( >v< )b   (( OxO ))    < -Y- >    [| *u* |]    { +~+ } |
        \\| /[ # ]\     /|___|\     o/|:|\o     <| * |>     u( + )u     ~(   )~     { === }     /| | |\ |
        \\|  _| |_       d   b        / \        _/ \_       (_|_)       /___\       o   o     / | | | \|
        \\|  \   /       (>o<)        \|/         ./\        _.~._       o   o      ---+---      \_v_/  |
        \\|  .-^-.      .'   '.      _\|/_      _/___\_     (_____)      \___/       __|__      (_____) |
        \\| ( o.O )     [ X_X ]    =( =w= )=   d( TvT )b   (( zxz ))    < $Y$ >    [| -uo |]    { o~^ } |
        \\|_/| * |\_    o--+--o     (>   <)     /(   )\     (     )     <( @ )>     ~| X |~     \[ + ]/ |
        \\| (_) (_)       / \       (")_(")      `-^-'      `~~~~~'      / | \        / \        _/ \_  |
    ).*);
    return sheet[id / 8][y][id % 8][1..10].*;
}

fn randomart(w: *Io.Writer, master: *const [32]u8) !void {
    var digest: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&digest, "ssh-seed-randomart-v1", master);

    var hats: [16]u8 = std.simd.iota(u8, 16);
    var bodies = hats;
    var art: [5][35]u8 = @splat(@splat(' '));
    for (0..3) |i| {
        const d = digest[5 * i ..][0..5];
        const n = 16 - i;
        const h = d[0] % n;
        const b = d[1] % n;
        const parts = [_]u8{ hats[h], hats[h], d[2] % 8, bodies[b], bodies[b] };
        const eyes = spriteRow(d[3] % 16, 2);
        const mouth = spriteRow(d[4] % 8, 2)[4];

        const x = 1 + 12 * i;
        for (&art, parts, 0..) |*row, id, y| row[x..][0..9].* = spriteRow(id, y);
        art[2][x + 3 ..][0..3].* = .{ eyes[3], mouth, eyes[5] };

        hats[h] = hats[n - 1];
        bodies[b] = bodies[n - 1];
    }
    try w.writeByte('\n');
    for (&art) |*row| try w.print("{s}\n", .{mem.trimEnd(u8, row, " ")});
    try w.writeByte('\n');
}

pub fn run(init: std.process.Init, args: *std.process.Args.Iterator) !u8 {
    const io = init.io;
    const env = init.environ_map;
    const arena = init.arena.allocator();
    var argv: std.ArrayList([]const u8) = .empty;
    while (args.next()) |arg| try argv.append(arena, arg);

    var agent: Agent = .{ .io = io, .home = env.get("HOME") orelse return error.MissingHome, .master = undefined };
    if (!Io.Dir.path.isAbsolute(agent.home)) return error.InvalidHome;
    var id: [4]u8 = undefined;
    try io.randomSecure(&id);
    var buf: @FieldType(std.posix.sockaddr.un, "path") = undefined;
    const path = mem.printSentinel(&buf, "{s}/.ssh/seed-agent.{x}", .{ agent.home, id }, 0) catch
        return error.NameTooLong;

    defer std.crypto.secureZero(u8, &agent.master);
    if (!try input.readStdin(io, &agent.master)) {
        if (try input.readPassphrase(io, &agent.master)) |status| return status;
    }

    // Keep the seed stream out of the child, even if it is a seekable file.
    const tty = try input.openTty(io);
    defer if (tty) |file| file.close(io);
    if (argv.items.len == 0) {
        if (tty == null) return error.NoTerminal;
        try argv.append(arena, env.get("SHELL") orelse "/bin/sh");
    }

    const addr = try Io.net.UnixAddress.init(path);
    var server = try addr.listen(io, .{});
    defer Io.Dir.deleteFileAbsolute(io, path) catch {};
    defer server.deinit(io);
    try env.put("SSH_AUTH_SOCK", path);
    _ = env.swapRemove("SSH_AGENT_PID");

    if (tty) |file| {
        var art: [5 * 36 + 2]u8 = undefined;
        var w = Io.Writer.fixed(&art);
        try randomart(&w, &agent.master);
        try file.writeStreamingAll(io, w.buffered());
    }

    // Let the foreground command handle terminal interrupts. Caught signals
    // are reset to their default dispositions on exec.
    const action: std.posix.Sigaction = .{
        .handler = .{ .handler = interrupt },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.INT, &action, null);
    std.posix.sigaction(.QUIT, &action, null);
    var child = try std.process.spawn(io, .{
        .argv = argv.items,
        .environ_map = env,
        .stdin = if (tty) |file| .{ .file = file } else .ignore,
    });
    defer child.kill(io);
    var service = try io.concurrent(Agent.listen, .{ &agent, &server });
    defer service.cancel(io);
    return switch (try child.wait(io)) {
        .exited => |status| status,
        .signal => |sig| @intCast(128 + @as(u16, @intCast(@backingInt(sig)))),
        else => 1,
    };
}

fn field(comptime text: []const u8) [4 + text.len]u8 {
    return mem.toBytes(mem.nativeToBig(u32, text.len)) ++ text.*;
}

test "agent randomart is stable" {
    const expected =
        \\
        \\    \|/        v V v       _.~._
        \\   _\|/_       |___|      (_____)
        \\  { $_$ }    [| @Y@ |]   d( *v* )b
        \\ _/| * |\_    u( + )u     \[ + ]/
        \\  (_) (_)      (_|_)       _/ \_
        \\
        \\
    ;
    var buf: [expected.len]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    const master: [32]u8 = @splat(0x42);
    try randomart(&w, &master);
    try std.testing.expectEqualStrings(expected, w.buffered());
}

test "only one literal, non-revoked name can identify a host key" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(t.io, ".ssh", .fromMode(0o700));
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const a: Agent = .{ .io = t.io, .home = path[0..try tmp.dir.realPath(t.io, &path)], .master = @splat(0) };
    const pk = field("ssh-ed25519") ++ field("0123456789abcdef0123456789abcdef");
    const pin = " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVm";
    var buf: [512]u8 = undefined;
    const file = ".ssh/known_hosts";
    try tmp.dir.writeFile(t.io, .{ .sub_path = file, .data = "|1|salt|hash" ++ pin });
    try t.expectError(error.UnknownHost, a.hostname(&pk, &buf));
    try tmp.dir.writeFile(t.io, .{ .sub_path = file, .data = "a,b" ++ pin });
    try t.expectError(error.AmbiguousHost, a.hostname(&pk, &buf));
    try tmp.dir.writeFile(t.io, .{ .sub_path = file, .data = "a" ++ pin ++ " comment\n" });
    try t.expectEqualStrings("a", try a.hostname(&pk, &buf));
    try tmp.dir.writeFile(t.io, .{ .sub_path = ".ssh/git_known_hosts", .data = "b" ++ pin });
    try t.expectError(error.AmbiguousHost, a.hostname(&pk, &buf));
    try tmp.dir.writeFile(t.io, .{ .sub_path = ".ssh/git_known_hosts", .data = "@revoked a" ++ pin });
    try t.expectError(error.RevokedHost, a.hostname(&pk, &buf));
}

test "an unbound client sees no identities and forwarding is refused" {
    const a: Agent = .{ .io = std.testing.io, .home = "", .master = @splat(0) };
    var buf: [32]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    var list = Io.Reader.fixed(&field("\x0b"));
    try a.exchange(&list, &w);
    try std.testing.expectEqualSlices(u8, &field("\x0c\x00\x00\x00\x00"), w.buffered());
    const bind = comptime "\x1b".* ++ field("session-bind@openssh.com") ++ field("host") ++ field("id") ++ field("proof") ++ "\x01".*;
    var forwarded = Io.Reader.fixed(&field(&bind));
    try std.testing.expectError(error.Forwarded, a.exchange(&forwarded, &w));
}

test "public lookup returns one key and rejects trailing data" {
    const t = std.testing;
    const a: Agent = .{ .io = t.io, .home = "", .master = @splat(1) };
    const hash: [32]u8 = @splat(2);
    const request = comptime "\x1b".* ++ field(public_extension) ++ field("ecdsa-sha2-nistp384") ++ hash;
    var r = Io.Reader.fixed(&field(&request));
    var buf: [512]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    try a.exchange(&r, &w);

    var response = Io.Reader.fixed(w.buffered());
    var raw: [512]u8 = undefined;
    var reply = try receive(&response, &raw);
    try t.expectEqual(29, try reply.byte());
    try reply.expect(public_extension);
    var expected: List = .initBuffer(&buf);
    try key.buildKeyBlobs(t.io, .p384, key.deriveSeed(&a.master, &hash), &expected, .public);
    try t.expectEqualSlices(u8, expected.items, reply.bytes);

    r = Io.Reader.fixed(&field(&(request ++ "\x00".*)));
    w = Io.Writer.fixed(&buf);
    try a.exchange(&r, &w);
    try t.expectEqualSlices(u8, &field("\x1c"), w.buffered());
}

test "sign only authentication for this session, host and offered key" {
    const auth = field("id") ++ "\x32".* ++ field("user") ++ field("ssh-connection");
    const signed = "\x01".* ++ field("algo") ++ field("key");
    const plain = auth ++ field("publickey") ++ signed;
    const bound = auth ++ field("publickey-hostbound-v00@openssh.com") ++ signed ++ field("host");
    try checkAuth(&plain, "id", "host", "algo", "key");
    try checkAuth(&bound, "id", "host", "algo", "key");
    try std.testing.expectError(error.UnexpectedField, checkAuth(&bound, "other", "host", "algo", "key"));
    try std.testing.expectError(error.UnexpectedField, checkAuth(&bound, "id", "other", "algo", "key"));
    try std.testing.expectError(error.UnexpectedField, checkAuth(&plain, "id", "host", "algo", "other"));
    try std.testing.expectError(error.TrailingData, checkAuth(&(plain ++ field("extra")), "id", "host", "algo", "key"));
    try std.testing.expectError(error.InvalidMethod, checkAuth(&(auth ++ field("other")), "id", "host", "algo", "key"));
}

test "each offered algorithm signs and verifies the exact session" {
    const t = std.testing;
    var pk_buf: [3072]u8 = undefined;
    var raw_buf: [4864]u8 = undefined;
    var proof_buf: [5000]u8 = undefined;
    for (algorithms) |algo| {
        var pk: List = .initBuffer(&pk_buf);
        var sig: List = .initBuffer(&raw_buf);
        var proof: List = .initBuffer(&proof_buf);
        try key.buildKeyBlobs(t.io, algo, @splat(1), &pk, .public);
        try key.buildKeyBlobs(t.io, algo, @splat(1), &sig, .{ .sign = "session" });
        try key.appendSshBytes(&proof, algo.sshName());
        try key.appendSshBytes(&proof, sig.items);
        try ssh.verifyHost(pk.items, proof.items, "session");
        if (ssh.verifyHost(pk.items, proof.items, "different")) |_| return error.AcceptedWrongSession else |_| {}
        proof.items[proof.items.len - 1] ^= 1;
        if (ssh.verifyHost(pk.items, proof.items, "session")) |_| return error.AcceptedBadSignature else |_| {}
    }
}
