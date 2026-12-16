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
const expose_extension = "ssh-seed-expose@angt.github.io";

const max_reply = 256 * 1024; // OpenSSH MAX_AGENT_REPLY_LEN
const Binding = struct { hostkey: []const u8, session: []const u8 };

const Identity = struct {
    algo: key.Algo,
    hash: [32]u8,
    blob: []const u8,
    comment: []const u8 = "",

    fn find(ids: []const Identity, blob: []const u8) ?Identity {
        for (ids) |id| {
            if (mem.eql(u8, id.blob, blob)) return id;
        }
        return null;
    }

    fn size(id: Identity) usize {
        return 8 + id.blob.len + id.comment.len;
    }
};

const Agent = struct {
    io: Io,
    master: [32]u8,
    arena: mem.Allocator,
    gpa: mem.Allocator,
    mutex: Io.Mutex = .init,
    exposed: std.ArrayList(Identity) = .empty,
    clients: std.atomic.Value(u32) = .init(0),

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
        var wb: [4096]u8 = undefined;
        var writer = stream.writer(a.io, &wb);
        exchange(a, &reader.interface, &writer.interface) catch |err| switch (err) {
            error.EndOfStream, error.ReadFailed, error.WriteFailed => return,
            else => {
                std.log.warn("ssh-seed agent refused request ({t})", .{err});
                send(&writer.interface, &.{5}) catch {};
            },
        };
    }

    fn register(a: *Agent, algo: key.Algo, hash: [32]u8, blob: []const u8) !void {
        try a.mutex.lock(a.io);
        defer a.mutex.unlock(a.io);
        var size: usize = 5 + 8 + blob.len;
        for (a.exposed.items) |id| {
            if (mem.eql(u8, id.blob, blob)) return;
            size += id.size();
        }
        if (size > max_reply) return error.AgentFull;
        try a.exposed.ensureUnusedCapacity(a.arena, 1);
        a.exposed.appendAssumeCapacity(.{
            .algo = algo,
            .hash = hash,
            .blob = try a.arena.dupe(u8, blob),
        });
    }

    // Snapshot the exposed keys after the host identities, newest first.
    fn appendExposed(a: *Agent, ids: *std.ArrayList(Identity)) !usize {
        var size: usize = 5; // message type and key count
        for (ids.items) |id| size += id.size();
        try a.mutex.lock(a.io);
        defer a.mutex.unlock(a.io);
        try ids.ensureUnusedCapacity(a.gpa, a.exposed.items.len);
        const derived = ids.items;
        var it = mem.reverseIterator(a.exposed.items);
        while (it.next()) |id| {
            if (Identity.find(derived, id.blob) != null) continue;
            if (size + id.size() > max_reply) break;
            ids.appendAssumeCapacity(id);
            size += id.size();
        }
        return size;
    }

    fn exchange(a: *Agent, r: *Io.Reader, w: *Io.Writer) !void {
        // Keep the original binding alive for every request on this connection.
        var first: [16384]u8 = undefined;
        var next: [16384]u8 = undefined;
        var p = try receive(r, &first);
        var binding: ?Binding = null;
        if (p.bytes[0] == 27) {
            _ = try p.byte();
            const ext = try p.string();
            if (mem.eql(u8, ext, public_extension) or mem.eql(u8, ext, expose_extension)) {
                const reply = a.publicReply(ext, &p, &next) catch return send(w, &.{28});
                return send(w, reply);
            }
            if (!mem.eql(u8, ext, "session-bind@openssh.com")) return error.UnknownExtension;
            binding = try verifyBinding(&p);
            try send(w, &.{6});
            p = try receive(r, &next);
            if (p.bytes[0] != 11) return error.ExpectedList;
        }

        var ids: std.ArrayList(Identity) = .empty;
        defer ids.deinit(a.gpa);
        var fingerprint: Fingerprint = undefined;
        var buf: [8192]u8 = undefined;
        if (binding) |b| {
            fingerprint = hostFingerprint(b.hostkey);
            var names: key.Names = .{};
            names.add(&fingerprint);
            const hash = names.hash.finalResult();
            var seed = key.deriveSeed(&a.master, &hash);
            defer std.crypto.secureZero(u8, &seed);

            var keys: List = .initBuffer(&buf);
            for (algorithms) |algo| {
                const start = keys.items.len;
                try key.buildKeyBlobs(a.io, algo, seed, &keys, .public);
                try ids.append(a.gpa, .{
                    .algo = algo,
                    .hash = hash,
                    .blob = keys.items[start..],
                    .comment = &fingerprint,
                });
            }
        }
        const size = try a.appendExposed(&ids);

        while (true) {
            switch (try p.byte()) {
                11 => {
                    try p.end();
                    try w.writeInt(u32, @intCast(size), .big);
                    try w.writeByte(12);
                    try w.writeInt(u32, @intCast(ids.items.len), .big);
                    for (ids.items) |id| {
                        try writeString(w, id.blob);
                        try writeString(w, id.comment);
                    }
                    try w.flush();
                    if (ids.items.len == 0) return;
                },
                13 => try a.sign(w, &p, ids.items, binding),
                else => return error.UnexpectedRequest,
            }
            p = try receive(r, &next);
        }
    }

    fn sign(a: *const Agent, w: *Io.Writer, p: *Packet, ids: []const Identity, binding: ?Binding) !void {
        const requested = try p.string();
        const data = try p.string();
        if (try p.int() != 0) return error.InvalidFlags;
        try p.end();
        const id = Identity.find(ids, requested) orelse return error.UnknownIdentity;
        const name = id.algo.sshName();
        if (binding) |b| try checkAuth(data, b.session, b.hostkey, name, requested);

        var seed = key.deriveSeed(&a.master, &id.hash);
        defer std.crypto.secureZero(u8, &seed);
        var signature_buf: [4864]u8 = undefined;
        var signature: List = .initBuffer(&signature_buf);
        try key.buildKeyBlobs(a.io, id.algo, seed, &signature, .{ .sign = data });
        const len: u32 = @intCast(8 + name.len + signature.items.len);
        try w.writeInt(u32, 5 + len, .big);
        try w.writeByte(14);
        try w.writeInt(u32, len, .big);
        try writeString(w, name);
        try writeString(w, signature.items);
        try w.flush();
    }

    fn publicReply(a: *Agent, ext: []const u8, p: *Packet, buf: []u8) ![]const u8 {
        const kind = try p.string();
        const algo = for (std.enums.values(key.Algo)) |algo| {
            if (mem.eql(u8, kind, algo.sshName())) break algo;
        } else return error.UnsupportedAlgorithm;
        const hash = try p.take(32);
        try p.end();
        const expose = mem.eql(u8, ext, expose_extension);
        if (expose and algo == .rsa4096) return error.UnsupportedAlgorithm;
        var seed = key.deriveSeed(&a.master, hash[0..32]);
        defer std.crypto.secureZero(u8, &seed);
        var reply: List = .initBuffer(buf);
        try reply.appendBounded(29); // SSH_AGENT_EXTENSION_RESPONSE
        try key.appendSshBytes(&reply, ext);
        const start = reply.items.len;
        try key.buildKeyBlobs(a.io, algo, seed, &reply, .public);
        if (expose) try a.register(algo, hash[0..32].*, reply.items[start..]);
        return reply.items;
    }
};

pub fn publicKey(init: std.process.Init, algo: key.Algo, name_hash: *const [32]u8, expose: bool, buf: *[3072]u8) !?[]const u8 {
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
    const ext = if (expose) expose_extension else public_extension;
    try key.appendSshBytes(&request, ext);
    try key.appendSshBytes(&request, algo.sshName());
    try request.appendSliceBounded(name_hash);
    var writer = stream.writer(io, &.{});
    try send(&writer.interface, request.items);

    var rb: [4]u8 = undefined;
    var reader = stream.reader(io, &rb);
    var reply = try receive(&reader.interface, buf);
    switch (try reply.byte()) {
        5 => return null, // Agent does not support this extension.
        29 => try reply.expect(ext),
        else => return error.AgentRefused,
    }
    const blob = reply.bytes;
    try reply.expect(algo.sshName());
    return blob;
}

fn verifyBinding(bind: *Packet) !Binding {
    const hostkey = try bind.string();
    const session = try bind.string();
    const proof = try bind.string();
    if (try bind.byte() != 0) return error.Forwarded;
    try bind.end();
    if (session.len < 32 or session.len > 64) return error.InvalidSession;
    try ssh.verifyHost(hostkey, proof, session);
    return .{ .hostkey = hostkey, .session = session };
}

const Fingerprint = [50]u8;

fn hostFingerprint(hostkey: []const u8) Fingerprint {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(hostkey, &digest, .{});
    var encoded: [43]u8 = undefined;
    _ = std.base64.standard_no_pad.Encoder.encode(&encoded, &digest);
    return "SHA256:".* ++ encoded;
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

fn writeString(w: *Io.Writer, bytes: []const u8) !void {
    try w.writeInt(u32, @intCast(bytes.len), .big);
    try w.writeAll(bytes);
}

fn send(w: *Io.Writer, bytes: []const u8) !void {
    try writeString(w, bytes);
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

fn childSignals() void {
    // Let the foreground command handle terminal interrupts. Caught signals
    // are reset to their default dispositions on exec.
    const action: std.posix.Sigaction = .{
        .handler = .{ .handler = interrupt },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.INT, &action, null);
    std.posix.sigaction(.QUIT, &action, null);
}

const SocketPath = @FieldType(std.posix.sockaddr.un, "path");

fn socketPath(init: std.process.Init, buf: *SocketPath) ![:0]const u8 {
    const home = init.environ_map.get("HOME") orelse return error.MissingHome;
    if (!Io.Dir.path.isAbsolute(home)) return error.InvalidHome;
    var id: [4]u8 = undefined;
    try init.io.randomSecure(&id);
    return mem.printSentinel(buf, "{s}/.ssh/seed-agent.{x}", .{ home, id }, 0) catch
        return error.NameTooLong;
}

fn readFingerprint(io: Io, server: *Io.net.Server, connection: *?Io.net.Stream) !Fingerprint {
    const stream = try server.accept(io);
    connection.* = stream;
    var buf: [1024]u8 = undefined;
    var reader = stream.reader(io, &buf);
    var raw: [8192]u8 = undefined;
    var bind = try receive(&reader.interface, &raw);
    if (try bind.byte() != 27) return error.ExpectedBinding;
    try bind.expect("session-bind@openssh.com");
    return hostFingerprint((try verifyBinding(&bind)).hostkey);
}

pub fn getFingerprint(init: std.process.Init, host: []const u8) !Fingerprint {
    const io = init.io;
    var buf: SocketPath = undefined;
    const path = try socketPath(init, &buf);
    const addr = try Io.net.UnixAddress.init(path);
    var server = try addr.listen(io, .{});
    defer Io.Dir.deleteFileAbsolute(io, path) catch {};
    defer server.deinit(io);

    // Keep ssh blocked on its first agent request until we stop it.
    var connection: ?Io.net.Stream = null;
    defer if (connection) |stream| stream.close(io);
    const option = try std.fmt.allocPrint(init.arena.allocator(), "-oIdentityAgent=\"{s}\"", .{path});
    childSignals();
    var child = try std.process.spawn(io, .{
        .argv = &.{
            "ssh",
            "-T",
            "-Snone",
            option,
            "-oIdentityFile=none",
            "-oPubkeyAuthentication=yes",
            "-oPreferredAuthentications=publickey",
            "--",
            host,
        },
        .stdin = .ignore,
        .stdout = .pipe,
    });
    defer child.kill(io);

    // If ssh fails before contacting the agent, its stdout pipe closes.
    const Result = union(enum) {
        key: anyerror!Fingerprint,
        done: Io.File.ReadStreamingError!usize,
    };
    var results: [2]Result = undefined;
    var select = Io.Select(Result).init(io, &results);
    defer select.cancelDiscard();
    var byte: [1]u8 = undefined;
    try select.concurrent(.key, readFingerprint, .{ io, &server, &connection });
    try select.concurrent(.done, Io.File.readStreaming, .{ child.stdout.?, io, &.{&byte} });
    return switch (try select.await()) {
        .key => |key_fp| key_fp,
        .done => error.NoHostKey,
    };
}

pub fn run(init: std.process.Init, args: *std.process.Args.Iterator) !u8 {
    const io = init.io;
    const env = init.environ_map;
    const arena = init.arena.allocator();
    var argv: std.ArrayList([]const u8) = .empty;
    while (args.next()) |arg| try argv.append(arena, arg);

    var buf: SocketPath = undefined;
    const path = try socketPath(init, &buf);
    var agent: Agent = .{ .io = io, .arena = arena, .gpa = init.gpa, .master = undefined };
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

    childSignals();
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

test "host fingerprint matches ssh-keygen -lf" {
    const pk = field("ssh-ed25519") ++ field("0123456789abcdef0123456789abcdef");
    try std.testing.expectEqualStrings("SHA256:r0jjAatH+rPa97KMRB4yEkCq0GlcmkYyacWqmoyiTwI", &hostFingerprint(&pk));
}

test "a fresh agent lists no identities and refuses forwarding" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .arena = t.allocator, .gpa = t.allocator, .master = @splat(0) };
    var buf: [32]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    var list = Io.Reader.fixed(&field("\x0b"));
    try a.exchange(&list, &w);
    try std.testing.expectEqualSlices(u8, &field("\x0c\x00\x00\x00\x00"), w.buffered());
    const bind = comptime "\x1b".* ++ field("session-bind@openssh.com") ++ field("host") ++ field("id") ++ field("proof") ++ "\x01".*;
    var forwarded = Io.Reader.fixed(&field(&bind));
    try std.testing.expectError(error.Forwarded, a.exchange(&forwarded, &w));
}

test "host identities come first and exposed keys appear once" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var a: Agent = .{ .io = t.io, .arena = arena.allocator(), .gpa = t.allocator, .master = @splat(1) };
    for (0..16) |i| {
        const hash: [32]u8 = @splat(@intCast(i));
        try a.register(.p384, hash, &hash);
        try a.register(.p384, hash, &hash);
    }
    try t.expectEqual(16, a.exposed.items.len);

    var ids: std.ArrayList(Identity) = .empty;
    defer ids.deinit(t.allocator);
    try ids.append(t.allocator, a.exposed.items[0]);
    try t.expectEqual(5 + 16 * (8 + 32), try a.appendExposed(&ids));
    try t.expectEqual(16, ids.items.len);
    try t.expectEqual(0, ids.items[0].hash[0]);
    try t.expectEqual(15, ids.items[1].hash[0]);
    try t.expectEqual(1, ids.items[15].hash[0]);
}

test "public lookup returns one key and rejects trailing data" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .arena = t.allocator, .gpa = t.allocator, .master = @splat(1) };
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
    try t.expectEqual(0, a.exposed.items.len);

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
