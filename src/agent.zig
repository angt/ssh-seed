const std = @import("std");
const Key = @import("key.zig");
const ssh = @import("ssh.zig");
const input = @import("seed.zig");
const peer = @import("peer.zig");
const Io = std.Io;
const mem = std.mem;
const Packet = ssh.Packet;
const Algo = ssh.Algo;
const algorithms = ssh.algorithms;
const field = ssh.field;

pub const keys_size = 4608;

pub const Action = enum {
    public,
    last,
    expose,
    sign,
    remove,
    clear,

    pub fn registers(action: Action) bool {
        return action == .expose or action == .sign;
    }

    fn extension(action: Action) []const u8 {
        return switch (action) {
            inline else => |op| "ssh-seed-" ++ @tagName(op) ++ "@angt.github.io",
        };
    }
};

const max_reply = 256 * 1024; // OpenSSH MAX_AGENT_REPLY_LEN
const Binding = struct { hostkey: []const u8, session: []const u8 };

const Use = enum { login, sign };

const Identity = struct {
    algo: Algo,
    hash: [32]u8,
    blob: []const u8,
    comment: []const u8 = "",
    use: Use = .login,

    fn find(ids: []const Identity, blob: []const u8) ?struct { Algo, [32]u8, Use } {
        for (ids) |id| {
            if (mem.eql(u8, id.blob, blob)) return .{ id.algo, id.hash, id.use };
        }
        return null;
    }

    fn size(id: Identity) usize {
        return 8 + id.blob.len + id.comment.len;
    }

    fn append(id: Identity, reply: *Io.Writer) !void {
        try ssh.writeString(reply, id.blob);
        try ssh.writeString(reply, id.comment);
    }
};

const Agent = struct {
    io: Io,
    master: [32]u8,
    gpa: mem.Allocator,
    mutex: Io.Mutex = .init,
    last_hash: ?[32]u8 = null,
    exposed: std.ArrayList(Identity) = .empty,
    clients: std.atomic.Value(u32) = .init(0),

    fn listen(a: *Agent, server: *Io.net.Server, child: std.posix.pid_t) void {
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
                if (group.concurrent(a.io, client, .{ a, stream, child })) |_| continue else |_| {}
            }
            _ = a.clients.fetchSub(1, .monotonic);
            stream.close(a.io);
        }
    }

    fn client(a: *Agent, stream: Io.net.Stream, child: std.posix.pid_t) void {
        defer _ = a.clients.fetchSub(1, .monotonic);
        defer stream.close(a.io);
        if (!peer.allowed(a.io, stream.socket.handle, child)) return;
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

    fn register(a: *Agent, use: Use, algo: Algo, hash: [32]u8, blob: []const u8) !void {
        try a.mutex.lock(a.io);
        defer a.mutex.unlock(a.io);
        var size: usize = 5 + 8 + blob.len;
        for (a.exposed.items) |id| {
            if (mem.eql(u8, id.blob, blob)) {
                if (id.use != use) return error.ConflictingUse;
                return;
            }
            size += id.size();
        }
        if (size > max_reply) return error.AgentFull;
        try a.exposed.ensureUnusedCapacity(a.gpa, 1);
        a.exposed.appendAssumeCapacity(.{
            .algo = algo,
            .hash = hash,
            .blob = try a.gpa.dupe(u8, blob),
            .use = use,
        });
    }

    fn clear(a: *Agent) void {
        for (a.exposed.items) |id| a.gpa.free(id.blob);
        a.exposed.clearAndFree(a.gpa);
    }

    fn remove(a: *Agent, target: union(enum) {
        all,
        blob: []const u8,
        named: struct { algo: Algo, hash: [32]u8 },
    }) !bool {
        try a.mutex.lock(a.io);
        defer a.mutex.unlock(a.io);
        if (target == .all) {
            a.clear();
            return true;
        }
        for (a.exposed.items, 0..) |id, i| {
            switch (target) {
                .all => unreachable,
                .blob => |blob| if (!mem.eql(u8, id.blob, blob)) continue,
                .named => |n| if (id.algo != n.algo or !mem.eql(u8, &id.hash, &n.hash)) continue,
            }
            a.gpa.free(a.exposed.orderedRemove(i).blob);
            return true;
        }
        return false;
    }

    // Exposed keys come first so removing them falls back to the host keys.
    fn list(a: *Agent, use: Use, derived: []const Identity, reply: *Io.Writer) !void {
        try reply.writeAll(&.{ 12, 0, 0, 0, 0 });
        // Reserve each derived key once, even if it is also exposed.
        var count: u32 = @intCast(derived.len);
        var listed: [algorithms.len]bool = @splat(false);
        var room: usize = max_reply - reply.end;
        for (derived) |id| room -= id.size();
        try a.mutex.lock(a.io);
        defer a.mutex.unlock(a.io);
        var it = mem.reverseIterator(a.exposed.items);
        exposed: while (it.next()) |id| {
            for (derived, 0..) |d, i| {
                if (!mem.eql(u8, d.blob, id.blob)) continue;
                // An explicit signing restriction also applies to a matching host identity.
                if (id.use == .sign) count -= 1 else try d.append(reply);
                listed[i] = true;
                continue :exposed;
            }
            if (id.use != use or id.size() > room) continue;
            try id.append(reply);
            room -= id.size();
            count += 1;
        }
        for (derived, 0..) |id, i| {
            if (!listed[i]) try id.append(reply);
        }
        mem.writeInt(u32, reply.buffer[1..5], count, .big);
    }

    fn exchange(a: *Agent, r: *Io.Reader, w: *Io.Writer) !void {
        // Keep the original binding alive for every request on this connection.
        var first: [16384]u8 = undefined;
        var next: [16384]u8 = undefined;
        var p = try receive(r, &first);
        var binding: ?Binding = null;
        var fingerprint: ssh.Fingerprint = undefined;
        var derived: [algorithms.len]Identity = undefined;
        var ids: []const Identity = &.{};
        var buf: [keys_size]u8 = undefined;
        if (p.bytes[0] == 27) {
            _ = try p.byte();
            const ext = try p.string();
            for (std.enums.values(Action)) |action| {
                if (!mem.eql(u8, ext, action.extension())) continue;
                const reply = a.handle(action, &p, &next) catch return send(w, &.{28});
                return send(w, reply);
            }
            if (!mem.eql(u8, ext, "session-bind@openssh.com")) return error.UnknownExtension;
            const b = try verifyBinding(&p);
            binding = b;
            fingerprint = ssh.fingerprint(b.hostkey);
            var names: Key.Names = .{};
            names.add(&fingerprint);
            const hash = names.hash.finalResult();
            try a.mutex.lock(a.io);
            a.last_hash = hash;
            a.mutex.unlock(a.io);

            var k = Key.derive(&a.master, &hash);
            defer k.deinit();
            var keys = Io.Writer.fixed(&buf);
            for (algorithms, &derived) |algo, *id| {
                id.* = .{
                    .algo = algo,
                    .hash = hash,
                    .blob = try k.public(algo, &keys),
                    .comment = &fingerprint,
                };
            }
            ids = &derived;
            try send(w, &.{6});
            p = try receive(r, &next);
            if (p.bytes[0] != 11) return error.ExpectedList;
        }

        while (true) {
            switch (try p.byte()) {
                11 => {
                    try p.end();
                    // The request is consumed. Reuse its storage before growing on the heap.
                    var storage: std.heap.BufferFirstAllocator = .init(&next, a.gpa);
                    var reply = try Io.Writer.Allocating.initCapacity(storage.allocator(), next.len);
                    defer reply.deinit();
                    try a.list(if (binding != null) .login else .sign, ids, &reply.writer);
                    try send(w, reply.written());
                },
                13 => try a.sign(w, &p, ids, binding),
                18, 19 => |op| {
                    if (binding != null) return error.UnexpectedRequest;
                    const blob = if (op == 18) try p.string() else null;
                    try p.end();
                    const ok = if (blob) |b| try a.remove(.{ .blob = b }) else try a.remove(.all);
                    try send(w, if (ok) &.{6} else &.{5});
                },
                else => return send(w, &.{5}),
            }
            p = try receive(r, &next);
        }
    }

    fn sign(a: *Agent, w: *Io.Writer, p: *Packet, ids: []const Identity, binding: ?Binding) !void {
        const requested = try p.string();
        const data = try p.string();
        if (try p.int() != 0) return error.InvalidFlags;
        try p.end();
        // A client may have listed the key before it was removed.
        const found = lookup: {
            try a.mutex.lock(a.io);
            defer a.mutex.unlock(a.io);
            break :lookup Identity.find(a.exposed.items, requested);
        };
        const algo, const hash, const use = found orelse Identity.find(ids, requested) orelse return send(w, &.{5});
        const name = algo.sshName();
        if (binding) |b| {
            if (use != .login) return send(w, &.{5});
            checkAuth(data, b, name, requested) catch return send(w, &.{5});
        } else {
            if (use != .sign) return send(w, &.{5});
            checkSshSig(data) catch return send(w, &.{5});
        }

        var k = Key.derive(&a.master, &hash);
        defer k.deinit();
        var buf: [4864]u8 = undefined;
        var reply = Io.Writer.fixed(&buf);
        try reply.writeByte(14); // SSH_AGENT_SIGN_RESPONSE
        const signature = try ssh.startString(&reply);
        try ssh.writeString(&reply, name);
        const raw = try ssh.startString(&reply);
        try k.sign(a.io, algo, data, &reply);
        ssh.endString(&reply, raw);
        ssh.endString(&reply, signature);
        try send(w, reply.buffered());
    }

    fn handle(a: *Agent, action: Action, p: *Packet, buf: []u8) ![]const u8 {
        var reply = Io.Writer.fixed(buf);
        try reply.writeByte(29); // SSH_AGENT_EXTENSION_RESPONSE
        try ssh.writeString(&reply, action.extension());
        if (action == .clear) {
            try p.end();
            _ = try a.remove(.all);
            return reply.buffered();
        }

        const kind = try p.string();
        const algo = if (action == .last and kind.len == 0) null else try Algo.fromSshName(kind);
        const hash = if (action == .last) blk: {
            try a.mutex.lock(a.io);
            defer a.mutex.unlock(a.io);
            break :blk a.last_hash orelse return error.NoVerifiedHost;
        } else (try p.take(32))[0..32].*;
        try p.end();

        if (action == .remove) {
            if (!try a.remove(.{ .named = .{ .algo = algo.?, .hash = hash } })) return error.UnknownIdentity;
            return reply.buffered();
        }

        var k = Key.derive(&a.master, &hash);
        defer k.deinit();
        if (algo) |id| {
            const blob = try k.public(id, &reply);
            if (action.registers()) try a.register(if (action == .sign) .sign else .login, id, hash, blob);
        } else for (algorithms) |id| {
            const start = try ssh.startString(&reply);
            _ = try k.public(id, &reply);
            ssh.endString(&reply, start);
        }
        return reply.buffered();
    }
};

const Keys = std.EnumMap(Algo, []const u8);

pub fn requestKeys(init: std.process.Init, algo: ?Algo, name_hash: *const [32]u8, action: Action, buf: []u8) !?Keys {
    const io = init.io;
    const path = init.environ_map.get("SSH_AUTH_SOCK") orelse return null;
    if (path.len == 0) return null;
    const addr = Io.net.UnixAddress.init(path) catch return null;
    const stream = addr.connect(io) catch |err| switch (err) {
        error.Canceled => return err,
        else => return null,
    };
    defer stream.close(io);
    var request = Io.Writer.fixed(buf);
    try request.writeByte(27); // SSH_AGENTC_EXTENSION
    const ext = action.extension();
    try ssh.writeString(&request, ext);
    if (action != .clear) {
        try ssh.writeString(&request, if (algo) |id| id.sshName() else "");
        if (action != .last) try request.writeAll(name_hash);
    }
    var writer = stream.writer(io, &.{});
    try send(&writer.interface, request.buffered());

    var rb: [4]u8 = undefined;
    var reader = stream.reader(io, &rb);
    var reply = try receive(&reader.interface, buf);
    switch (try reply.byte()) {
        5 => return null, // Agent does not support this extension.
        28 => return switch (action) {
            .last => error.NoVerifiedHost,
            .remove => error.UnknownIdentity,
            else => error.AgentRefused,
        },
        29 => try reply.expect(ext),
        else => return error.AgentRefused,
    }
    if (action == .remove or action == .clear) {
        try reply.end();
        return .empty;
    }
    const requested: []const Algo = if (algo) |id| &.{id} else algorithms;
    var keys: Keys = .empty;
    for (requested) |id| {
        const blob = if (algo == null) try reply.string() else try reply.take(reply.bytes.len);
        if (blob.len > Key.public_size) return error.InvalidLength;
        var p: Packet = .{ .bytes = blob };
        try p.expect(id.sshName());
        keys.put(id, blob);
    }
    try reply.end();
    return keys;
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

fn checkSshSig(data: []const u8) !void {
    var p: Packet = .{ .bytes = mem.cutPrefix(u8, data, "SSHSIG") orelse return error.InvalidSignature };
    if ((try p.string()).len == 0) return error.MissingNamespace;
    _ = try p.string(); // reserved
    const hash = try p.string();
    const expected: []const u8 = switch ((try p.string()).len) {
        32 => "sha256",
        64 => "sha512",
        else => return error.InvalidLength,
    };
    if (!mem.eql(u8, hash, expected)) return error.InvalidHash;
    try p.end();
}

fn checkAuth(data: []const u8, binding: Binding, algo: []const u8, requested: []const u8) !void {
    var p: Packet = .{ .bytes = data };
    try p.expect(binding.session);
    if (try p.byte() != 50) return error.ExpectedUserAuth;
    if ((try p.string()).len == 0) return error.MissingUsername;
    try p.expect("ssh-connection");
    const method = try p.string();
    const bound = mem.eql(u8, method, "publickey-hostbound-v00@openssh.com");
    if (!bound and !mem.eql(u8, method, "publickey")) return error.InvalidMethod;
    if (try p.byte() != 1) return error.MissingSignature;
    try p.expect(algo);
    try p.expect(requested);
    if (bound) try p.expect(binding.hostkey);
    try p.end();
}

fn receive(r: *Io.Reader, buf: []u8) !Packet {
    const n = try r.takeInt(u32, .big);
    if (n == 0 or n > buf.len) return error.InvalidLength;
    try r.readSliceAll(buf[0..n]);
    return .{ .bytes = buf[0..n] };
}

fn send(w: *Io.Writer, bytes: []const u8) !void {
    try ssh.writeString(w, bytes);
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

pub fn run(init: std.process.Init, args: []const []const u8) !u8 {
    const io = init.io;
    try peer.check(io);
    const env = init.environ_map;
    var buf: SocketPath = undefined;
    const path = try socketPath(init, &buf);
    var agent: Agent = .{ .io = io, .gpa = init.gpa, .master = undefined };
    defer agent.clear();
    defer std.crypto.secureZero(u8, &agent.master);
    if (!try input.readStdin(io, &agent.master)) {
        if (try input.readPassphrase(io, &agent.master)) |status| return status;
    }

    // Keep the seed stream out of the child, even if it is a seekable file.
    const tty = try input.openTty(io);
    defer if (tty) |file| file.close(io);
    if (args.len == 0 and tty == null) return error.NoTerminal;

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
        .argv = if (args.len == 0) &.{env.get("SHELL") orelse "/bin/sh"} else args,
        .environ_map = env,
        .stdin = if (tty) |file| .{ .file = file } else .ignore,
    });
    defer child.kill(io);
    var service = try io.concurrent(Agent.listen, .{ &agent, &server, child.id.? });
    defer service.cancel(io);
    return switch (try child.wait(io)) {
        .exited => |status| status,
        .signal => |sig| @intCast(128 + @as(u16, @intCast(@backingInt(sig)))),
        else => 1,
    };
}

test {
    _ = peer;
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
    try std.testing.expectEqualStrings("SHA256:r0jjAatH+rPa97KMRB4yEkCq0GlcmkYyacWqmoyiTwI", &ssh.fingerprint(&pk));
}

test "a fresh agent lists no identities and refuses forwarding" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .gpa = t.allocator, .master = @splat(0) };
    var buf: [32]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    var list = Io.Reader.fixed(&field("\x0b"));
    try t.expectError(error.EndOfStream, a.exchange(&list, &w));
    try std.testing.expectEqualSlices(u8, &field("\x0c\x00\x00\x00\x00"), w.buffered());
    const bind = comptime "\x1b".* ++ field("session-bind@openssh.com") ++ field("host") ++ field("id") ++ field("proof") ++ "\x01".*;
    var forwarded = Io.Reader.fixed(&field(&bind));
    try std.testing.expectError(error.Forwarded, a.exchange(&forwarded, &w));
}

test "unsupported host keys cannot access either set of identities" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .gpa = t.allocator, .master = @splat(1) };
    defer a.clear();
    try a.register(.login, .p384, @splat(2), "key");
    try a.register(.sign, .p384, @splat(3), "signing");
    const kind = comptime field("ssh-unknown");
    const bind = comptime "\x1b".* ++ field("session-bind@openssh.com") ++ field(&(kind ++ field("host"))) ++
        field("0123456789abcdef0123456789abcdef") ++ field(&(kind ++ field("proof"))) ++ "\x00".*;
    var r = Io.Reader.fixed(&(field(&bind) ++ field("\x0b")));
    var buf: [64]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    try t.expectError(error.UnsupportedAlgorithm, a.exchange(&r, &w));
    try t.expectEqual(0, w.buffered().len);
    try t.expect(a.last_hash == null);
}

test "exposed keys come first and each key appears once" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .gpa = t.allocator, .master = @splat(1) };
    defer a.clear();
    for (0..16) |i| {
        const hash: [32]u8 = @splat(@intCast(i));
        try a.register(.login, .p384, hash, &hash);
        try a.register(.login, .p384, hash, &hash);
    }
    try t.expectEqual(16, a.exposed.items.len);

    var reply: Io.Writer.Allocating = .init(a.gpa);
    defer reply.deinit();
    try a.register(.sign, .p384, @splat(17), "signing");
    const host: Identity = .{ .algo = .p384, .hash = @splat(16), .blob = "host" };
    try a.list(.login, &.{ host, a.exposed.items[15] }, &reply.writer);
    var p: Packet = .{ .bytes = reply.written() };
    try t.expectEqual(12, try p.byte());
    try t.expectEqual(17, try p.int());
    for (0..16) |i| {
        try p.expect(a.exposed.items[15 - i].blob);
        try p.expect("");
    }
    try p.expect("host");
    try p.expect("");
    try p.end();
}

test "large identity lists grow beyond the request buffer" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .gpa = t.allocator, .master = @splat(0) };
    defer a.clear();
    var blob: [2048]u8 = @splat(0);
    for (0..10) |i| {
        blob[0] = @intCast(i);
        try a.register(.sign, .p384, @splat(0), &blob);
    }
    var r = Io.Reader.fixed(&field("\x0b"));
    var out: [22000]u8 = undefined;
    var w = Io.Writer.fixed(&out);
    try t.expectError(error.EndOfStream, a.exchange(&r, &w));
    var wire: Packet = .{ .bytes = w.buffered() };
    var reply: Packet = .{ .bytes = try wire.string() };
    try wire.end();
    try t.expectEqual(12, try reply.byte());
    try t.expectEqual(10, try reply.int());
    var it = mem.reverseIterator(a.exposed.items);
    while (it.next()) |id| {
        try reply.expect(id.blob);
        try reply.expect("");
    }
    try reply.end();
}

test "signing keys stay out of login even if also derived for the host" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .gpa = t.allocator, .master = @splat(1) };
    defer a.clear();
    const host: Identity = .{ .algo = .p384, .hash = @splat(2), .blob = "key" };
    try a.register(.sign, host.algo, host.hash, host.blob);
    try a.register(.sign, host.algo, host.hash, host.blob);
    try t.expectEqual(1, a.exposed.items.len);
    try t.expectError(error.ConflictingUse, a.register(.login, host.algo, host.hash, host.blob));

    var reply: Io.Writer.Allocating = .init(a.gpa);
    defer reply.deinit();
    try a.list(.login, &.{host}, &reply.writer);
    try t.expectEqualSlices(u8, "\x0c\x00\x00\x00\x00", reply.written());
    const binding: Binding = .{ .session = "id", .hostkey = "host" };
    const auth = field("id") ++ "\x32".* ++ field("user") ++ field("ssh-connection") ++
        field("publickey") ++ "\x01".* ++ field("ecdsa-sha2-nistp384") ++ field("key");
    const request = field("key") ++ field(&auth) ++ field("");
    var p: Packet = .{ .bytes = &request };
    var buf: [256]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    try a.sign(&w, &p, &.{host}, binding);
    try t.expectEqualSlices(u8, &field("\x05"), w.buffered());
}

test "login requires session binding and SSHSIG requires an unbound connection" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .gpa = t.allocator, .master = @splat(1) };
    defer a.clear();
    const b: Binding = .{ .session = "0123456789abcdef0123456789abcdef", .hostkey = "host" };
    const auth = comptime field(b.session) ++ "\x32".* ++ field("user") ++ field("ssh-connection") ++
        field("publickey") ++ "\x01".* ++ field("ecdsa-sha2-nistp384") ++ field("key");
    const header = "SSHSIG".* ++ field("git") ++ field("") ++ field("sha512");
    const digest: [32]u8 = @splat(0);
    const sig = header ++ field(&(digest ++ digest));
    try checkSshSig(&("SSHSIG".* ++ field("file") ++ field("") ++ field("sha256") ++ field(&digest)));
    try t.expectError(error.InvalidLength, checkSshSig(&(header ++ field("short"))));
    try t.expectError(error.InvalidHash, checkSshSig(&(header ++ field(&digest))));
    try t.expectError(error.MissingNamespace, checkSshSig(&("SSHSIG".* ++ field(""))));
    try t.expectError(error.TrailingData, checkSshSig(&(sig ++ "x".*)));

    for ([_]Use{ .login, .sign }) |use| {
        try a.register(use, .p384, @splat(2), "key");
        inline for (.{ auth, sig, "raw".* }, 0..) |data, i| {
            const request = field("key") ++ field(&data) ++ field("");
            for ([_]?Binding{ b, null }) |binding| {
                var p: Packet = .{ .bytes = &request };
                var buf: [256]u8 = undefined;
                var w = Io.Writer.fixed(&buf);
                try a.sign(&w, &p, &.{}, binding);
                const ok = if (binding != null) use == .login and i == 0 else use == .sign and i == 1;
                try t.expectEqual(@as(u8, if (ok) 14 else 5), w.buffered()[4]);
            }
        }
        try t.expect(try a.remove(.{ .named = .{ .algo = .p384, .hash = @splat(2) } }));
    }
}

test "unbound connections see only signing keys and respect removal" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .gpa = t.allocator, .master = @splat(1) };
    defer a.clear();
    try a.register(.login, .p384, @splat(1), "login");
    try a.register(.sign, .p384, @splat(2), "key");

    const list = field("\x0b");
    const remove = field(&("\x12".* ++ field("key")));
    const sig = "SSHSIG".* ++ field("git") ++ field("") ++ field("sha256") ++ field(&@as([32]u8, @splat(0)));
    const sign = field(&("\x0d".* ++ field("key") ++ field(&sig) ++ field("")));
    var r = Io.Reader.fixed(&(list ++ remove ++ remove ++ sign ++ list));
    var buf: [128]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    try t.expectError(error.EndOfStream, a.exchange(&r, &w));
    const one = field(&("\x0c\x00\x00\x00\x01".* ++ field("key") ++ field("")));
    const empty = field("\x0c\x00\x00\x00\x00");
    try t.expectEqualSlices(u8, &(one ++ field("\x06") ++ field("\x05") ++ field("\x05") ++ empty), w.buffered());
}

test "clear rejects trailing data and succeeds on an empty agent" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .gpa = t.allocator, .master = @splat(1) };
    defer a.clear();
    try a.register(.login, .p384, @splat(2), "key");
    var buf: [32]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    var r = Io.Reader.fixed(&field("\x13x"));
    try t.expectError(error.TrailingData, a.exchange(&r, &w));
    try t.expectEqual(1, a.exposed.items.len);
    r = Io.Reader.fixed(&(field("\x13") ++ field("\x13")));
    try t.expectError(error.EndOfStream, a.exchange(&r, &w));
    try t.expectEqualSlices(u8, &(field("\x06") ++ field("\x06")), w.buffered());
    try t.expectEqual(0, a.exposed.items.len);
}

test "last returns a verified host's key before signing" {
    const t = std.testing;
    // The usual list of three identities must fit without allocating.
    var a: Agent = .{ .io = t.io, .gpa = t.failing_allocator, .master = @splat(1) };
    const query: Packet = .{ .bytes = &field("ecdsa-sha2-nistp384") };
    var p = query;
    var out: [keys_size]u8 = undefined;
    try t.expectError(error.NoVerifiedHost, a.handle(.last, &p, &out));

    const host = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(2));
    const session = "0123456789abcdef0123456789abcdef";
    const kind = field("ssh-ed25519");
    const pk = kind ++ field(&host.public_key.toBytes());
    const sig = kind ++ field(&(try host.sign(session, null)).toBytes());
    const bind = "\x1b".* ++ field("session-bind@openssh.com") ++ field(&pk) ++ field(session) ++ field(&sig) ++ "\x00".*;
    var r = Io.Reader.fixed(&(field(&bind) ++ field("\x0b")));
    var buf: [8192]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    try t.expectError(error.EndOfStream, a.exchange(&r, &w));

    p = query;
    var reply: Packet = .{ .bytes = try a.handle(.last, &p, &out) };
    try t.expectEqual(29, try reply.byte());
    try reply.expect(Action.last.extension());
    try t.expect(mem.startsWith(u8, reply.bytes, query.bytes));
    try t.expect(mem.find(u8, w.buffered(), reply.bytes) != null);

    p = .{ .bytes = &field("") };
    reply = .{ .bytes = try a.handle(.last, &p, &out) };
    try t.expectEqual(29, try reply.byte());
    try reply.expect(Action.last.extension());
    var wire: Packet = .{ .bytes = w.buffered() };
    try wire.expect(&.{6});
    var offered: Packet = .{ .bytes = try wire.string() };
    try t.expectEqual(12, try offered.byte());
    try t.expectEqual(algorithms.len, try offered.int());
    for (algorithms) |_| {
        try t.expectEqualSlices(u8, try offered.string(), try reply.string());
        _ = try offered.string(); // comment
    }
    try offered.end();
    try reply.end();
}

test "public lookup returns one key and rejects trailing data" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .gpa = t.allocator, .master = @splat(1) };
    const hash: [32]u8 = @splat(2);
    const request = comptime "\x1b".* ++ field(Action.public.extension()) ++ field("ecdsa-sha2-nistp384") ++ hash;
    var r = Io.Reader.fixed(&field(&request));
    var buf: [512]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    try a.exchange(&r, &w);

    var response = Io.Reader.fixed(w.buffered());
    var raw: [512]u8 = undefined;
    var reply = try receive(&response, &raw);
    try t.expectEqual(29, try reply.byte());
    try reply.expect(Action.public.extension());
    var expected = Io.Writer.fixed(&buf);
    const k = Key.derive(&a.master, &hash);
    try t.expectEqualSlices(u8, try k.public(.p384, &expected), reply.bytes);
    try t.expectEqual(0, a.exposed.items.len);

    r = Io.Reader.fixed(&field(&(request ++ "\x00".*)));
    w = Io.Writer.fixed(&buf);
    try a.exchange(&r, &w);
    try t.expectEqualSlices(u8, &field("\x1c"), w.buffered());
}

test "sign only authentication for this session, host and offered key" {
    const binding: Binding = .{ .session = "id", .hostkey = "host" };
    const auth = field("id") ++ "\x32".* ++ field("user") ++ field("ssh-connection");
    const signed = "\x01".* ++ field("algo") ++ field("key");
    const plain = auth ++ field("publickey") ++ signed;
    const bound = auth ++ field("publickey-hostbound-v00@openssh.com") ++ signed ++ field("host");
    try checkAuth(&plain, binding, "algo", "key");
    try checkAuth(&bound, binding, "algo", "key");
    try std.testing.expectError(error.UnexpectedField, checkAuth(&bound, .{ .session = "other", .hostkey = "host" }, "algo", "key"));
    try std.testing.expectError(error.UnexpectedField, checkAuth(&bound, .{ .session = "id", .hostkey = "other" }, "algo", "key"));
    try std.testing.expectError(error.UnexpectedField, checkAuth(&plain, binding, "algo", "other"));
    try std.testing.expectError(error.TrailingData, checkAuth(&(plain ++ field("extra")), binding, "algo", "key"));
    try std.testing.expectError(error.InvalidMethod, checkAuth(&(auth ++ field("other")), binding, "algo", "key"));
}

test "each offered algorithm signs and verifies the exact session" {
    const t = std.testing;
    var a: Agent = .{ .io = t.io, .gpa = t.allocator, .master = @splat(1) };
    const binding: Binding = .{ .session = "id", .hostkey = "host" };
    const auth = field("id") ++ "\x32".* ++ field("user") ++ field("ssh-connection") ++ field("publickey") ++ "\x01".*;
    const hash: [32]u8 = @splat(2);
    const k = Key.derive(&a.master, &hash);
    for (algorithms) |algo| {
        var pk_buf: [Key.public_size]u8 = undefined;
        var pub_out = Io.Writer.fixed(&pk_buf);
        const pk = try k.public(algo, &pub_out);
        const id: Identity = .{ .algo = algo, .hash = hash, .blob = pk };

        var request_buf: [8192]u8 = undefined;
        var request = Io.Writer.fixed(&request_buf);
        try ssh.writeString(&request, pk);
        const start = try ssh.startString(&request);
        try request.writeAll(&auth);
        try ssh.writeString(&request, algo.sshName());
        try ssh.writeString(&request, pk);
        ssh.endString(&request, start);
        const msg = request.buffered()[start..];
        try request.writeInt(u32, 0, .big);

        var p: Packet = .{ .bytes = request.buffered() };
        var buf: [5000]u8 = undefined;
        var w = Io.Writer.fixed(&buf);
        try a.sign(&w, &p, &.{id}, binding);
        var wire: Packet = .{ .bytes = w.buffered() };
        var reply: Packet = .{ .bytes = try wire.string() };
        try wire.end();
        try t.expectEqual(14, try reply.byte());
        const proof = try reply.string();
        try reply.end();
        try ssh.verifyHost(pk, proof, msg);
        if (ssh.verifyHost(pk, proof, "different")) |_| return error.AcceptedWrongSession else |_| {}
        buf[w.end - 1] ^= 1;
        if (ssh.verifyHost(pk, proof, msg)) |_| return error.AcceptedBadSignature else |_| {}
    }
}
