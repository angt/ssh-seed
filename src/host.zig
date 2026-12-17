const std = @import("std");
const ssh = @import("ssh.zig");
const Io = std.Io;
const mem = std.mem;
const net = Io.net;
const ecc = std.crypto.ecc;
const hybrid = std.crypto.kem.hybrid;
const field = ssh.field;
const append = @import("main.zig").appendSshBytes;

pub fn fetch(io: Io, target: []const u8) !ssh.Fingerprint {
    var done: Io.Event = .unset;
    var task = try io.concurrent(lookup, .{ io, target, &done });
    errdefer _ = task.cancel(io) catch {};
    try done.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } });
    return task.await(io);
}

fn connect(io: Io, target: []const u8) !net.Stream {
    var buf: [512]u8 = undefined;
    const uri = try std.Uri.parse(try mem.print(&buf, "ssh://{s}", .{target}));
    const host = (uri.host orelse return error.MissingHost).percent_encoded;
    const port = uri.port orelse 22;
    if (port == 0) return error.InvalidPort;
    if (mem.findAny(u8, target, "/?#") != null) return error.InvalidArgument;
    const addr = if (mem.cutScalarLast(u8, target, '@')) |parts| blk: {
        const user, const address = parts;
        if (user.len == 0 or mem.findAny(u8, user, ":@") != null) return error.InvalidArgument;
        break :blk address;
    } else target;

    const opts: net.IpAddress.ConnectOptions = .{ .mode = .stream };
    if (host[0] != '[') return (try net.HostName.init(host)).connect(io, port, opts);
    var ip = try net.IpAddress.parseLiteral(addr);
    ip.setPort(port);
    return ip.connect(io, opts);
}

fn lookup(io: Io, target: []const u8, done: *Io.Event) !ssh.Fingerprint {
    defer done.set(io);
    const stream = try connect(io, target);
    defer stream.close(io);
    var rb: [35000 - 4]u8 = undefined;
    var wb: [2304]u8 = undefined; // KEXINIT and the largest hybrid request
    var reader = stream.reader(io, &rb);
    var writer = stream.writer(io, &wb);
    return exchange(io, &reader.interface, &writer.interface);
}

const kex = .{
    .@"mlkem768x25519-sha256" = .mlkem768_x25519,
    .@"mlkem768nistp256-sha256" = .mlkem768_p256,
    .@"mlkem1024nistp384-sha384" = .mlkem1024_p384,
    .@"curve25519-sha256" = .x25519,
    .@"curve25519-sha256@libssh.org" = .x25519,
    .@"ecdh-sha2-nistp256" = .p256,
    .@"ecdh-sha2-nistp384" = .p384,
};
const methods = std.meta.fieldNames(@TypeOf(kex));

// Discovery only. Never use these fixed public values for a session.
fn point(comptime Curve: type) [1 + 2 * Curve.scalar.encoded_length]u8 {
    const g = Curve.basePoint;
    return "\x04".* ++ g.x.toBytes(.big) ++ g.y.toBytes(.big);
}

fn sendInit(io: Io, w: *Io.Writer, method: []const u8) !void {
    inline for (methods) |name| if (mem.eql(u8, method, name)) {
        // Hybrid public keys are encoded as KEM || ECDH.
        const q = switch (@field(kex, name)) {
            .mlkem768_x25519 => (try hybrid.MlKem768X25519.KeyPair.generate(io)).public_key.bytes,
            .mlkem768_p256 => (try hybrid.MlKem768P256.KeyPair.generate(io)).public_key.bytes,
            .mlkem1024_p384 => (try hybrid.MlKem1024P384.KeyPair.generate(io)).public_key.bytes,
            .x25519 => comptime ecc.Curve25519.basePoint.toBytes(),
            .p256 => comptime point(ecc.P256),
            .p384 => comptime point(ecc.P384),
            else => unreachable,
        };
        return send(io, w, &("\x1e".* ++ field(&q)));
    };
    unreachable;
}

fn send(io: Io, w: *Io.Writer, payload: []const u8) !void {
    const pad = 11 - payload.len % 8; // 5-byte header, 4..11 bytes of padding
    try w.writeInt(u32, @intCast(1 + payload.len + pad), .big);
    try w.writeByte(@intCast(pad));
    try w.writeAll(payload);
    io.random(try w.writableSlice(pad));
}

// Bytes left after the message number, with and without padding.
fn header(r: *Io.Reader, expected: ?u8) !struct { remaining: usize, payload: usize } {
    while (true) {
        const n = try r.takeInt(u32, .big);
        if (n < 12 or n > r.buffer.len or n % 8 != 4) return error.InvalidLength;
        const pad = try r.takeByte();
        const msg = try r.takeByte();
        if (pad < 4 or pad >= n - 1) return error.InvalidPadding;
        if (expected == null or msg == expected) return .{ .remaining = n - 2, .payload = n - 2 - pad };
        switch (msg) {
            1 => return error.Disconnected,
            2, 4 => try r.discardAll(n - 2), // SSH_MSG_IGNORE, SSH_MSG_DEBUG
            else => return error.UnexpectedMessage,
        }
    }
}

// Return the client's first match and whether the server guessed it.
fn choose(client: anytype, server: []const u8) !struct { []const u8, bool } {
    for (client) |name| {
        var offered = mem.splitScalar(u8, server, ',');
        while (offered.next()) |item| {
            if (mem.eql(u8, name, item)) return .{ name, item.ptr == server.ptr };
        }
    }
    return error.UnsupportedAlgorithm;
}

fn exchange(io: Io, r: *Io.Reader, w: *Io.Writer) !ssh.Fingerprint {
    try w.writeAll("SSH-2.0-ssh_seed\r\n");
    try w.flush();

    for (0..64) |_| {
        const line = try r.takeSentinel('\n');
        if (!mem.startsWith(u8, line, "SSH-")) continue;
        const id = mem.cutSuffix(u8, line, "\r") orelse line;
        const software = mem.cutPrefix(u8, id, "SSH-2.0-") orelse
            mem.cutPrefix(u8, id, "SSH-1.99-") orelse return error.InvalidVersion;
        if (line.len >= 255 or software.len == 0 or mem.findAny(u8, software, "\x00\r") != null)
            return error.InvalidVersion;
        break;
    } else return error.InvalidVersion;

    const init = try header(r, 20); // SSH_MSG_KEXINIT
    var offer: ssh.Packet = .{ .bytes = (try r.take(init.remaining))[0..init.payload] };
    _ = try offer.take(16); // cookie
    const method, const guessed_method = try choose(methods, try offer.string());
    const key, const guessed_key = try choose(ssh.host_keys, try offer.string());

    var buf: [512]u8 = undefined;
    var hello: std.ArrayList(u8) = .initBuffer(&buf);
    try hello.appendBounded(20);
    io.random(try hello.addManyAsSliceBounded(16));
    try append(&hello, method);
    try append(&hello, key);
    // We stop before NEWKEYS. Take the first cipher, MAC and compression in each direction.
    for (0..6) |_| {
        const name = mem.sliceTo(try offer.string(), ',');
        if (name.len == 0 or name.len > 64) return error.InvalidAlgorithm;
        try append(&hello, name);
    }
    for (0..2) |_| _ = try offer.string();
    @memset(try hello.addManyAsSliceBounded(13), 0); // empty languages, no guess, reserved

    const follows = try offer.byte() != 0;
    _ = try offer.int();
    try offer.end();

    try send(io, w, hello.items);
    try sendInit(io, w, method);
    try w.flush();

    if (follows and !(guessed_method and guessed_key)) try r.discardAll((try header(r, null)).remaining);
    const reply = try header(r, 31); // SSH_MSG_KEX_ECDH_REPLY or SSH_MSG_KEX_HYBRID_REPLY
    if (reply.payload < 4) return error.InvalidLength;
    const len = try r.takeInt(u32, .big);
    if (len == 0 or len > reply.payload - 4) return error.InvalidLength;
    const blob = try r.take(len);
    try ssh.checkHostKey(blob, key);
    return ssh.fingerprint(blob);
}

test "hash only the host key blob, without waiting for the rest of the reply" {
    const t = std.testing;
    const pk = field("ssh-ed25519") ++ field("0123456789abcdef0123456789abcdef");
    const offer = [_]u8{20} ++ @as([16]u8, @splat(1)) ++ field("curve25519-sha256") ++ field("ssh-ed25519") ++
        field("a,b") ++ field("b,a") ++ field("c,d") ++ field("d,c") ++
        field("none") ++ field("none") ++ @as([13]u8, @splat(0));
    const reply = [_]u8{31} ++ field(&pk) ++ field("ephemeral") ++ field("signature");
    var buf: [1024]u8 = undefined;
    var server = Io.Writer.fixed(&buf);
    try server.writeAll("Welcome\r\nSSH-2.0-test\r\n");
    try send(t.io, &server, "\x02\x00\x00\x00\x00");
    try send(t.io, &server, &offer);
    const end = server.buffered().len + 6 + 4 + pk.len;
    try send(t.io, &server, &reply);
    var r = Io.Reader.fixed(buf[0..end]);
    var out: [1024]u8 = undefined;
    var w = Io.Writer.fixed(&out);
    try t.expectEqual(ssh.fingerprint(&pk), try exchange(t.io, &r, &w));
    const transport = field("a") ++ field("b") ++ field("c") ++ field("d");
    try t.expect(mem.find(u8, w.buffered(), &transport) != null);
}

test "hybrid key exchange preference and wire sizes" {
    const t = std.testing;
    const method, const guessed = try choose(methods, "curve25519-sha256,mlkem768x25519-sha256");
    try t.expectEqualStrings("mlkem768x25519-sha256", method);
    try t.expect(!guessed);
    const key, _ = try choose(ssh.host_keys, "ssh-mldsa87-p384");
    try t.expectEqualStrings("ssh-mldsa87-p384", key);

    var buf: [2048]u8 = undefined;
    for (methods, [_]usize{ 1216, 1249, 1665, 32, 32, 65, 97 }) |name, size| {
        var w = Io.Writer.fixed(&buf);
        try sendInit(t.io, &w, name);
        var r = Io.Reader.fixed(w.buffered());
        const init = try header(&r, 30);
        try t.expectEqual(size + 4, init.payload);
        try t.expectEqual(size, try r.takeInt(u32, .big));
    }
}

test "reject malformed packet headers" {
    const t = std.testing;
    var r = Io.Reader.fixed("\xff\xff\xff\xfc");
    try t.expectError(error.InvalidLength, header(&r, 20));
    r = .fixed("\x00\x00\x00\x0c\x0b0123456789a");
    try t.expectError(error.InvalidPadding, header(&r, 20));
}

test "choose whole names in client order" {
    try std.testing.expectError(error.UnsupportedAlgorithm, choose(ssh.host_keys, "ssh-ed25519-cert-v01@openssh.com"));
    const name, const guessed = try choose(ssh.host_keys, "rsa-sha2-512,ssh-ed25519");
    try std.testing.expectEqualStrings("ssh-ed25519", name);
    try std.testing.expect(!guessed);
}
