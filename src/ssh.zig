// SSH wire formats shared by host verification and user authentication.
const std = @import("std");
const crypto = std.crypto;
const Writer = std.Io.Writer;
const mem = std.mem;
pub const Ed25519 = crypto.sign.Ed25519;
pub const P384 = crypto.sign.ecdsa.EcdsaP384Sha384;

/// Agent preference order, also used by -x.
pub const Algo = enum {
    @"mldsa87-p384",
    @"mldsa44-ed25519",
    p384,

    pub fn sshName(self: Algo) []const u8 {
        return switch (self) {
            .p384 => "ecdsa-sha2-nistp384",
            inline else => |algo| "ssh-" ++ @tagName(algo),
        };
    }

    pub fn fromSshName(name: []const u8) !Algo {
        for (algorithms) |algo| if (mem.eql(u8, name, algo.sshName())) return algo;
        return error.UnsupportedAlgorithm;
    }

    pub fn mlDsa(comptime algo: Algo) type {
        return switch (algo) {
            .@"mldsa44-ed25519" => crypto.sign.mldsa.MLDSA44,
            .@"mldsa87-p384" => crypto.sign.mldsa.MLDSA87,
            .p384 => unreachable,
        };
    }
};

pub const algorithms = std.enums.values(Algo);

pub fn writeString(w: *Writer, bytes: []const u8) !void {
    try w.writeInt(u32, @intCast(bytes.len), .big);
    try w.writeAll(bytes);
}

/// A length-prefixed field assembled in place in a buffered packet.
pub fn startString(w: *Writer) !usize {
    try w.writeInt(u32, 0, .big);
    return w.end;
}

pub fn endString(w: *Writer, start: usize) void {
    mem.writeInt(u32, w.buffer[start - 4 ..][0..4], @intCast(w.end - start), .big);
}

pub fn writeMpint(w: *Writer, bytes: []const u8) !void {
    const n = mem.trimStart(u8, bytes, "\x00");
    const pad = n.len != 0 and n[0] >= 128;
    try w.writeInt(u32, @intCast(n.len + @intFromBool(pad)), .big);
    if (pad) try w.writeByte(0);
    try w.writeAll(n);
}

/// SSH string with a statically known size.
pub fn field(bytes: anytype) [4 + bytes.len]u8 {
    return mem.toBytes(mem.nativeToBig(u32, bytes.len)) ++ bytes.*;
}

pub const Packet = struct {
    bytes: []const u8,

    pub fn take(p: *Packet, len: usize) ![]const u8 {
        if (len > p.bytes.len) return error.ShortPacket;
        defer p.bytes = p.bytes[len..];
        return p.bytes[0..len];
    }

    pub fn byte(p: *Packet) !u8 {
        return (try p.take(1))[0];
    }

    pub fn int(p: *Packet) !u32 {
        return mem.readInt(u32, (try p.take(4))[0..4], .big);
    }

    pub fn string(p: *Packet) ![]const u8 {
        return p.take(try p.int());
    }

    pub fn expect(p: *Packet, expected: []const u8) !void {
        if (!mem.eql(u8, try p.string(), expected)) return error.UnexpectedField;
    }

    pub fn end(p: Packet) !void {
        if (p.bytes.len != 0) return error.TrailingData;
    }

    fn positive(p: *Packet) ![]const u8 {
        const n = try p.string();
        if (n.len == 0 or n[0] >= 128) return error.InvalidInteger;
        if (n[0] != 0) return n;
        if (n.len < 2 or n[1] < 128) return error.InvalidInteger;
        return n[1..];
    }
};

fn label(comptime algo: Algo) []const u8 {
    return switch (algo) {
        .@"mldsa44-ed25519" => "COMPSIG-MLDSA44-Ed25519-SHA512",
        .@"mldsa87-p384" => "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        else => unreachable,
    };
}

// draft-ietf-sshm-composite-sigs, empty application context.
const prefix = "CompositeAlgorithmSignatures2025";
fn composite(comptime algo: Algo, data: []const u8) [prefix.len + label(algo).len + 1 + 64]u8 {
    var hash: [64]u8 = undefined;
    crypto.hash.sha2.Sha512.hash(data, &hash, .{});
    const header = comptime prefix ++ label(algo) ++ "\x00";
    return header.* ++ hash;
}

pub fn signEc(io: std.Io, out: *Writer, kp: *const P384.KeyPair, msg: []const u8) !void {
    var noise: [P384.noise_length]u8 = undefined;
    try io.randomSecure(&noise);
    const sig = try kp.sign(msg, noise);
    try writeMpint(out, &sig.r);
    try writeMpint(out, &sig.s);
}

pub fn signHybrid(io: std.Io, out: *Writer, comptime algo: Algo, pq: anytype, ec: anytype, data: []const u8) !void {
    const msg = composite(algo, data);
    var noise: [32]u8 = undefined;
    try io.randomSecure(&noise);
    const sig = try pq.signWithContext(&msg, noise, label(algo));
    try out.writeAll(&sig.toBytes());
    if (algo == .@"mldsa87-p384") return signEc(io, out, ec, &msg);
    const ed = try ec.sign(&msg, null);
    try out.writeAll(&ed.toBytes());
}

fn verifyEd(pk: []const u8, sig: []const u8, msg: []const u8) !void {
    if (pk.len != 32 or sig.len != 64) return error.InvalidLength;
    const pubkey = try Ed25519.PublicKey.fromBytes(pk[0..32].*);
    try Ed25519.Signature.fromBytes(sig[0..64].*).verifyStrict(msg, pubkey);
}

fn verifyEc(comptime Ec: type, point: []const u8, sig: []const u8, msg: []const u8) !void {
    const pk = try Ec.PublicKey.fromSec1(point);
    try pk.p.rejectIdentity();
    var parts: Packet = .{ .bytes = sig };
    var signature: Ec.Signature = std.mem.zeroes(Ec.Signature);
    for ([_][]u8{ &signature.r, &signature.s }) |buf| {
        const x = try parts.positive();
        if (x.len > buf.len) return error.InvalidInteger;
        @memcpy(buf[buf.len - x.len ..], x);
    }
    try parts.end();
    try signature.verify(msg, pk);
}

fn verifyRsa(pk: *Packet, name: []const u8, sig: []const u8, msg: []const u8) !void {
    const rsa = crypto.Certificate.rsa;
    const exponent = try pk.positive();
    const modulus = try pk.positive();
    if (sig.len != modulus.len) return error.InvalidLength;
    inline for (.{ 256, 384, 512 }) |size| {
        if (modulus.len == size) {
            const public = try rsa.PublicKey.fromBytes(exponent, modulus);
            if (mem.eql(u8, name, "rsa-sha2-512"))
                return rsa.PKCS1v1_5Signature.verify(size, sig[0..size], msg, public, crypto.hash.sha2.Sha512);
            if (mem.eql(u8, name, "rsa-sha2-256"))
                return rsa.PKCS1v1_5Signature.verify(size, sig[0..size], msg, public, crypto.hash.sha2.Sha256);
        }
    }
    return error.UnsupportedAlgorithm;
}

fn verifyHybrid(comptime algo: Algo, raw: []const u8, sig: []const u8, msg: []const u8) !void {
    const Ml = algo.mlDsa();
    const pk_len = Ml.PublicKey.encoded_length;
    const sig_len = Ml.Signature.encoded_length;
    if (raw.len < pk_len or sig.len < sig_len) return error.InvalidLength;
    const pk = try Ml.PublicKey.fromBytes(raw[0..pk_len].*);
    const signature = try Ml.Signature.fromBytes(sig[0..sig_len].*);
    const m = composite(algo, msg);
    try signature.verifyWithContext(&m, pk, label(algo));
    if (algo == .@"mldsa44-ed25519")
        return verifyEd(raw[pk_len..], sig[sig_len..], &m);
    var ec: Packet = .{ .bytes = raw[pk_len..] };
    try verifyEc(P384, try ec.string(), sig[sig_len..], &m);
    try ec.end();
}

pub const Fingerprint = [50]u8;

pub fn fingerprint(hostkey: []const u8) Fingerprint {
    var digest: [32]u8 = undefined;
    crypto.hash.sha2.Sha256.hash(hostkey, &digest, .{});
    var encoded: [43]u8 = undefined;
    _ = std.base64.standard_no_pad.Encoder.encode(&encoded, &digest);
    return "SHA256:".* ++ encoded;
}

pub fn verifyHost(hostkey: []const u8, signature: []const u8, session: []const u8) !void {
    var pk: Packet = .{ .bytes = hostkey };
    var sig: Packet = .{ .bytes = signature };
    const kind = try pk.string();
    const name = try sig.string();
    const raw = try sig.string();
    try sig.end();
    if (mem.eql(u8, kind, "ssh-rsa")) {
        try verifyRsa(&pk, name, raw, session);
    } else if (!mem.eql(u8, kind, name)) {
        return error.InvalidAlgorithm;
    } else if (mem.eql(u8, kind, "ssh-ed25519")) {
        try verifyEd(try pk.string(), raw, session);
    } else if (mem.eql(u8, kind, "ecdsa-sha2-nistp256")) {
        try pk.expect("nistp256");
        try verifyEc(crypto.sign.ecdsa.EcdsaP256Sha256, try pk.string(), raw, session);
    } else switch (try Algo.fromSshName(kind)) {
        .p384 => {
            try pk.expect("nistp384");
            try verifyEc(P384, try pk.string(), raw, session);
        },
        inline else => |algo| try verifyHybrid(algo, try pk.string(), raw, session),
    }
    try pk.end();
}
