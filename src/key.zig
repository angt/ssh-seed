//! One named SSH identity, derived once for all requested algorithms.
const std = @import("std");
const ssh = @import("ssh.zig");
const mem = std.mem;
const Io = std.Io;
const Algo = ssh.Algo;
const P384 = ssh.P384;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const Key = @This();

pub const public_size = 3072;
pub const line_size = 4200;
pub const pem_size = 9216;
const private_size = 3200;
const suffix_size = 4 + 32 + 4 + 1 + P384.SecretKey.encoded_length;

prk: [Hkdf.prk_length]u8,

pub const Names = struct {
    hash: std.crypto.hash.sha2.Sha256 = .init(.{}),

    pub fn add(names: *Names, name: []const u8) void {
        names.hash.update(name);
        names.hash.update(&.{0});
    }
};

pub fn derive(master: *const [32]u8, name_hash: *const [32]u8) Key {
    var seed = Hkdf.extract(name_hash, master);
    defer std.crypto.secureZero(u8, &seed);
    return fromSeed(&seed);
}

fn fromSeed(seed: *const [32]u8) Key {
    return .{ .prk = Hkdf.extract("ssh-seed-v1", seed) };
}

pub fn deinit(k: *Key) void {
    std.crypto.secureZero(u8, &k.prk);
}

fn p384Key(k: *const Key, comptime label: []const u8) !P384.KeyPair {
    var retry_label = (label ++ "\x00").*;
    var candidate: P384.SecretKey = undefined;
    defer std.crypto.secureZero(u8, &candidate.bytes);

    for (0..255) |counter| {
        retry_label[label.len] = @intCast(counter);
        Hkdf.expand(&candidate.bytes, if (counter == 0) label else &retry_label, k.prk);
        P384.Curve.scalar.rejectNonCanonical(candidate.bytes, .big) catch continue;
        return P384.KeyPair.fromSecretKey(candidate) catch continue;
    }
    return error.KeyDerivationFailed;
}

const Operation = union(enum) {
    public,
    secret: *Io.Writer,
    sign: struct { io: Io, data: []const u8 },
};

/// Write the public blob and optionally its private suffix, or sign a message.
/// The caller owns the fixed buffers and wipes all private output.
fn write(k: *const Key, algo: Algo, out: *Io.Writer, op: Operation) !void {
    if (op != .sign) try ssh.writeString(out, algo.sshName());
    switch (algo) {
        .p384 => {
            var ec = try k.p384Key(Algo.p384.sshName());
            defer std.crypto.secureZero(u8, &ec.secret_key.bytes);
            if (op == .sign) return ssh.signEc(op.sign.io, out, &ec, op.sign.data);
            try ssh.writeString(out, "nistp384");
            try ssh.writeString(out, &ec.public_key.toUncompressedSec1());
            if (op == .secret) try ssh.writeMpint(op.secret, &ec.secret_key.bytes);
        },
        inline else => |hybrid| {
            const ed = hybrid == .@"mldsa44-ed25519";
            const name = comptime hybrid.sshName();
            var seeds: [64]u8 = undefined;
            defer std.crypto.secureZero(u8, &seeds);
            const pq_seed = seeds[0..32];
            Hkdf.expand(pq_seed, name ++ (if (ed) ":mldsa44" else ":mldsa87"), k.prk);
            var pq = try hybrid.mlDsa().KeyPair.generateDeterministic(pq_seed.*);
            defer std.crypto.secureZero(u8, mem.asBytes(&pq.secret_key));

            var ec = if (ed) blk: {
                const ed_seed = seeds[32..64];
                Hkdf.expand(ed_seed, name ++ ":ed25519", k.prk);
                break :blk try ssh.Ed25519.KeyPair.generateDeterministic(ed_seed.*);
            } else try k.p384Key(name ++ ":p384");
            defer std.crypto.secureZero(u8, mem.asBytes(&ec.secret_key));
            if (op == .sign) return ssh.signHybrid(op.sign.io, out, hybrid, &pq, &ec, op.sign.data);

            const point = if (ed) ec.public_key.toBytes() else ssh.field(&ec.public_key.toUncompressedSec1());
            try ssh.writeString(out, &(pq.public_key.toBytes() ++ point));
            if (op == .secret) {
                if (ed) return ssh.writeString(op.secret, &seeds);
                const start = try ssh.startString(op.secret);
                try op.secret.writeAll(pq_seed);
                try ssh.writeMpint(op.secret, &ec.secret_key.bytes);
                ssh.endString(op.secret, start);
            }
        },
    }
}

pub fn public(k: *const Key, algo: Algo, out: *Io.Writer) ![]const u8 {
    const start = out.end;
    try k.write(algo, out, .public);
    return out.buffered()[start..];
}

pub fn sign(k: *const Key, io: Io, algo: Algo, data: []const u8, out: *Io.Writer) !void {
    try k.write(algo, out, .{ .sign = .{ .io = io, .data = data } });
}

pub fn publicLine(algo: Algo, blob: []const u8, comment: []const u8, buf: []u8) ![]const u8 {
    const space = if (comment.len == 0) "" else " ";
    return std.fmt.bufPrint(buf, "{s} {b64}{s}{s}\n", .{ algo.sshName(), blob, space, comment }) catch
        return error.OutOfMemory;
}

pub fn privatePem(k: *const Key, algo: Algo, check: u32, comment: []const u8, buf: []u8) ![]const u8 {
    var raw_buf: [6400]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw_buf);
    var raw = Io.Writer.fixed(&raw_buf);
    try raw.writeAll("openssh-key-v1\x00");
    try ssh.writeString(&raw, "none");
    try ssh.writeString(&raw, "none");
    try ssh.writeString(&raw, "");
    try raw.writeInt(u32, 1, .big);

    // Every supported private record starts with the complete public blob.
    var suffix_buf: [suffix_size]u8 = undefined;
    defer std.crypto.secureZero(u8, &suffix_buf);
    var suffix = Io.Writer.fixed(&suffix_buf);
    const start = try ssh.startString(&raw);
    try k.write(algo, &raw, .{ .secret = &suffix });
    ssh.endString(&raw, start);
    const blob = raw.buffered()[start..];

    const offset = try ssh.startString(&raw);
    try raw.writeInt(u32, check, .big);
    try raw.writeInt(u32, check, .big);
    try raw.writeAll(blob);
    try raw.writeAll(suffix.buffered());
    // Preserve the original private section limit, including the comment length.
    if (raw.end - offset + 4 + comment.len > private_size) return error.OutOfMemory;
    try ssh.writeString(&raw, comment);
    const pad = (8 - (raw.end - offset) % 8) % 8;
    for (1..pad + 1) |i| try raw.writeByte(@intCast(i));
    ssh.endString(&raw, offset);

    const encoder = std.base64.standard.Encoder;
    var b64: [encoder.calcSize(raw_buf.len)]u8 = undefined;
    defer std.crypto.secureZero(u8, &b64);
    var lines = mem.window(u8, encoder.encode(&b64, raw.buffered()), 70, 70);
    var pem = Io.Writer.fixed(buf);
    try pem.writeAll("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    while (lines.next()) |line| try pem.print("{s}\n", .{line});
    try pem.writeAll("-----END OPENSSH PRIVATE KEY-----\n");
    return pem.buffered();
}

test "all algorithms deterministic public and private keys" {
    // Exported by the original CLI with a fixed OpenSSH check integer.
    const expected = [_][]const u8{
        "86f574b57a203597de24622bb12baef70b8534901307875000765eb94f8b7980",
        "461d0c8042dc7856c57d181d24e290f10727b41c54a61948df13b07d6a32375a",
        "0258980bf7a805610a005dbe9f61d211db2ea0c22a9519e8fa641659c3442107",
    };
    var names: Names = .{};
    names.add("work");
    names.add("test");
    const k = derive(&@splat(0x42), &names.hash.finalResult());
    for (ssh.algorithms, expected) |algo, digest| {
        var buf: [public_size]u8 = undefined;
        var w = Io.Writer.fixed(&buf);
        var pub1: [line_size]u8 = undefined;
        var pub2: [line_size]u8 = undefined;
        const k1 = try publicLine(algo, try k.public(algo, &w), "", &pub1);
        w.end = 0;
        const k2 = try publicLine(algo, try k.public(algo, &w), "test key", &pub2);
        try std.testing.expectFmt(k2, "{s} test key\n", .{k1[0 .. k1.len - 1]});
        try std.testing.expect(mem.startsWith(u8, k1, algo.sshName()));
        var pem_buf: [pem_size]u8 = undefined;
        defer std.crypto.secureZero(u8, &pem_buf);
        const pem = try k.privatePem(algo, 0x11223344, "test key", &pem_buf);
        var hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(pem, &hash, .{});
        try std.testing.expectFmt(digest, "{x}", .{hash});
    }
}

test "mldsa87-p384 encodes the point as an SSH string and the scalar as a positive mpint" {
    const cases = [_]struct { seed_suffix: u16, mpint_len: usize }{
        .{ .seed_suffix = 0, .mpint_len = 49 },
        .{ .seed_suffix = 1, .mpint_len = 48 },
        .{ .seed_suffix = 586, .mpint_len = 47 },
    };
    for (cases) |case| {
        var seed: [32]u8 = @splat(0);
        mem.writeInt(u16, seed[30..], case.seed_suffix, .big);
        var pub_buf: [public_size]u8 = undefined;
        var priv_buf: [suffix_size]u8 = undefined;
        var pub_blob = Io.Writer.fixed(&pub_buf);
        var priv_blob = Io.Writer.fixed(&priv_buf);
        const k = fromSeed(&seed);
        try k.write(.@"mldsa87-p384", &pub_blob, .{ .secret = &priv_blob });

        const p384 = try k.p384Key("ssh-mldsa87-p384:p384");
        const point = p384.public_key.toUncompressedSec1();
        var pub_blob_reader: ssh.Packet = .{ .bytes = pub_blob.buffered() };
        try pub_blob_reader.expect("ssh-mldsa87-p384");
        var parts: ssh.Packet = .{ .bytes = try pub_blob_reader.string() };
        const mldsa_public = try parts.take(2592);
        try parts.expect(&point);
        try parts.end();
        try pub_blob_reader.end();

        var private: ssh.Packet = .{ .bytes = priv_blob.buffered() };
        parts = .{ .bytes = try private.string() };
        const mldsa = try std.crypto.sign.mldsa.MLDSA87.KeyPair.generateDeterministic((try parts.take(32))[0..32].*);
        try std.testing.expectEqualSlices(u8, &mldsa.public_key.toBytes(), mldsa_public);
        const padded = [1]u8{0} ++ p384.secret_key.bytes;
        try parts.expect(padded[padded.len - case.mpint_len ..]);
        try parts.end();
        try private.end();
    }
}
