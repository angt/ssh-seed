const std = @import("std");
const builtin = @import("builtin");
const mem = std.mem;
const Ed25519 = std.crypto.sign.Ed25519;
const MLDSA44 = std.crypto.sign.mldsa.MLDSA44;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

const key_type = "ssh-mldsa44-ed25519";

const pub_line_buf_size = 2200;
const pem_buf_size = 6144;

const Seeds = struct {
    mldsa: [32]u8,
    ed25519: [32]u8,

    fn zero(self: *Seeds) void {
        std.crypto.secureZero(u8, &self.mldsa);
        std.crypto.secureZero(u8, &self.ed25519);
    }
};

fn appendU32BE(list: *std.ArrayList(u8), v: u32) !void {
    var b: [4]u8 = undefined;
    mem.writeInt(u32, &b, v, .big);
    try list.appendSliceBounded(&b);
}

fn appendSshBytes(list: *std.ArrayList(u8), bytes: []const u8) !void {
    try appendU32BE(list, @intCast(bytes.len));
    try list.appendSliceBounded(bytes);
}

fn deriveSeeds(master_seed: [32]u8) Seeds {
    var prk = HkdfSha256.extract("ssh-mldsa44-ed25519-v1", &master_seed);
    defer std.crypto.secureZero(u8, &prk);

    var seeds: Seeds = undefined;
    HkdfSha256.expand(&seeds.mldsa, "mldsa44", prk);
    HkdfSha256.expand(&seeds.ed25519, "ed25519", prk);
    return seeds;
}

fn derivePubConcat(seeds: Seeds) ![MLDSA44.PublicKey.encoded_length + Ed25519.PublicKey.encoded_length]u8 {
    var mldsa_kp = try MLDSA44.KeyPair.generateDeterministic(seeds.mldsa);
    defer std.crypto.secureZero(u8, mem.asBytes(&mldsa_kp.secret_key));

    var ed_kp = try Ed25519.KeyPair.generateDeterministic(seeds.ed25519);
    defer std.crypto.secureZero(u8, mem.asBytes(&ed_kp.secret_key));

    const mldsa_pk = mldsa_kp.public_key.toBytes();
    const ed_pk = ed_kp.public_key.toBytes();

    var pub_concat: [mldsa_pk.len + ed_pk.len]u8 = undefined;
    @memcpy(pub_concat[0..mldsa_pk.len], &mldsa_pk);
    @memcpy(pub_concat[mldsa_pk.len..], &ed_pk);
    return pub_concat;
}

fn formatPublicKey(master_seed: [32]u8, comment: []const u8, out_buf: []u8) ![]const u8 {
    var seeds = deriveSeeds(master_seed);
    defer seeds.zero();

    const pub_concat = try derivePubConcat(seeds);

    var pub_blob_buf: [2048]u8 = undefined;
    var pub_blob: std.ArrayList(u8) = .initBuffer(&pub_blob_buf);
    try appendSshBytes(&pub_blob, key_type);
    try appendSshBytes(&pub_blob, &pub_concat);

    var b64_buf: [2048]u8 = undefined;
    const b64 = std.base64.standard.Encoder.encode(&b64_buf, pub_blob.items);

    var line: std.ArrayList(u8) = .initBuffer(out_buf);
    try line.appendSliceBounded(key_type);
    try line.appendBounded(' ');
    try line.appendSliceBounded(b64);
    if (comment.len > 0) {
        try line.appendBounded(' ');
        try line.appendSliceBounded(comment);
    }
    try line.appendBounded('\n');
    return line.items;
}

fn formatPrivateKeyPem(
    master_seed: [32]u8,
    comment: []const u8,
    checkint: u32,
    out_buf: []u8,
) ![]const u8 {
    var seeds = deriveSeeds(master_seed);
    defer seeds.zero();

    const pub_concat = try derivePubConcat(seeds);

    var pub_blob_buf: [2048]u8 = undefined;
    var pub_blob: std.ArrayList(u8) = .initBuffer(&pub_blob_buf);
    try appendSshBytes(&pub_blob, key_type);
    try appendSshBytes(&pub_blob, &pub_concat);

    var priv_concat: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &priv_concat);
    @memcpy(priv_concat[0..32], &seeds.mldsa);
    @memcpy(priv_concat[32..64], &seeds.ed25519);

    var priv_sec_buf: [2048]u8 = undefined;
    defer std.crypto.secureZero(u8, &priv_sec_buf);
    var priv_sec: std.ArrayList(u8) = .initBuffer(&priv_sec_buf);

    try appendU32BE(&priv_sec, checkint);
    try appendU32BE(&priv_sec, checkint);
    try appendSshBytes(&priv_sec, key_type);
    try appendSshBytes(&priv_sec, &pub_concat);
    try appendSshBytes(&priv_sec, &priv_concat);
    try appendSshBytes(&priv_sec, comment);

    const pad_len = (8 - (priv_sec.items.len % 8)) % 8;
    var pad_i: u8 = 1;
    while (pad_i <= pad_len) : (pad_i += 1) {
        try priv_sec.appendBounded(pad_i);
    }

    var raw_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw_buf);
    var raw: std.ArrayList(u8) = .initBuffer(&raw_buf);

    try raw.appendSliceBounded("openssh-key-v1\x00");
    try appendSshBytes(&raw, "none");
    try appendSshBytes(&raw, "none");
    try appendSshBytes(&raw, "");
    try appendU32BE(&raw, 1);
    try appendSshBytes(&raw, pub_blob.items);
    try appendSshBytes(&raw, priv_sec.items);

    var b64_buf: [5600]u8 = undefined;
    defer std.crypto.secureZero(u8, &b64_buf);
    const b64 = std.base64.standard.Encoder.encode(&b64_buf, raw.items);

    var pem: std.ArrayList(u8) = .initBuffer(out_buf);
    try pem.appendSliceBounded("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    var idx: usize = 0;
    while (idx < b64.len) {
        const end = @min(idx + 70, b64.len);
        try pem.appendSliceBounded(b64[idx..end]);
        try pem.appendBounded('\n');
        idx = end;
    }
    try pem.appendSliceBounded("-----END OPENSSH PRIVATE KEY-----\n");
    return pem.items;
}

fn readExact32(io: std.Io, file: std.Io.File) ![32]u8 {
    var buf: [32]u8 = undefined;
    var r = file.readerStreaming(io, &.{});
    try r.interface.readSliceAll(&buf);
    return buf;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;

    if (builtin.os.tag != .windows) {
        std.posix.setrlimit(.CORE, .{ .cur = 0, .max = 0 }) catch {};
    }

    var want_private = false;
    var args_it = init.minimal.args.iterate();
    _ = args_it.next();
    if (args_it.next()) |arg1| {
        if (mem.eql(u8, arg1, "private")) {
            want_private = true;
        } else {
            return error.InvalidArgument;
        }
    }

    const comment = init.environ_map.get("USER") orelse "";

    var master_seed = try readExact32(io, std.Io.File.stdin());
    defer std.crypto.secureZero(u8, &master_seed);

    const stdout = std.Io.File.stdout();

    if (!want_private) {
        var out_buf: [pub_line_buf_size]u8 = undefined;
        const line = try formatPublicKey(master_seed, comment, &out_buf);
        try stdout.writeStreamingAll(io, line);
        return;
    }

    var checkint_bytes: [4]u8 = undefined;
    io.random(&checkint_bytes);
    const checkint = mem.readInt(u32, &checkint_bytes, .big);

    var pem_buf: [pem_buf_size]u8 = undefined;
    defer std.crypto.secureZero(u8, &pem_buf);

    const pem = try formatPrivateKeyPem(master_seed, comment, checkint, &pem_buf);
    try stdout.writeStreamingAll(io, pem);
}

test "deterministic public key" {
    const seed: [32]u8 = @splat(0x42);
    var buf1: [pub_line_buf_size]u8 = undefined;
    var buf2: [pub_line_buf_size]u8 = undefined;

    const k1 = try formatPublicKey(seed, "test", &buf1);
    const k2 = try formatPublicKey(seed, "test", &buf2);

    try std.testing.expectEqualStrings(k1, k2);
    try std.testing.expect(mem.startsWith(u8, k1, key_type ++ " "));
}

test "private key PEM framing" {
    const seed: [32]u8 = @splat(0x42);
    var buf: [pem_buf_size]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);

    const pem = try formatPrivateKeyPem(seed, "", 0x11223344, &buf);
    try std.testing.expect(mem.startsWith(u8, pem, "-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    try std.testing.expect(mem.endsWith(u8, pem, "-----END OPENSSH PRIVATE KEY-----\n"));
}
