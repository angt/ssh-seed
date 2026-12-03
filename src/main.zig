const std = @import("std");
const builtin = @import("builtin");
const mem = std.mem;
const Ed25519 = std.crypto.sign.Ed25519;
const P384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const MLDSA44 = std.crypto.sign.mldsa.MLDSA44;
const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

const pub_line_buf_size = 4200;
const pem_buf_size = 9216;

const Algo = enum {
    mldsa44_ed25519,
    mldsa87_p384,
    p384,

    fn sshName(self: Algo) []const u8 {
        return switch (self) {
            .mldsa44_ed25519 => "ssh-mldsa44-ed25519",
            .mldsa87_p384 => "ssh-mldsa87-p384",
            .p384 => "ecdsa-sha2-nistp384",
        };
    }

    fn parse(arg: []const u8) ?Algo {
        if (mem.eql(u8, arg, "mldsa44-ed25519")) return .mldsa44_ed25519;
        if (mem.eql(u8, arg, "mldsa87-p384")) return .mldsa87_p384;
        if (mem.eql(u8, arg, "p384")) return .p384;
        return null;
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

fn appendSshMpint(list: *std.ArrayList(u8), bytes: []const u8) !void {
    var start: usize = 0;
    while (start < bytes.len and bytes[start] == 0) : (start += 1) {}
    const trimmed = bytes[start..];
    if (trimmed.len == 0) {
        try appendU32BE(list, 0);
        return;
    }
    const need_pad = (trimmed[0] & 0x80) != 0;
    try appendU32BE(list, @intCast(trimmed.len + @intFromBool(need_pad)));
    if (need_pad) try list.appendBounded(0);
    try list.appendSliceBounded(trimmed);
}

fn deriveP384KeyPair(prk: [HkdfSha256.prk_length]u8, label: []const u8) !struct {
    kp: P384.KeyPair,
    scalar: [48]u8,
} {
    var info_buf: [64]u8 = undefined;
    var counter: u8 = 0;
    while (counter < 255) : (counter += 1) {
        var info: std.ArrayList(u8) = .initBuffer(&info_buf);
        try info.appendSliceBounded(label);
        if (counter > 0) try info.appendBounded(counter);

        var scalar: [48]u8 = undefined;
        HkdfSha256.expand(&scalar, info.items, prk);
        if (P384.SecretKey.fromBytes(scalar)) |sk| {
            const kp = try P384.KeyPair.fromSecretKey(sk);
            return .{ .kp = kp, .scalar = scalar };
        } else |_| {
            std.crypto.secureZero(u8, &scalar);
        }
    }
    return error.KeyDerivationFailed;
}

fn buildKeyBlobs(
    algo: Algo,
    master_seed: [32]u8,
    pub_blob: *std.ArrayList(u8),
    priv_sec: ?*std.ArrayList(u8),
) !void {
    var prk = HkdfSha256.extract("ssh-seed-v1", &master_seed);
    defer std.crypto.secureZero(u8, &prk);

    const name = algo.sshName();

    switch (algo) {
        .mldsa44_ed25519 => {
            var mldsa_seed: [32]u8 = undefined;
            var ed_seed: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &mldsa_seed);
            defer std.crypto.secureZero(u8, &ed_seed);

            HkdfSha256.expand(&mldsa_seed, "ssh-mldsa44-ed25519:mldsa44", prk);
            HkdfSha256.expand(&ed_seed, "ssh-mldsa44-ed25519:ed25519", prk);

            var mldsa_kp = try MLDSA44.KeyPair.generateDeterministic(mldsa_seed);
            defer std.crypto.secureZero(u8, mem.asBytes(&mldsa_kp.secret_key));
            var ed_kp = try Ed25519.KeyPair.generateDeterministic(ed_seed);
            defer std.crypto.secureZero(u8, mem.asBytes(&ed_kp.secret_key));

            const mldsa_pk = mldsa_kp.public_key.toBytes();
            const ed_pk = ed_kp.public_key.toBytes();
            var pub_concat: [mldsa_pk.len + ed_pk.len]u8 = undefined;
            @memcpy(pub_concat[0..mldsa_pk.len], &mldsa_pk);
            @memcpy(pub_concat[mldsa_pk.len..], &ed_pk);

            try appendSshBytes(pub_blob, name);
            try appendSshBytes(pub_blob, &pub_concat);

            if (priv_sec) |ps| {
                var priv_concat: [64]u8 = undefined;
                defer std.crypto.secureZero(u8, &priv_concat);
                @memcpy(priv_concat[0..32], &mldsa_seed);
                @memcpy(priv_concat[32..64], &ed_seed);

                try appendSshBytes(ps, name);
                try appendSshBytes(ps, &pub_concat);
                try appendSshBytes(ps, &priv_concat);
            }
        },
        .mldsa87_p384 => {
            var mldsa_seed: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &mldsa_seed);
            HkdfSha256.expand(&mldsa_seed, "ssh-mldsa87-p384:mldsa87", prk);

            var mldsa_kp = try MLDSA87.KeyPair.generateDeterministic(mldsa_seed);
            defer std.crypto.secureZero(u8, mem.asBytes(&mldsa_kp.secret_key));

            var p384 = try deriveP384KeyPair(prk, "ssh-mldsa87-p384:p384");
            defer std.crypto.secureZero(u8, &p384.scalar);
            defer std.crypto.secureZero(u8, mem.asBytes(&p384.kp.secret_key));

            const mldsa_pk = mldsa_kp.public_key.toBytes();
            const p384_pk = p384.kp.public_key.toUncompressedSec1();
            var pub_concat: [mldsa_pk.len + p384_pk.len]u8 = undefined;
            @memcpy(pub_concat[0..mldsa_pk.len], &mldsa_pk);
            @memcpy(pub_concat[mldsa_pk.len..], &p384_pk);

            try appendSshBytes(pub_blob, name);
            try appendSshBytes(pub_blob, &pub_concat);

            if (priv_sec) |ps| {
                var priv_concat: [32 + 48]u8 = undefined;
                defer std.crypto.secureZero(u8, &priv_concat);
                @memcpy(priv_concat[0..32], &mldsa_seed);
                @memcpy(priv_concat[32..80], &p384.scalar);

                try appendSshBytes(ps, name);
                try appendSshBytes(ps, &pub_concat);
                try appendSshBytes(ps, &priv_concat);
            }
        },
        .p384 => {
            var p384 = try deriveP384KeyPair(prk, "ecdsa-sha2-nistp384");
            defer std.crypto.secureZero(u8, &p384.scalar);
            defer std.crypto.secureZero(u8, mem.asBytes(&p384.kp.secret_key));

            const q = p384.kp.public_key.toUncompressedSec1();

            try appendSshBytes(pub_blob, name);
            try appendSshBytes(pub_blob, "nistp384");
            try appendSshBytes(pub_blob, &q);

            if (priv_sec) |ps| {
                try appendSshBytes(ps, name);
                try appendSshBytes(ps, "nistp384");
                try appendSshBytes(ps, &q);
                try appendSshMpint(ps, &p384.scalar);
            }
        },
    }
}

fn formatPublicKey(algo: Algo, master_seed: [32]u8, comment: []const u8, out_buf: []u8) ![]const u8 {
    var pub_blob_buf: [3072]u8 = undefined;
    var pub_blob: std.ArrayList(u8) = .initBuffer(&pub_blob_buf);
    try buildKeyBlobs(algo, master_seed, &pub_blob, null);

    var b64_buf: [4096]u8 = undefined;
    const b64 = std.base64.standard.Encoder.encode(&b64_buf, pub_blob.items);

    var line: std.ArrayList(u8) = .initBuffer(out_buf);
    try line.appendSliceBounded(algo.sshName());
    try line.appendBounded(' ');
    try line.appendSliceBounded(b64);
    if (comment.len != 0) {
        try line.appendBounded(' ');
        try line.appendSliceBounded(comment);
    }
    try line.appendBounded('\n');
    return line.items;
}

fn formatPrivateKeyPem(
    algo: Algo,
    master_seed: [32]u8,
    checkint: u32,
    comment: []const u8,
    out_buf: []u8,
) ![]const u8 {
    var pub_blob_buf: [3072]u8 = undefined;
    var pub_blob: std.ArrayList(u8) = .initBuffer(&pub_blob_buf);

    var priv_sec_buf: [3200]u8 = undefined;
    defer std.crypto.secureZero(u8, &priv_sec_buf);
    var priv_sec: std.ArrayList(u8) = .initBuffer(&priv_sec_buf);

    try appendU32BE(&priv_sec, checkint);
    try appendU32BE(&priv_sec, checkint);
    try buildKeyBlobs(algo, master_seed, &pub_blob, &priv_sec);
    try appendSshBytes(&priv_sec, comment);

    const pad_len = (8 - (priv_sec.items.len % 8)) % 8;
    var pad_i: u8 = 1;
    while (pad_i <= pad_len) : (pad_i += 1) {
        try priv_sec.appendBounded(pad_i);
    }

    var raw_buf: [6400]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw_buf);
    var raw: std.ArrayList(u8) = .initBuffer(&raw_buf);

    try raw.appendSliceBounded("openssh-key-v1\x00");
    try appendSshBytes(&raw, "none");
    try appendSshBytes(&raw, "none");
    try appendSshBytes(&raw, "");
    try appendU32BE(&raw, 1);
    try appendSshBytes(&raw, pub_blob.items);
    try appendSshBytes(&raw, priv_sec.items);

    var b64_buf: [8600]u8 = undefined;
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

    var algo: Algo = .mldsa44_ed25519;
    var want_private = false;
    var comment: []const u8 = "";

    var args_it = try init.minimal.args.iterateAllocator(init.gpa);
    defer args_it.deinit();
    _ = args_it.next();
    while (args_it.next()) |arg| {
        if (mem.eql(u8, arg, "private")) {
            want_private = true;
        } else if (mem.eql(u8, arg, "-C")) {
            comment = args_it.next() orelse return error.MissingComment;
            if (mem.findAny(u8, comment, "\r\n") != null) return error.InvalidComment;
        } else if (Algo.parse(arg)) |parsed| {
            algo = parsed;
        } else {
            return error.InvalidArgument;
        }
    }

    var master_seed = try readExact32(io, std.Io.File.stdin());
    defer std.crypto.secureZero(u8, &master_seed);

    const stdout = std.Io.File.stdout();

    if (!want_private) {
        var out_buf: [pub_line_buf_size]u8 = undefined;
        const line = try formatPublicKey(algo, master_seed, comment, &out_buf);
        try stdout.writeStreamingAll(io, line);
        return;
    }

    var checkint_bytes: [4]u8 = undefined;
    io.random(&checkint_bytes);
    const checkint = mem.readInt(u32, &checkint_bytes, .big);

    var pem_buf: [pem_buf_size]u8 = undefined;
    defer std.crypto.secureZero(u8, &pem_buf);

    const pem = try formatPrivateKeyPem(algo, master_seed, checkint, comment, &pem_buf);
    try stdout.writeStreamingAll(io, pem);
}

test "all algorithms deterministic public and private keys" {
    const seed: [32]u8 = @splat(0x42);
    const algos = [_]Algo{ .mldsa44_ed25519, .mldsa87_p384, .p384 };

    for (algos) |algo| {
        var pub1: [pub_line_buf_size]u8 = undefined;
        var pub2: [pub_line_buf_size]u8 = undefined;
        const k1 = try formatPublicKey(algo, seed, "", &pub1);
        const k2 = try formatPublicKey(algo, seed, "test key", &pub2);
        try std.testing.expectFmt(k2, "{s} test key\n", .{k1[0 .. k1.len - 1]});
        try std.testing.expect(mem.startsWith(u8, k1, algo.sshName()));

        var pem_buf: [pem_buf_size]u8 = undefined;
        defer std.crypto.secureZero(u8, &pem_buf);
        const pem = try formatPrivateKeyPem(algo, seed, 0x11223344, "test key", &pem_buf);
        try std.testing.expect(mem.startsWith(u8, pem, "-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        try std.testing.expect(mem.endsWith(u8, pem, "-----END OPENSSH PRIVATE KEY-----\n"));
    }
}
