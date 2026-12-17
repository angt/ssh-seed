const std = @import("std");
const agent = @import("agent.zig");
const input = @import("seed.zig");
const ssh = @import("ssh.zig");
const rsa = @import("rsa4096.zig");
const mem = std.mem;
const Ed25519 = std.crypto.sign.Ed25519;
const P384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const MLDSA44 = std.crypto.sign.mldsa.MLDSA44;
const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

const has_posix = input.has_posix;
const pub_line_buf_size = 4200;
const pem_buf_size = 9216;

pub const Algo = enum {
    mldsa44_ed25519,
    mldsa87_p384,
    p384,
    rsa4096,

    pub fn sshName(self: Algo) []const u8 {
        return switch (self) {
            .mldsa44_ed25519 => "ssh-mldsa44-ed25519",
            .mldsa87_p384 => "ssh-mldsa87-p384",
            .p384 => "ecdsa-sha2-nistp384",
            .rsa4096 => "ssh-rsa",
        };
    }

    fn parse(arg: []const u8) ?Algo {
        if (mem.eql(u8, arg, "mldsa44-ed25519")) return .mldsa44_ed25519;
        if (mem.eql(u8, arg, "mldsa87-p384")) return .mldsa87_p384;
        if (mem.eql(u8, arg, "p384")) return .p384;
        if (mem.eql(u8, arg, "rsa4096")) return .rsa4096;
        return null;
    }
};

pub fn appendU32BE(list: *std.ArrayList(u8), v: u32) !void {
    var b: [4]u8 = undefined;
    mem.writeInt(u32, &b, v, .big);
    try list.appendSliceBounded(&b);
}

pub fn appendSshBytes(list: *std.ArrayList(u8), bytes: []const u8) !void {
    try appendU32BE(list, @intCast(bytes.len));
    try list.appendSliceBounded(bytes);
}

pub fn appendSshMpint(list: *std.ArrayList(u8), bytes: []const u8) !void {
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

fn deriveP384KeyPair(prk: [HkdfSha256.prk_length]u8, comptime label: []const u8) !P384.KeyPair {
    var retry_label: [label.len + 1]u8 = undefined;
    @memcpy(retry_label[0..label.len], label);
    var candidate: P384.SecretKey = undefined;
    defer std.crypto.secureZero(u8, &candidate.bytes);

    for (0..255) |counter| {
        retry_label[label.len] = @intCast(counter);
        HkdfSha256.expand(&candidate.bytes, if (counter == 0) label else &retry_label, prk);
        P384.Curve.scalar.rejectNonCanonical(candidate.bytes, .big) catch continue;
        return P384.KeyPair.fromSecretKey(candidate) catch continue;
    }
    return error.KeyDerivationFailed;
}

pub const Names = struct {
    hash: std.crypto.hash.sha2.Sha256 = .init(.{}),

    pub fn add(names: *Names, name: []const u8) void {
        names.hash.update(name);
        names.hash.update(&.{0});
    }
};

pub fn deriveSeed(master: *const [32]u8, name_hash: *const [32]u8) [32]u8 {
    return HkdfSha256.extract(name_hash, master);
}

const Operation = union(enum) {
    public,
    private: *std.ArrayList(u8),
    sign: []const u8,
};

pub fn buildKeyBlobs(
    io: std.Io,
    algo: Algo,
    master_seed: [32]u8,
    out: *std.ArrayList(u8),
    op: Operation,
) !void {
    const priv_sec = if (op == .private) op.private else null;
    var prk = HkdfSha256.extract("ssh-seed-v1", &master_seed);
    defer std.crypto.secureZero(u8, &prk);

    const name = algo.sshName();

    switch (algo) {
        .rsa4096 => {
            if (op == .sign) return error.UnsupportedAlgorithm;
            var seed: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &seed);
            HkdfSha256.expand(&seed, "ssh-rsa4096", prk);

            var n: [512]u8 = undefined;
            const e = [_]u8{ 1, 0, 1 }; // 65537
            var sk: rsa.Private = undefined;
            defer std.crypto.secureZero(u8, mem.asBytes(&sk));
            try rsa.generate(io, &seed, &n, if (priv_sec != null) &sk else null);

            try appendSshBytes(out, name);
            try appendSshMpint(out, &e);
            try appendSshMpint(out, &n);
            if (priv_sec) |ps| {
                try appendSshBytes(ps, name);
                try appendSshMpint(ps, &n);
                try appendSshMpint(ps, &e);
                try appendSshMpint(ps, &sk.d);
                try appendSshMpint(ps, &sk.iqmp);
                try appendSshMpint(ps, &sk.p);
                try appendSshMpint(ps, &sk.q);
            }
        },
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

            if (op == .sign) return ssh.signHybrid(io, out, .mldsa44_ed25519, &mldsa_kp, &ed_kp, op.sign);
            const mldsa_pk = mldsa_kp.public_key.toBytes();
            const ed_pk = ed_kp.public_key.toBytes();
            var pub_concat: [mldsa_pk.len + ed_pk.len]u8 = undefined;
            @memcpy(pub_concat[0..mldsa_pk.len], &mldsa_pk);
            @memcpy(pub_concat[mldsa_pk.len..], &ed_pk);

            try appendSshBytes(out, name);
            try appendSshBytes(out, &pub_concat);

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
            defer std.crypto.secureZero(u8, &p384.secret_key.bytes);

            if (op == .sign) return ssh.signHybrid(io, out, .mldsa87_p384, &mldsa_kp, &p384, op.sign);
            const mldsa_pk = mldsa_kp.public_key.toBytes();
            const p384_pk = p384.public_key.toUncompressedSec1();
            var pub_buf: [mldsa_pk.len + 4 + p384_pk.len]u8 = undefined;
            var composite_pub: std.ArrayList(u8) = .initBuffer(&pub_buf);
            try composite_pub.appendSliceBounded(&mldsa_pk);
            try appendSshBytes(&composite_pub, &p384_pk);

            try appendSshBytes(out, name);
            try appendSshBytes(out, composite_pub.items);

            if (priv_sec) |ps| {
                var priv_buf: [mldsa_seed.len + 4 + 1 + p384.secret_key.bytes.len]u8 = undefined;
                defer std.crypto.secureZero(u8, &priv_buf);
                var composite_priv: std.ArrayList(u8) = .initBuffer(&priv_buf);
                try composite_priv.appendSliceBounded(&mldsa_seed);
                try appendSshMpint(&composite_priv, &p384.secret_key.bytes);

                try appendSshBytes(ps, name);
                try appendSshBytes(ps, composite_pub.items);
                try appendSshBytes(ps, composite_priv.items);
            }
        },
        .p384 => {
            var p384 = try deriveP384KeyPair(prk, "ecdsa-sha2-nistp384");
            defer std.crypto.secureZero(u8, &p384.secret_key.bytes);

            if (op == .sign) return ssh.signEc(io, out, &p384, op.sign);
            const q = p384.public_key.toUncompressedSec1();

            try appendSshBytes(out, name);
            try appendSshBytes(out, "nistp384");
            try appendSshBytes(out, &q);

            if (priv_sec) |ps| {
                try appendSshBytes(ps, name);
                try appendSshBytes(ps, "nistp384");
                try appendSshBytes(ps, &q);
                try appendSshMpint(ps, &p384.secret_key.bytes);
            }
        },
    }
}

fn formatPublicKey(io: std.Io, algo: Algo, master_seed: [32]u8, comment: []const u8, out_buf: []u8) ![]const u8 {
    var pub_blob_buf: [3072]u8 = undefined;
    var pub_blob: std.ArrayList(u8) = .initBuffer(&pub_blob_buf);
    try buildKeyBlobs(io, algo, master_seed, &pub_blob, .public);
    return formatPublicBlob(algo, pub_blob.items, comment, out_buf);
}

fn formatPublicBlob(algo: Algo, blob: []const u8, comment: []const u8, out_buf: []u8) ![]const u8 {
    var b64_buf: [4096]u8 = undefined;
    const b64 = std.base64.standard.Encoder.encode(&b64_buf, blob);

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
    io: std.Io,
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
    try buildKeyBlobs(io, algo, master_seed, &pub_blob, .{ .private = &priv_sec });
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

fn printUsage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: ssh-seed [-- command [args...]]
        \\       ssh-seed [algo] [-s|-e|-d] [-C comment] [name]...
        \\       ssh-seed -D
        \\       ssh-seed -f [user@]host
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
        \\  rsa4096          RSA 4096
        \\
        \\Options:
        \\  -s                 print the private key instead of the public key
        \\  -e                 expose this key in the agent and print it
        \\  -d                 remove this key from the agent
        \\  -D                 remove all keys from the agent
        \\  -C <comment>       attach a comment to the key
        \\  -f, --fingerprint  print the unverified server key fingerprint
        \\  -h, --help         show this help
        \\
    );
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;

    if (has_posix) {
        std.posix.setrlimit(.CORE, .{ .cur = 0, .max = 0 }) catch {};
    }

    var algo: Algo = .mldsa44_ed25519;
    var want_private = false;
    var action: agent.Action = .public;
    var comment: []const u8 = "";
    var names: Names = .{};
    var has_args = false;

    var args_it = try init.minimal.args.iterateAllocator(init.gpa);
    defer args_it.deinit();
    _ = args_it.next();
    while (args_it.next()) |arg| {
        if (!has_args and (mem.eql(u8, arg, "-f") or mem.eql(u8, arg, "--fingerprint"))) {
            if (!has_posix) return error.UnsupportedPlatform;
            const host = args_it.next() orelse return error.MissingHost;
            if (host.len == 0 or args_it.next() != null) return error.InvalidArgument;
            const fp = try agent.getFingerprint(init, host);
            try std.Io.File.stdout().writeStreamingAll(io, &(fp ++ "\n".*));
            return 0;
        }
        if (!has_args and mem.eql(u8, arg, "--")) {
            if (!has_posix) return error.UnsupportedPlatform;
            return agent.run(init, &args_it);
        }
        if (!has_args and mem.eql(u8, arg, "-D")) {
            if (args_it.next() != null) return error.InvalidArgument;
            if (!has_posix) return error.UnsupportedPlatform;
            action = .clear;
            break;
        }
        has_args = true;
        if (mem.eql(u8, arg, "-h") or mem.eql(u8, arg, "--help")) {
            try printUsage(io);
            return 0;
        }
        if (mem.eql(u8, arg, "-s")) {
            want_private = true;
        } else if (mem.eql(u8, arg, "-e") or mem.eql(u8, arg, "-d")) {
            const op: agent.Action = if (arg[1] == 'e') .expose else .remove;
            if (action != .public and action != op) return error.InvalidArgument;
            action = op;
        } else if (mem.eql(u8, arg, "-C")) {
            comment = args_it.next() orelse return error.MissingComment;
            if (mem.findAny(u8, comment, "\r\n") != null) return error.InvalidComment;
        } else if (Algo.parse(arg)) |parsed| {
            algo = parsed;
        } else if (arg.len > 0 and arg[0] != '-') {
            names.add(arg);
        } else {
            return error.InvalidArgument;
        }
    } else if (!has_args and has_posix) {
        return agent.run(init, &args_it);
    }
    if (!has_args and !has_posix and try std.Io.File.stdin().isTty(io)) {
        try printUsage(io);
        return 0;
    }

    if (action != .public and want_private) return error.InvalidArgument;
    if (action != .public and algo == .rsa4096) return error.UnsupportedAlgorithm;
    const name_hash = names.hash.finalResult();
    const removing = action == .remove or action == .clear;
    var master_seed: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &master_seed);
    const stdout = std.Io.File.stdout();
    var out_buf: [pub_line_buf_size]u8 = undefined;
    const from_stdin = !removing and try input.readStdin(io, &master_seed);
    if (action == .expose and from_stdin) return error.InvalidArgument;
    if (!from_stdin and has_posix and !want_private) {
        var buf: [3072]u8 = undefined;
        if (try agent.requestKey(init, algo, &name_hash, action, &buf)) |blob| {
            if (removing) return 0;
            const line = try formatPublicBlob(algo, blob, comment, &out_buf);
            try stdout.writeStreamingAll(io, line);
            return 0;
        }
    }
    if (action != .public) return error.NoAgent;
    if (!from_stdin) {
        if (try input.readPassphrase(io, &master_seed)) |status| return status;
    }

    var seed = deriveSeed(&master_seed, &name_hash);
    defer std.crypto.secureZero(u8, &seed);

    if (!want_private) {
        const line = try formatPublicKey(io, algo, seed, comment, &out_buf);
        try stdout.writeStreamingAll(io, line);
        return 0;
    }

    var checkint_bytes: [4]u8 = undefined;
    io.random(&checkint_bytes);
    const checkint = mem.readInt(u32, &checkint_bytes, .big);

    var pem_buf: [pem_buf_size]u8 = undefined;
    defer std.crypto.secureZero(u8, &pem_buf);

    const pem = try formatPrivateKeyPem(io, algo, seed, checkint, comment, &pem_buf);
    try stdout.writeStreamingAll(io, pem);
    return 0;
}

test {
    _ = input;
    if (has_posix) _ = agent;
}

test "all algorithms deterministic public and private keys" {
    const seed: [32]u8 = @splat(0x42);
    for (std.enums.values(Algo)) |algo| {
        var pub1: [pub_line_buf_size]u8 = undefined;
        var pub2: [pub_line_buf_size]u8 = undefined;
        const k1 = try formatPublicKey(std.testing.io, algo, seed, "", &pub1);
        const k2 = try formatPublicKey(std.testing.io, algo, seed, "test key", &pub2);
        try std.testing.expectFmt(k2, "{s} test key\n", .{k1[0 .. k1.len - 1]});
        try std.testing.expect(mem.startsWith(u8, k1, algo.sshName()));
        if (algo == .rsa4096) {
            const encoded = k1["ssh-rsa ".len .. k1.len - 1];
            var blob: [535]u8 = undefined;
            try std.base64.standard.Decoder.decode(&blob, encoded);
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(&blob, &digest, .{});
            try std.testing.expectEqualStrings("8a6d725dbaec64f48e4a86ed48e26f6dd2c36033843ad90bd0ce281797a55e05", &std.fmt.bytesToHex(digest, .lower));
        }
        var pem_buf: [pem_buf_size]u8 = undefined;
        defer std.crypto.secureZero(u8, &pem_buf);
        const pem = try formatPrivateKeyPem(std.testing.io, algo, seed, 0x11223344, "test key", &pem_buf);
        try std.testing.expect(mem.startsWith(u8, pem, "-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        try std.testing.expect(mem.endsWith(u8, pem, "-----END OPENSSH PRIVATE KEY-----\n"));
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
        var pub_buf: [3072]u8 = undefined;
        var priv_buf: [3200]u8 = undefined;
        var pub_blob: std.ArrayList(u8) = .initBuffer(&pub_buf);
        var priv_blob: std.ArrayList(u8) = .initBuffer(&priv_buf);
        try buildKeyBlobs(std.testing.io, .mldsa87_p384, seed, &pub_blob, .{ .private = &priv_blob });

        const prk = HkdfSha256.extract("ssh-seed-v1", &seed);
        const p384 = try deriveP384KeyPair(prk, "ssh-mldsa87-p384:p384");
        const point = p384.public_key.toUncompressedSec1();
        const name = "ssh-mldsa87-p384";
        var public = std.Io.Reader.fixed(pub_blob.items);
        try std.testing.expectEqual(name.len, try public.takeInt(u32, .big));
        try std.testing.expectEqualSlices(u8, name, try public.take(name.len));
        try std.testing.expectEqual(2592 + 4 + point.len, try public.takeInt(u32, .big));
        const mldsa_public = try public.take(2592);
        try std.testing.expectEqual(point.len, try public.takeInt(u32, .big));
        try std.testing.expectEqualSlices(u8, &point, try public.take(point.len));
        try std.testing.expectEqual(0, public.bufferedLen());

        var private = std.Io.Reader.fixed(priv_blob.items);
        try std.testing.expectEqualSlices(u8, pub_blob.items, try private.take(pub_blob.items.len));
        try std.testing.expectEqual(32 + 4 + case.mpint_len, try private.takeInt(u32, .big));
        const mldsa = try MLDSA87.KeyPair.generateDeterministic((try private.takeArray(32)).*);
        try std.testing.expectEqualSlices(u8, &mldsa.public_key.toBytes(), mldsa_public);
        try std.testing.expectEqual(case.mpint_len, try private.takeInt(u32, .big));
        const padded = [1]u8{0} ++ p384.secret_key.bytes;
        try std.testing.expectEqualSlices(u8, padded[padded.len - case.mpint_len ..], try private.take(case.mpint_len));
        try std.testing.expectEqual(0, private.bufferedLen());
    }
}
