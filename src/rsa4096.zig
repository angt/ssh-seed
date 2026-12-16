const std = @import("std");
const ff = std.crypto.ff;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
const Factor = [256]u8;
const Prime = ff.Modulus(2048);
const Wide = ff.Uint(4096 + 17);
const e = 65537;
const Small = ff.Modulus(17);
const mod_e = blk: {
    @setEvalBranchQuota(2_000);
    break :blk Small.fromPrimitive(u17, e) catch unreachable;
};

pub const Private = struct { d: [512]u8, iqmp: Factor, p: Factor, q: Factor };

fn wipe(value: anytype) void {
    std.crypto.secureZero(u8, std.mem.asBytes(value));
}

// C2SP det-keygen, specialized to a 4096-bit modulus.
const Generator = struct {
    k: [32]u8 = @splat(0),
    v: [32]u8 = @splat(1),

    fn update(g: *Generator, separator: u8, seed: ?[]const u8) void {
        var mac = Hmac.init(&g.k);
        defer wipe(&mac);
        mac.update(&g.v);
        mac.update(&.{separator});
        if (seed) |s| {
            mac.update(s);
            mac.update("det RSA key gen\x10\x00");
        }
        mac.final(&g.k);
        Hmac.create(&g.v, &g.v, &g.k);
    }

    fn init(seed: []const u8) Generator {
        var g: Generator = .{};
        g.update(0, seed);
        g.update(1, seed);
        return g;
    }

    fn candidate(g: *Generator, out: *Factor) void {
        for (std.mem.bytesAsSlice([32]u8, out)) |*block| {
            Hmac.create(&g.v, &g.v, &g.k);
            block.* = g.v;
        }
        g.update(0, null);
        out[0] |= 0xc0;
        out[out.len - 1] |= 7;
    }
};

const small_limit = 1619;

// Group small primes by product so each pass over the candidate tests several divisors.
const divisors = blk: {
    @setEvalBranchQuota(100_000);
    var composite: [small_limit + 1]bool = @splat(false);
    var products: [256]u32 = undefined;
    var count: usize = 0;
    var product: u32 = 1;
    for (3..composite.len) |p| {
        if (p % 2 == 0 or composite[p]) continue;
        var j = p * p;
        while (j < composite.len) : (j += p) composite[j] = true;
        if (product > std.math.maxInt(u32) / p) {
            products[count] = product;
            count += 1;
            product = 1;
        }
        product *= p;
    }
    break :blk products[0..count].* ++ [_]u32{product};
};

fn passesSieve(bytes: *const Factor) bool {
    inline for (divisors) |product| {
        var rem: u64 = 0;
        for (std.mem.bytesAsSlice([4]u8, bytes)) |word| {
            rem = ((rem << 32) | std.mem.readInt(u32, &word, .big)) % product;
        }
        if (std.math.gcd(product, @as(u32, @intCast(rem))) != 1) return false;
    }
    return true;
}

const TrialDivisors = struct {
    const V = @Vector(16, u16);
    const W = @Vector(16, u32);
    primes: V,
    inverses: V,

    fn init(allocator: std.mem.Allocator) ![]TrialDivisors {
        // Bit i represents the odd number 2*i+1. All divisors fit in a u16.
        var sieve: std.StaticBitSet(1 << 15) = .full;
        var p: usize = 3;
        while (p * p < 1 << 16) : (p += 2) {
            if (!sieve.isSet(p / 2)) continue;
            var j = p * p / 2;
            while (j < sieve.capacity()) : (j += p) sieve.unset(j);
        }
        sieve.setRangeValue(.{ .start = 0, .end = (small_limit + 1) / 2 }, false);
        const blocks = try allocator.alloc(TrialDivisors, @divCeil(sieve.count(), 16));
        var remaining = sieve.iterator(.{});
        var last: u16 = undefined;
        for (blocks) |*block| {
            var lanes: [16]u16 = undefined;
            for (&lanes) |*lane| {
                if (remaining.next()) |i| last = @intCast(2 * i + 1);
                lane.* = last; // Repeat the last prime to fill the final vector.
            }
            const ps: V = lanes;
            var inv = ps; // Odd p is its own inverse mod 8. Each step doubles the precision.
            for (0..3) |_| inv *%= @as(V, @splat(2)) -% ps *% inv;
            block.* = .{ .primes = ps, .inverses = inv };
        }
        return blocks;
    }

    fn passes(blocks: []const TrialDivisors, bytes: *const Factor) bool {
        var words: [128]u16 = undefined;
        defer wipe(&words);
        for (std.mem.bytesAsSlice([2]u8, bytes), 0..) |word, i| {
            words[words.len - 1 - i] = std.mem.readInt(u16, &word, .big);
        }
        for (blocks) |*block| {
            // Divide low word first, in radix 2^16. Pick the quotient digit so
            // q*p + carry matches the input digit. Exact division ends with zero carry.
            var carry: V = @splat(0);
            for (words) |word| {
                const delta = @subWithOverflow(@as(V, @splat(word)), carry);
                const q = delta[0] *% block.inverses;
                const high = (@as(W, q) * @as(W, block.primes)) >> @splat(16);
                carry = @as(V, @truncate(high)) +% @as(V, delta[1]);
            }
            if (@reduce(.Or, carry == @as(V, @splat(0)))) return false;
        }
        return true;
    }
};

const Candidate = struct {
    bytes: Factor,

    fn passesScreen(c: *const Candidate, table: []const TrialDivisors) bool {
        if (!TrialDivisors.passes(table, &c.bytes)) return false;
        var mr = MillerRabin.init(&c.bytes);
        defer wipe(&mr);
        const x = mr.powTwo();
        return x.eql(mr.m.one()) or x.eql(mr.minus_one);
    }

    fn confirm(c: *const Candidate, io: std.Io, seed: []const u8) !bool {
        var mr = MillerRabin.init(&c.bytes);
        defer wipe(&mr);
        var stream = std.crypto.hash.sha3.Shake256.init(.{});
        defer wipe(&stream);
        stream.update("ssh-rsa4096:miller-rabin");
        stream.update(seed);
        stream.update(&c.bytes);
        var bases: [8]Prime.Fe = undefined;
        defer wipe(&bases);
        var bytes: Factor = undefined;
        defer wipe(&bytes);
        var passed: [bases.len]bool = undefined;
        var group: std.Io.Group = .init;
        for (&bases, &passed) |*base, *ok| {
            base.* = while (true) {
                stream.squeeze(&bytes);
                const a = Prime.Fe.fromBytes(mr.m, &bytes, .big) catch continue;
                if (!a.isZero() and !a.eql(mr.m.one()) and !a.eql(mr.minus_one)) break a;
            };
            group.async(io, MillerRabin.check, .{ &mr, base, ok });
        }
        try group.await(io);
        return std.mem.indexOfScalar(bool, &passed, false) == null;
    }
};

// C2SP candidates are 7 mod 8, so (n-1)/2 is odd. Strong Miller–Rabin
// tests whether a^((n-1)/2) equals 1 or -1 for each witness.
const MillerRabin = struct {
    m: Prime,
    minus_one: Prime.Fe,
    exponent: Factor,

    fn init(n: *const Factor) MillerRabin {
        const m = Prime.fromBytes(n, .big) catch unreachable;
        var half = m.toUint();
        defer wipe(&half);
        half.shiftRightPublic(1);
        var result: MillerRabin = .{ .m = m, .minus_one = m.sub(m.zero, m.one()), .exponent = undefined };
        half.toBytes(&result.exponent, .big) catch unreachable;
        return result;
    }

    // For base two, each exponent bit needs one square and a conditional
    // doubling. Both bit values take the same field operations and memory accesses.
    fn powTwo(mr: *const MillerRabin) Prime.Fe {
        var r = mr.m.one();
        mr.m.toMontgomery(&r) catch unreachable;
        var addend: Prime.Fe = undefined;
        defer wipe(&addend);
        for (mr.exponent) |byte| {
            for (0..8) |i| {
                r = mr.m.sq(r);
                addend = r;
                const bit = (byte >> @intCast(7 - i)) & 1;
                const mask = @as(usize, 0) -% @as(usize, bit);
                for (&addend.v.limbs_buffer) |*limb| limb.* &= mask;
                r = mr.m.add(r, addend);
            }
        }
        mr.m.fromMontgomery(&r) catch unreachable;
        return r;
    }

    fn check(mr: *const MillerRabin, base: *const Prime.Fe, ok: *bool) void {
        const x = mr.m.powWithEncodedExponent(base.*, &mr.exponent, .big) catch unreachable;
        ok.* = x.eql(mr.m.one()) or x.eql(mr.minus_one);
    }
};

// Return false when C2SP calls for discarding this pair and continuing the stream.
fn finish(p: *const Factor, q: *const Factor, n: *[512]u8, private: ?*Private) !bool {
    const one = try Wide.fromPrimitive(u8, 1);
    var a = try Wide.fromBytes(p, .big);
    defer wipe(&a);
    var b = try Wide.fromBytes(q, .big);
    defer wipe(&b);
    const p_larger = a.compare(b) == .gt;
    var diff = if (p_larger) a else b;
    defer wipe(&diff);
    _ = diff.subWithOverflow(if (p_larger) b else a);
    const min_distance = comptime Wide.fromPrimitive(u2048, 1 << (2048 - 100)) catch unreachable;
    if (diff.compare(min_distance) != .gt) return error.KeyDerivationFailed;
    var product = Wide.zero;
    if (product.mulAddWithOverflow(a, b) != 0) return error.Overflow;
    try product.toBytes(n, .big);
    _ = a.subWithOverflow(one);
    _ = b.subWithOverflow(one);
    var gcd = try a.gcdPublic(b);
    defer wipe(&gcd);
    const ratio = gcd.toPrimitive(u32) catch return false;
    var lambda = Wide.zero;
    defer wipe(&lambda);
    if (lambda.mulAddWithOverflow(a, b) != 0) return error.Overflow;
    if (try lambda.divRemPublic(ratio) != 0) return error.KeyDerivationFailed;
    var quotient = lambda;
    defer wipe(&quotient);
    const rem = try quotient.divRemPublic(e);
    if (rem == 0) return false;
    if (private) |sk| {
        // k = (-lambda)^(-1) mod e. Then d = (k*lambda + 1)/e.
        const r = try Small.Fe.fromPrimitive(u17, mod_e, @intCast(e - rem));
        const inverse = try mod_e.powWithEncodedPublicExponent(r, &.{ 0xff, 0xff }, .big);
        var d = one;
        defer wipe(&d);
        if (d.mulAddWithOverflow(lambda, try Wide.fromPrimitive(u32, try inverse.toPrimitive(u32))) != 0) return error.Overflow;
        if (try d.divRemPublic(e) != 0 or d.bitLenPublic() <= 2048) return error.KeyDerivationFailed;
        try d.toBytes(&sk.d, .big);
        var field_p = try Prime.fromBytes(p, .big);
        defer wipe(&field_p);
        var p_minus_two = p.*;
        defer wipe(&p_minus_two);
        p_minus_two[p.len - 1] -= 2;
        var q_mod_p = field_p.reduce(try ff.Uint(2048).fromBytes(q, .big));
        defer wipe(&q_mod_p);
        var iqmp = try field_p.powWithEncodedExponent(q_mod_p, &p_minus_two, .big);
        defer wipe(&iqmp);
        try iqmp.toBytes(&sk.iqmp, .big);
        sk.p = p.*;
        sk.q = q.*;
    }
    return true;
}

pub fn generate(io: std.Io, seed: *const [32]u8, n: *[512]u8, private: ?*Private) !void {
    const workers = if (@import("builtin").single_threaded) 1 else std.Thread.getCpuCount() catch 1;
    return generateWithWorkers(io, seed, n, private, @max(1, workers));
}

const Search = struct {
    mutex: std.Io.Mutex = .init,
    stream: *Generator,
    table: []const TrialDivisors,
    next_index: u64 = 0,
    needed: usize,
    hits: [2]?Hit = @splat(null),

    const Hit = struct { index: u64, candidate: Candidate, after: Generator };

    fn claim(search: *Search, io: std.Io, hit: *Hit) bool {
        search.mutex.lockUncancelable(io);
        defer search.mutex.unlock(io);
        if (search.hits[search.needed - 1] != null) return false;
        while (true) {
            search.stream.candidate(&hit.candidate.bytes);
            if (passesSieve(&hit.candidate.bytes)) break;
        }
        hit.index = search.next_index;
        search.next_index += 1;
        hit.after = search.stream.*;
        return true;
    }

    // Keep the earliest hits even when workers finish in reverse order.
    fn record(search: *Search, io: std.Io, hit: *Hit) void {
        search.mutex.lockUncancelable(io);
        defer search.mutex.unlock(io);
        for (search.hits[0..search.needed]) |*slot| {
            if (slot.*) |*previous| {
                if (hit.index < previous.index) std.mem.swap(Hit, hit, previous);
            } else {
                slot.* = hit.*;
                return;
            }
        }
    }

    fn worker(search: *Search, io: std.Io) std.Io.Cancelable!void {
        var hit: Hit = undefined;
        defer wipe(&hit);
        while (true) {
            try io.checkCancel();
            if (!search.claim(io, &hit)) return;
            if (hit.candidate.passesScreen(search.table)) search.record(io, &hit);
        }
    }
};

fn generateWithWorkers(io: std.Io, seed: []const u8, n: *[512]u8, private: ?*Private, workers: usize) !void {
    const table = try TrialDivisors.init(std.heap.page_allocator);
    defer std.heap.page_allocator.free(table);
    var stream = Generator.init(seed);
    defer wipe(&stream);
    var p: ?Factor = null;
    defer wipe(&p);
    while (true) {
        var search: Search = .{ .stream = &stream, .table = table, .needed = if (p == null) 2 else 1 };
        defer wipe(&search);
        var group: std.Io.Group = .init;
        defer group.cancel(io);
        for (1..workers) |_| group.async(io, Search.worker, .{ &search, io });
        try search.worker(io);
        try group.await(io);
        // If a witness or the pair check rejects a hit, resume just after the
        // last hit examined, including any candidates speculatively screened past it.
        stream = search.hits[search.needed - 1].?.after;
        for (search.hits[0..search.needed]) |*slot| {
            const candidate = &slot.*.?.candidate;
            if (!try candidate.confirm(io, seed)) continue;
            if (p) |*first| {
                if (try finish(first, &candidate.bytes, n, private)) return;
                p = null;
            } else p = candidate.bytes;
        }
    }
}

test "C2SP RSA-4096 private-key vector with one and four workers" {
    var seed: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&seed, "88b0c77cd04e7c741292220989db43c4");
    for ([_]usize{ 1, 4 }) |workers| {
        var n: [512]u8 = undefined;
        var sk: Private = undefined;
        defer wipe(&sk);
        try generateWithWorkers(std.testing.io, &seed, &n, &sk, workers);
        // SHA-256 of the fixed-width n, d, q^-1 mod p, p and q from the published vector.
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        for ([_][]const u8{ &n, &sk.d, &sk.iqmp, &sk.p, &sk.q }) |field| hash.update(field);
        var digest: [32]u8 = undefined;
        hash.final(&digest);
        try std.testing.expectEqualStrings("c7f9fa6663d0cd9eba919bf39dacf3317eab66178a55bb804bb5cde9f0430284", &std.fmt.bytesToHex(digest, .lower));
    }
}

test "vector trial division agrees with scalar remainders" {
    const table = try TrialDivisors.init(std.testing.allocator);
    defer std.testing.allocator.free(table);
    var stream = Generator.init("trial division test");
    var bytes: Factor = undefined;
    for (0..12) |_| {
        while (true) {
            stream.candidate(&bytes);
            if (passesSieve(&bytes)) break;
        }
        // All smaller prime factors are already excluded, so any divisor in
        // this range implies a prime factor in the same range.
        var d: u32 = small_limit + 2;
        const expected = while (d <= 65535) : (d += 2) {
            var rem: u32 = 0;
            for (std.mem.bytesAsSlice([2]u8, &bytes)) |w| rem = ((rem << 16) | std.mem.readInt(u16, &w, .big)) % d;
            if (rem == 0) break false;
        } else true;
        try std.testing.expectEqual(expected, TrialDivisors.passes(table, &bytes));
    }
    for ([_]u32{ 1621, 32749, 65521 }) |p| {
        @memset(&bytes, 0);
        std.mem.writeInt(u32, bytes[0..4], p, .big);
        std.mem.writeInt(u32, bytes[252..256], p * 65535, .big);
        try std.testing.expect(!TrialDivisors.passes(table, &bytes));
    }
}

test "base-two screen matches generic modular exponentiation" {
    var stream = Generator.init("base two test");
    for (0..6) |_| {
        var bytes: Factor = undefined;
        stream.candidate(&bytes);
        const mr = MillerRabin.init(&bytes);
        const two = try Prime.Fe.fromPrimitive(u8, mr.m, 2);
        const expected = try mr.m.powWithEncodedExponent(two, &mr.exponent, .big);
        try std.testing.expect(mr.powTwo().eql(expected));
    }
}

test "earlier search results displace later completions with their stream state" {
    var stream = Generator.init("search order test");
    var search: Search = .{ .stream = &stream, .table = &.{}, .needed = 2 };
    for ([_]u8{ 8, 6, 9, 3 }) |index| {
        var hit: Search.Hit = .{ .index = index, .candidate = .{ .bytes = @splat(index) }, .after = .{ .v = @splat(index) } };
        search.record(std.testing.io, &hit);
    }
    for (search.hits, [_]u8{ 3, 6 }) |slot, index| {
        try std.testing.expectEqual(index, slot.?.index);
        try std.testing.expectEqual(index, slot.?.candidate.bytes[0]);
        try std.testing.expectEqual(index, slot.?.after.v[0]);
    }
}
