const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const posix = std.posix;
const argon2 = std.crypto.pwhash.argon2;

pub const has_posix = builtin.os.tag != .windows and builtin.os.tag != .wasi;

pub fn openTty(io: Io) !?Io.File {
    return Io.Dir.openFileAbsolute(io, "/dev/tty", .{ .mode = .read_write }) catch |err| switch (err) {
        error.NoDevice, error.FileNotFound, error.AccessDenied, error.PermissionDenied => null,
        else => return err,
    };
}

// A nonempty stream is always a binary seed. Never interpret it as a passphrase.
fn readRaw(r: *Io.Reader, master: *[32]u8) !bool {
    return switch (try r.readSliceShort(master)) {
        0 => false,
        master.len => true,
        else => error.InvalidSeedLength,
    };
}

var last_signal = std.atomic.Value(u8).init(0);

fn interrupt(sig: posix.SIG) callconv(.c) void {
    last_signal.store(@intCast(@backingInt(sig)), .monotonic);
}

fn prompt(io: Io, tty: Io.File, buf: []u8) ![]const u8 {
    const old = try posix.tcgetattr(tty.handle);
    var hidden = old;
    hidden.lflag.ECHO = false;
    hidden.lflag.ECHONL = false;
    hidden.lflag.ICANON = true;
    hidden.iflag.ICRNL = true;
    hidden.iflag.IGNCR = false;
    hidden.iflag.INLCR = false;

    // Interrupt the read so the terminal is restored even on Ctrl-C.
    const signals = [_]posix.SIG{ .INT, .QUIT, .HUP, .TERM, .TSTP };
    const action: posix.Sigaction = .{
        .handler = .{ .handler = interrupt },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    var saved: [signals.len]posix.Sigaction = undefined;
    for (signals, &saved) |sig, *prev| posix.sigaction(sig, &action, prev);
    defer for (signals, &saved) |sig, *prev| posix.sigaction(sig, prev, null);

    try posix.tcsetattr(tty.handle, .FLUSH, hidden);
    defer {
        posix.tcsetattr(tty.handle, .FLUSH, old) catch {};
        tty.writeStreamingAll(io, "\n") catch {};
    }
    try tty.writeStreamingAll(io, "ssh-seed passphrase: ");
    // std.posix.read retries EINTR. Here an interrupted prompt must abort.
    const rc = posix.system.read(tty.handle, buf.ptr, buf.len);
    switch (posix.errno(rc)) {
        .SUCCESS => {},
        .INTR => return error.Interrupted,
        else => return error.ReadFailed,
    }
    const n: usize = @intCast(rc);
    if (n == 0) return error.IncompletePassphrase;
    if (buf[n - 1] != '\n') return if (n == buf.len) error.PassphraseTooLong else error.IncompletePassphrase;
    if (n == 1) return error.EmptyPassphrase;
    return buf[0 .. n - 1];
}

fn derive(io: Io, master: *[32]u8, passphrase: []const u8) !void {
    const params: argon2.Params = .{ .t = 3, .m = 512 * 1024, .p = 4 };
    const scratch = try std.heap.page_allocator.alloc(u8, argon2.calcSize(params));
    defer std.heap.page_allocator.free(scratch);
    defer std.crypto.secureZero(u8, scratch);
    var fba = std.heap.FixedBufferAllocator.init(scratch);
    try argon2.kdf(fba.allocator(), master, passphrase, "ssh-seed-passphrase-v1", params, .argon2id, io);
}

pub fn readStdin(io: Io, master: *[32]u8) !bool {
    const stdin = Io.File.stdin();
    if (try stdin.isTty(io)) return false;
    var reader = stdin.readerStreaming(io, &.{});
    return readRaw(&reader.interface, master);
}

/// Return the exit status on cancellation, or null after deriving the seed.
pub fn readPassphrase(io: Io, master: *[32]u8) !?u8 {
    if (!has_posix) return error.ExpectedBinarySeed;
    const tty = try openTty(io) orelse return error.NoSeedOrTerminal;
    defer tty.close(io);
    var buf: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const passphrase = prompt(io, tty, &buf) catch |err| switch (err) {
        error.Interrupted => return 128 + last_signal.load(.monotonic),
        error.EmptyPassphrase, error.IncompletePassphrase => return 1,
        else => return err,
    };
    try derive(io, master, passphrase);
    return null;
}

test "read one seed without waiting for EOF, prompt only on empty input" {
    const t = std.testing;
    var out: [32]u8 = undefined;
    const input = "0123456789abcdef0123456789abcdef!";
    for (0..input.len + 1) |n| {
        var r = Io.Reader.fixed(input[0..n]);
        switch (n) {
            0 => try t.expect(!try readRaw(&r, &out)),
            32, 33 => {
                try t.expect(try readRaw(&r, &out));
                try t.expectEqualSlices(u8, input[0..32], &out);
                try t.expectEqualSlices(u8, input[32..n], r.buffered());
            },
            else => try t.expectError(error.InvalidSeedLength, readRaw(&r, &out)),
        }
    }
}

test "passphrase v1 matches the OpenSSL Argon2id vector" {
    var out: [32]u8 = undefined;
    try derive(std.testing.io, &out, "ssh-seed public test vector");
    try std.testing.expectFmt("14bb9038a36632a38baf90aa6f71bb8a9824e74abc34f5d7431d023f07157344", "{x}", .{out});
}
