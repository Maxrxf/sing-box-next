//! Bounded DER TLV writer over a caller buffer.
//!
//! Adapted from baskingspot/crypto (Apache License 2.0), src/der.zig:
//! only the `Writer` half is kept (the certificate encoder needs no
//! reader); the reader, key loaders and RSA parser of the original are
//! not used here. `open` starts a constructed element of unknown
//! length, and `close` inserts the minimal definite length in front of
//! what was written since. Nothing is allocated, and no call writes
//! past `out`.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;

pub const Writer = struct {
    out: []u8,
    end: usize,

    pub const WriteError = error{BufferTooShort};

    /// The position of an open element's content.
    pub const Mark = enum(usize) { _ };

    pub fn init(out: []u8) Writer {
        return .{ .out = out, .end = 0 };
    }

    pub fn written(self: *const Writer) []u8 {
        return self.out[0..self.end];
    }

    /// Copy bytes that are already encoded.
    pub fn raw(self: *Writer, bytes: []const u8) WriteError!void {
        if (bytes.len > self.out.len - self.end) return error.BufferTooShort;
        @memcpy(self.out[self.end..][0..bytes.len], bytes);
        self.end += bytes.len;
    }

    /// Write one complete element whose content the caller already holds.
    pub fn element(self: *Writer, identifier: u8, bytes: []const u8) WriteError!void {
        const mark = try self.open(identifier);
        try self.raw(bytes);
        try self.close(mark);
    }

    pub fn open(self: *Writer, identifier: u8) WriteError!Mark {
        try self.raw(&.{identifier});
        return @fromBackingInt(self.end);
    }

    pub fn close(self: *Writer, mark: Mark) WriteError!void {
        const start = @backingInt(mark);
        const len = self.end - start;
        var header: [1 + @sizeOf(usize)]u8 = undefined;
        const header_len = encodeLength(&header, len);
        if (header_len > self.out.len - self.end) return error.BufferTooShort;
        @memmove(self.out[start + header_len ..][0..len], self.out[start..self.end]);
        @memcpy(self.out[start..][0..header_len], header[0..header_len]);
        self.end += header_len;
    }

    /// X.690 §10.1: the definite form in the fewest octets.
    fn encodeLength(header: *[1 + @sizeOf(usize)]u8, len: usize) usize {
        if (len < 0x80) {
            header[0] = @intCast(len);
            return 1;
        }
        var full: [@sizeOf(usize)]u8 = undefined;
        mem.writeInt(usize, &full, len, .big);
        const octets = mem.trimStart(u8, &full, &.{0});
        header[0] = 0x80 | @as(u8, @intCast(octets.len));
        @memcpy(header[1..][0..octets.len], octets);
        return 1 + octets.len;
    }
};

test "der: Writer minimal length encoding at boundaries" {
    var content: [0x10001]u8 = @splat(0xa5);
    var out: [0x10001 + 8]u8 = undefined;
    for ([_]usize{ 0, 1, 127, 128, 255, 256, 65535, 65536, content.len }) |len| {
        var writer: Writer = .init(&out);
        try writer.element(0x04, content[0..len]);
        const written = writer.written();
        // Identifier, then definite minimal length, then content.
        try testing.expectEqual(@as(u8, 0x04), written[0]);
        const header_len = written.len - len;
        if (len < 0x80) {
            try testing.expectEqual(@as(usize, 2), header_len);
            try testing.expectEqual(@as(u8, @intCast(len)), written[1]);
        } else {
            try testing.expect(written[1] & 0x80 != 0);
            try testing.expectEqual(header_len - 2, written[1] & 0x7f);
        }
        try testing.expectEqualSlices(u8, content[0..len], written[header_len..]);

        var short: Writer = .init(out[0 .. writer.end - 1]);
        try testing.expectError(error.BufferTooShort, short.element(0x04, content[0..len]));
    }
}
