//! Power control (reboot/shutdown), agent side.
//!
//! Safety model (design draft 4.3): only the two enum actions exist,
//! executed with a fixed argv via std.process.spawn, never through a
//! shell and never with panel-supplied arguments. Shutdown is gated
//! by a local-only capability switch (.capabilities.json in the state
//! dir, default off); the panel can observe the switch state but has
//! no command that flips it. Dry-run mode (SUB_AGENT_POWER_DRY_RUN=1)
//! logs instead of executing, for smoke tests.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const capabilities_file_name = ".capabilities.json";
pub const dry_run_env = "SUB_AGENT_POWER_DRY_RUN";

pub const Kind = enum { reboot, shutdown };

pub fn parseKind(raw: []const u8) ?Kind {
    if (std.mem.eql(u8, raw, "reboot")) return .reboot;
    if (std.mem.eql(u8, raw, "shutdown")) return .shutdown;
    return null;
}

pub const Capabilities = struct {
    shutdown_enabled: bool = false,
};

/// Load the local capability switch. Missing or corrupt file means
/// everything off (fail closed, shutdown stays disabled).
pub fn loadCapabilities(io: Io, gpa: Allocator, state_dir: []const u8) Capabilities {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    const path = std.fmt.allocPrint(alloc, "{s}/{s}", .{ state_dir, capabilities_file_name }) catch
        return .{};
    const data = Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(1 << 16)) catch
        return .{};
    return std.json.parseFromSliceLeaky(Capabilities, alloc, data, .{
        .ignore_unknown_fields = true,
    }) catch .{};
}

/// Persist the local capability switch (600 file in a 700 dir, tmp +
/// rename + fsync, same pattern as panel state).
pub fn saveCapabilities(io: Io, gpa: Allocator, state_dir: []const u8, caps: Capabilities) !void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(io, state_dir);
    var dir_handle = try cwd.openDir(io, state_dir, .{ .iterate = true });
    defer dir_handle.close(io);
    try dir_handle.setPermissions(io, .fromMode(0o700));

    var out: Io.Writer.Allocating = .init(alloc);
    try std.json.Stringify.value(caps, .{ .whitespace = .indent_2 }, &out.writer);
    try out.writer.writeByte('\n');

    const tmp_name = capabilities_file_name ++ ".tmp";
    var file = try dir_handle.createFile(io, tmp_name, .{
        .permissions = .fromMode(0o600),
        .truncate = true,
    });
    {
        defer file.close(io);
        var buf: [1024]u8 = undefined;
        var w = file.writerStreaming(io, &buf);
        try w.interface.writeAll(out.written());
        try w.interface.flush();
        try file.sync(io);
    }
    try dir_handle.setFilePermissions(io, tmp_name, .fromMode(0o600), .{});
    try dir_handle.rename(tmp_name, dir_handle, capabilities_file_name, io);
}

/// Fixed candidate argv lists. Absolute paths first; bare names are
/// resolved by std.process against the parent PATH. The panel cannot
/// influence any of this.
pub fn candidates(kind: Kind) []const []const u8 {
    return switch (kind) {
        .reboot => &.{ "/sbin/reboot", "/usr/sbin/reboot", "reboot" },
        .shutdown => &.{ "/sbin/poweroff", "/usr/sbin/poweroff", "poweroff" },
    };
}

/// Executor interface so tests inject a fake and never really reboot.
pub const Executor = struct {
    ctx: *anyopaque,
    run_fn: *const fn (ctx: *anyopaque, kind: Kind) anyerror!void,

    pub fn run(self: Executor, kind: Kind) anyerror!void {
        return self.run_fn(self.ctx, kind);
    }
};

/// Production executor: spawn the first candidate that exists, wait
/// for it, non-zero exit is an error. No shell, fixed argv.
pub const SpawnExecutor = struct {
    io: Io,
    dry_run: bool = false,

    pub fn executor(self: *SpawnExecutor) Executor {
        return .{ .ctx = self, .run_fn = runImpl };
    }

    fn runImpl(ctx: *anyopaque, kind: Kind) anyerror!void {
        const self: *SpawnExecutor = @ptrCast(@alignCast(ctx));
        if (self.dry_run) {
            var buf: [256]u8 = undefined;
            var w = Io.File.stderr().writerStreaming(self.io, &buf);
            w.interface.print("power dry-run: would execute {s} (SUB_AGENT_POWER_DRY_RUN=1)\n", .{
                @tagName(kind),
            }) catch {};
            w.interface.flush() catch {};
            return;
        }
        var last_err: anyerror = error.FileNotFound;
        for (candidates(kind)) |exe| {
            var child = std.process.spawn(self.io, .{
                .argv = &.{exe},
                .stdin = .ignore,
                .stdout = .ignore,
                .stderr = .ignore,
            }) catch |err| {
                last_err = err;
                continue;
            };
            const term = child.wait(self.io) catch |err| {
                last_err = err;
                continue;
            };
            switch (term) {
                .exited => |code| {
                    if (code == 0) return;
                    last_err = error.PowerCommandFailed;
                },
                else => last_err = error.PowerCommandFailed,
            }
        }
        return last_err;
    }
};

/// Read current boot id (empty when unavailable).
pub fn readBootId(io: Io, alloc: Allocator) []const u8 {
    const data = Io.Dir.cwd().readFileAlloc(
        io,
        "/proc/sys/kernel/random/boot_id",
        alloc,
        .limited(4096),
    ) catch return "";
    return std.mem.trim(u8, data, " \t\r\n");
}

test "capabilities default off and round trip" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    const dir = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/state", .{tmp.sub_path});

    // Missing file: shutdown disabled.
    try std.testing.expect(!loadCapabilities(io, std.testing.allocator, dir).shutdown_enabled);

    try saveCapabilities(io, std.testing.allocator, dir, .{ .shutdown_enabled = true });
    try std.testing.expect(loadCapabilities(io, std.testing.allocator, dir).shutdown_enabled);

    const path = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ dir, capabilities_file_name });
    const stat = try Io.Dir.cwd().statFile(io, path, .{});
    try std.testing.expectEqual(@as(u32, 0o600), stat.permissions.toMode() & 0o777);

    try saveCapabilities(io, std.testing.allocator, dir, .{ .shutdown_enabled = false });
    try std.testing.expect(!loadCapabilities(io, std.testing.allocator, dir).shutdown_enabled);
}

test "capabilities corrupt file fails closed" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    const dir = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    try Io.Dir.cwd().writeFile(io, .{
        .sub_path = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ dir, capabilities_file_name }),
        .data = "not json",
    });
    try std.testing.expect(!loadCapabilities(io, std.testing.allocator, dir).shutdown_enabled);
}

test "kind parse and fixed candidates" {
    try std.testing.expectEqual(Kind.reboot, parseKind("reboot").?);
    try std.testing.expectEqual(Kind.shutdown, parseKind("shutdown").?);
    try std.testing.expect(parseKind("poweroff") == null);
    try std.testing.expect(parseKind("capabilities") == null);
    try std.testing.expectEqualStrings("/sbin/reboot", candidates(.reboot)[0]);
    try std.testing.expectEqualStrings("/sbin/poweroff", candidates(.shutdown)[0]);
}
