//! Command channel, agent side: probe commands delivered in report
//! responses, executed exactly once (journal-backed dedup), results
//! piggybacked on the next report as `command_results`.
//!
//! Wire protocol (panel side mirrors this):
//!   report response: { next_interval_seconds, commands: [
//!     { id: string, type: "probe", expires_at_unix: i64 (optional),
//!       payload: { kind: "tcp"|"http"|"dns", target: string,
//!                  port?: u16, family?: "auto"|"v4"|"v6",
//!                  timeout_ms?: i64 } } ] }
//!   report request adds, only when non-empty:
//!     command_results: [ { id, ok, latency_ms?, status_code?,
//!                          error?, resolved?: [string] } ]
//! Service monitors ride the same report channel: the response also
//! carries `monitors` (full definitions for this executor node), the
//! agent runs due checks locally reusing the probe executors below,
//! and results return as `monitor_results` on later reports.
//! `expires_at` (unix seconds as a number, or an ISO 8601 string) is
//! also accepted as a fallback, but `expires_at_unix` is the field the
//! panel should send. Unknown command types / probe kinds / families
//! get a terminal ok=false, error="unsupported" receipt instead of
//! failing the whole report response parse.

const std = @import("std");
const power = @import("power.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const IpAddress = Io.net.IpAddress;

pub const max_probes_per_round: usize = 4;
pub const max_commands_per_round: usize = 64;
pub const max_journal_entries: usize = 256;
pub const max_pending_results: usize = 64;
pub const journal_file_name = ".command-journal.json";

extern "c" fn alarm(seconds: c_uint) c_uint;

pub const Payload = struct {
    kind: []const u8 = "",
    target: []const u8 = "",
    /// i64, not u16, so an out-of-range port from the panel becomes an
    /// invalid_payload receipt instead of failing the response parse.
    port: ?i64 = null,
    family: ?[]const u8 = null,
    timeout_ms: ?i64 = null,
};

pub const Command = struct {
    /// String in the protocol; a JSON integer is also accepted and
    /// normalized to its decimal string so a panel-side id type change
    /// cannot wedge reporting.
    id: std.json.Value = .null,
    type: []const u8 = "",
    payload: ?Payload = null,
    expires_at_unix: ?i64 = null,
    expires_at: ?std.json.Value = null,
};

pub const MonitorDef = struct {
    id: []const u8 = "",
    name: []const u8 = "",
    kind: []const u8 = "",
    target: []const u8 = "",
    port: ?i64 = null,
    family: ?[]const u8 = null,
    interval_seconds: i64 = 60,
    timeout_ms: ?i64 = null,
    version: []const u8 = "",
};

pub const MonitorResult = struct {
    monitor_id: []const u8,
    ts: i64,
    ok: bool,
    latency_ms: ?u64 = null,
    status_code: ?u16 = null,
    @"error": ?[]const u8 = null,
};

pub const ReportResponse = struct {
    next_interval_seconds: i64 = 0,
    commands: []Command = &.{},
    monitors: []MonitorDef = &.{},
};

pub const CommandResult = struct {
    id: []const u8,
    ok: bool,
    latency_ms: ?u64 = null,
    status_code: ?u16 = null,
    @"error": ?[]const u8 = null,
    resolved: ?[]const []const u8 = null,
};

pub const PowerIntent = struct {
    id: []const u8,
    type: []const u8,
    boot_id: []const u8 = "",
    ts: i64 = 0,
};

const JournalFile = struct {
    executed: []CommandResult = &.{},
    power_intents: []PowerIntent = &.{},
};

const OwnedPowerIntent = struct {
    id: []u8,
    type: []u8,
    boot_id: []u8,
    ts: i64,

    fn clone(gpa: Allocator, intent: PowerIntent) Allocator.Error!OwnedPowerIntent {
        var out: OwnedPowerIntent = .{
            .id = try gpa.dupe(u8, intent.id),
            .type = undefined,
            .boot_id = undefined,
            .ts = intent.ts,
        };
        errdefer gpa.free(out.id);
        out.type = try gpa.dupe(u8, intent.type);
        errdefer gpa.free(out.type);
        out.boot_id = try gpa.dupe(u8, intent.boot_id);
        return out;
    }

    fn deinit(self: *OwnedPowerIntent, gpa: Allocator) void {
        gpa.free(self.id);
        gpa.free(self.type);
        gpa.free(self.boot_id);
        self.* = undefined;
    }

    fn view(self: *const OwnedPowerIntent) PowerIntent {
        return .{ .id = self.id, .type = self.type, .boot_id = self.boot_id, .ts = self.ts };
    }
};

/// A power action accepted and journaled, waiting for its receipt to
/// be delivered by a successful report before execution.
pub const PendingPower = struct {
    id: []u8,
    kind: power.Kind,
};

const Family = enum { auto, v4, v6 };

fn parseFamily(raw: ?[]const u8) ?Family {
    const s = raw orelse return .auto;
    if (std.mem.eql(u8, s, "auto")) return .auto;
    if (std.mem.eql(u8, s, "v4") or std.mem.eql(u8, s, "ipv4")) return .v4;
    if (std.mem.eql(u8, s, "v6") or std.mem.eql(u8, s, "ipv6")) return .v6;
    return null;
}

fn clampTimeoutMs(raw: ?i64) u64 {
    const v = raw orelse 3000;
    return @intCast(std.math.clamp(v, 500, 10_000));
}

/// Owned copy of a CommandResult; journal and pending queue hold these
/// because command/result strings otherwise live in a per-report arena.
const Owned = struct {
    id: []u8,
    ok: bool,
    latency_ms: ?u64 = null,
    status_code: ?u16 = null,
    @"error": ?[]u8 = null,
    resolved: ?[][]u8 = null,

    fn clone(gpa: Allocator, r: CommandResult) Allocator.Error!Owned {
        var out: Owned = .{
            .id = try gpa.dupe(u8, r.id),
            .ok = r.ok,
            .latency_ms = r.latency_ms,
            .status_code = r.status_code,
        };
        errdefer gpa.free(out.id);
        if (r.@"error") |e| out.@"error" = try gpa.dupe(u8, e);
        errdefer if (out.@"error") |e| gpa.free(e);
        if (r.resolved) |list| {
            const copy = try gpa.alloc([]u8, list.len);
            var done: usize = 0;
            errdefer {
                for (copy[0..done]) |s| gpa.free(s);
                gpa.free(copy);
            }
            for (list, 0..) |s, i| {
                copy[i] = try gpa.dupe(u8, s);
                done += 1;
            }
            out.resolved = copy;
        }
        return out;
    }

    fn deinit(self: *Owned, gpa: Allocator) void {
        gpa.free(self.id);
        if (self.@"error") |e| gpa.free(e);
        if (self.resolved) |list| {
            for (list) |s| gpa.free(s);
            gpa.free(list);
        }
        self.* = undefined;
    }

    fn view(self: *const Owned) CommandResult {
        return .{
            .id = self.id,
            .ok = self.ok,
            .latency_ms = self.latency_ms,
            .status_code = self.status_code,
            .@"error" = self.@"error",
            .resolved = if (self.resolved) |list| @ptrCast(list) else null,
        };
    }
};

pub const Engine = struct {
    io: Io,
    gpa: Allocator,
    /// Borrowed; must outlive the engine (daemon opts arena).
    state_dir: []const u8,
    user_agent: []const u8 = "sub-agent-probe",
    journal: std.ArrayList(Owned) = .empty,
    pending: std.ArrayList(Owned) = .empty,
    power_intents: std.ArrayList(OwnedPowerIntent) = .empty,
    /// Local capability switch, loaded at init; shutdown gate.
    capabilities: power.Capabilities = .{},
    /// Injected by main (spawn executor, dry-run aware); tests inject
    /// a fake. Null means power commands fail closed.
    power_executor: ?power.Executor = null,
    /// Current boot id, set by main; recorded in power intents.
    boot_id: []const u8 = "",
    power_pending: ?PendingPower = null,

    /// Loads the journal from state_dir. Missing or corrupt journal is
    /// tolerated as empty: worst case a redelivered command re-executes
    /// once, which beats refusing to start.
    pub fn init(io: Io, gpa: Allocator, state_dir: []const u8) Engine {
        var self: Engine = .{ .io = io, .gpa = gpa, .state_dir = state_dir };
        self.capabilities = power.loadCapabilities(io, gpa, state_dir);
        self.loadJournal();
        return self;
    }

    pub fn deinit(self: *Engine) void {
        for (self.journal.items) |*e| e.deinit(self.gpa);
        self.journal.deinit(self.gpa);
        for (self.pending.items) |*e| e.deinit(self.gpa);
        self.pending.deinit(self.gpa);
        for (self.power_intents.items) |*e| e.deinit(self.gpa);
        self.power_intents.deinit(self.gpa);
        if (self.power_pending) |pending_power| self.gpa.free(pending_power.id);
    }

    fn journalPath(self: *Engine, alloc: Allocator) Allocator.Error![]u8 {
        return std.fmt.allocPrint(alloc, "{s}/{s}", .{ self.state_dir, journal_file_name });
    }

    fn loadJournal(self: *Engine) void {
        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        const alloc = arena_state.allocator();
        const path = self.journalPath(alloc) catch return;
        const data = Io.Dir.cwd().readFileAlloc(self.io, path, alloc, .limited(1 << 20)) catch return;
        const parsed = std.json.parseFromSliceLeaky(JournalFile, alloc, data, .{
            .ignore_unknown_fields = true,
        }) catch return;
        for (parsed.executed) |entry| {
            if (entry.id.len == 0) continue;
            self.journalInsert(entry) catch return;
        }
        for (parsed.power_intents) |intent| {
            if (intent.id.len == 0) continue;
            self.powerIntentInsert(intent) catch return;
        }
    }

    /// Insert or replace by id, evicting oldest beyond the cap.
    fn journalInsert(self: *Engine, result: CommandResult) Allocator.Error!void {
        for (self.journal.items) |*e| {
            if (std.mem.eql(u8, e.id, result.id)) {
                const copy = try Owned.clone(self.gpa, result);
                e.deinit(self.gpa);
                e.* = copy;
                return;
            }
        }
        try self.journal.append(self.gpa, try Owned.clone(self.gpa, result));
        while (self.journal.items.len > max_journal_entries) {
            var oldest = self.journal.orderedRemove(0);
            oldest.deinit(self.gpa);
        }
    }

    fn journalFind(self: *Engine, id: []const u8) ?*Owned {
        for (self.journal.items) |*e| {
            if (std.mem.eql(u8, e.id, id)) return e;
        }
        return null;
    }

    /// tmp+rename, 600 file in a 700 dir, same pattern as saveState.
    fn saveJournal(self: *Engine) !void {
        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        const alloc = arena_state.allocator();
        const views = try alloc.alloc(CommandResult, self.journal.items.len);
        for (self.journal.items, 0..) |*e, i| views[i] = e.view();
        const intent_views = try alloc.alloc(PowerIntent, self.power_intents.items.len);
        for (self.power_intents.items, 0..) |*e, i| intent_views[i] = e.view();

        const cwd = Io.Dir.cwd();
        try cwd.createDirPath(self.io, self.state_dir);
        var dir_handle = try cwd.openDir(self.io, self.state_dir, .{ .iterate = true });
        defer dir_handle.close(self.io);
        try dir_handle.setPermissions(self.io, .fromMode(0o700));

        var out: Io.Writer.Allocating = .init(alloc);
        try std.json.Stringify.value(
            JournalFile{ .executed = views, .power_intents = intent_views },
            .{ .emit_null_optional_fields = false },
            &out.writer,
        );
        try out.writer.writeByte('\n');
        // Write + fsync before rename: a power intent must survive
        // the reboot it is about to cause.
        var file = try dir_handle.createFile(self.io, journal_file_name ++ ".tmp", .{
            .permissions = .fromMode(0o600),
            .truncate = true,
        });
        {
            defer file.close(self.io);
            var buf: [4096]u8 = undefined;
            var w = file.writerStreaming(self.io, &buf);
            try w.interface.writeAll(out.written());
            try w.interface.flush();
            try file.sync(self.io);
        }
        try dir_handle.setFilePermissions(self.io, journal_file_name ++ ".tmp", .fromMode(0o600), .{});
        try dir_handle.rename(journal_file_name ++ ".tmp", dir_handle, journal_file_name, self.io);
    }

    fn queuePending(self: *Engine, result: CommandResult) void {
        // One receipt per id in flight: a redelivery while the original
        // receipt is still unsent needs no second copy.
        for (self.pending.items) |*e| {
            if (std.mem.eql(u8, e.id, result.id)) return;
        }
        const copy = Owned.clone(self.gpa, result) catch return;
        self.pending.append(self.gpa, copy) catch {
            var c = copy;
            c.deinit(self.gpa);
            return;
        };
        while (self.pending.items.len > max_pending_results) {
            var oldest = self.pending.orderedRemove(0);
            oldest.deinit(self.gpa);
        }
    }

    /// Terminal result that involved no probe execution: journal it (so
    /// redelivery replays the same receipt) and queue the receipt. A
    /// journal save failure is not fatal here because nothing executed.
    fn recordTerminal(self: *Engine, result: CommandResult) void {
        self.journalInsert(result) catch {};
        self.saveJournal() catch {};
        self.queuePending(result);
    }

    /// Views of unsent receipts for the next report request. Caller
    /// remembers the count and calls ackSent after a successful report.
    pub fn pendingViews(self: *Engine, alloc: Allocator) Allocator.Error![]CommandResult {
        const views = try alloc.alloc(CommandResult, self.pending.items.len);
        for (self.pending.items, 0..) |*e, i| views[i] = e.view();
        return views;
    }

    pub fn ackSent(self: *Engine, count: usize) void {
        const n = @min(count, self.pending.items.len);
        for (self.pending.items[0..n]) |*e| e.deinit(self.gpa);
        self.pending.replaceRange(self.gpa, 0, n, &.{}) catch {
            // replaceRange only fails growing; shrinking cannot OOM in
            // practice, but keep the queue consistent if it ever did.
            std.mem.copyForwards(Owned, self.pending.items, self.pending.items[n..]);
            self.pending.shrinkRetainingCapacity(self.pending.items.len - n);
        };
    }

    /// Handle commands from one report response. Runs after the report
    /// alarm is cleared and before the next sample; receipts ride the
    /// following report.
    pub fn process(self: *Engine, commands: []const Command, now_unix: i64) void {
        var probes_run: usize = 0;
        for (commands[0..@min(commands.len, max_commands_per_round)]) |cmd| {
            self.processOne(cmd, now_unix, &probes_run);
        }
        // Commands beyond max_commands_per_round are ignored without a
        // receipt or journal entry; the panel can redeliver them.
    }

    fn processOne(self: *Engine, cmd: Command, now_unix: i64, probes_run: *usize) void {
        var id_buf: [32]u8 = undefined;
        const id = normalizeId(cmd.id, &id_buf) orelse return;
        if (id.len == 0 or id.len > 128) return;

        if (self.journalFind(id)) |cached| {
            // Exactly-once: replay the original result, never re-execute.
            self.queuePending(cached.view());
            return;
        }

        if (power.parseKind(cmd.type)) |kind| {
            self.processPower(id, kind, cmd, now_unix);
            return;
        }
        // Unknown types (including any attempt to flip local
        // capabilities remotely) are unsupported, payload or not.
        const payload = cmd.payload orelse {
            const err = if (std.mem.eql(u8, cmd.type, "probe"))
                "invalid_payload"
            else
                "unsupported";
            self.recordTerminal(.{ .id = id, .ok = false, .@"error" = err });
            return;
        };
        const kind_known = std.mem.eql(u8, payload.kind, "tcp") or
            std.mem.eql(u8, payload.kind, "http") or
            std.mem.eql(u8, payload.kind, "dns") or
            std.mem.eql(u8, payload.kind, "icmp");
        // Canonical type is "probe"; type equal to the kind is also
        // accepted so either panel naming works.
        const type_known = std.mem.eql(u8, cmd.type, "probe") or
            (kind_known and std.mem.eql(u8, cmd.type, payload.kind));
        if (!type_known or !kind_known) {
            self.recordTerminal(.{ .id = id, .ok = false, .@"error" = "unsupported" });
            return;
        }
        const family = parseFamily(payload.family) orelse {
            self.recordTerminal(.{ .id = id, .ok = false, .@"error" = "unsupported" });
            return;
        };
        if (commandExpiry(cmd)) |expiry| {
            if (expiry <= now_unix) {
                self.recordTerminal(.{ .id = id, .ok = false, .@"error" = "expired" });
                return;
            }
        } else if (cmd.expires_at != null) {
            self.recordTerminal(.{ .id = id, .ok = false, .@"error" = "invalid_payload" });
            return;
        }
        if (payload.port) |p| {
            if (p < 1 or p > 65535) {
                self.recordTerminal(.{ .id = id, .ok = false, .@"error" = "invalid_payload" });
                return;
            }
        }
        if (probes_run.* >= max_probes_per_round) {
            self.recordTerminal(.{ .id = id, .ok = false, .@"error" = "rate_limited" });
            return;
        }

        // Journal a placeholder BEFORE executing: if the process dies
        // mid-probe (alarm watchdog, crash, power), the restart sees
        // this id as executed and replays "interrupted" instead of
        // running the probe a second time. Fail closed if the journal
        // cannot be persisted.
        self.journalInsert(.{ .id = id, .ok = false, .@"error" = "interrupted" }) catch {
            self.queuePending(.{ .id = id, .ok = false, .@"error" = "journal_failed" });
            return;
        };
        self.saveJournal() catch {
            self.queuePending(.{ .id = id, .ok = false, .@"error" = "journal_failed" });
            return;
        };
        probes_run.* += 1;

        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        const outcome = execute(self, arena_state.allocator(), payload, family);
        const result: CommandResult = .{
            .id = id,
            .ok = outcome.ok,
            .latency_ms = outcome.latency_ms,
            .status_code = outcome.status_code,
            .@"error" = outcome.@"error",
            .resolved = outcome.resolved,
        };
        self.journalInsert(result) catch {};
        self.saveJournal() catch {};
        self.queuePending(result);
    }
    fn powerIntentInsert(self: *Engine, intent: PowerIntent) Allocator.Error!void {
        for (self.power_intents.items) |*e| {
            if (std.mem.eql(u8, e.id, intent.id)) return;
        }
        try self.power_intents.append(self.gpa, try OwnedPowerIntent.clone(self.gpa, intent));
        while (self.power_intents.items.len > max_journal_entries) {
            var oldest = self.power_intents.orderedRemove(0);
            oldest.deinit(self.gpa);
        }
    }

    fn powerIntentFind(self: *Engine, id: []const u8) ?*OwnedPowerIntent {
        for (self.power_intents.items) |*e| {
            if (std.mem.eql(u8, e.id, id)) return e;
        }
        return null;
    }

    /// Power commands: journal dedup already handled by caller via
    /// the executed journal; intent journal is the second lock so a
    /// crash between intent and receipt can never re-execute.
    fn processPower(self: *Engine, id: []const u8, kind: power.Kind, cmd: Command, now_unix: i64) void {
        if (self.powerIntentFind(id) != null) {
            // Intent already recorded: never execute twice, replay ok.
            self.queuePending(.{ .id = id, .ok = true });
            return;
        }
        if (commandExpiry(cmd)) |expiry| {
            if (expiry <= now_unix) {
                self.recordTerminal(.{ .id = id, .ok = false, .@"error" = "expired" });
                return;
            }
        } else {
            // Power commands must carry an expiry; without one they
            // could execute arbitrarily late. Fail closed.
            self.recordTerminal(.{ .id = id, .ok = false, .@"error" = "invalid_payload" });
            return;
        }
        if (kind == .shutdown and !self.capabilities.shutdown_enabled) {
            self.recordTerminal(.{ .id = id, .ok = false, .@"error" = "shutdown_disabled" });
            return;
        }
        if (self.power_executor == null or self.power_pending != null) {
            self.recordTerminal(.{ .id = id, .ok = false, .@"error" = "unsupported" });
            return;
        }
        // Journal intent + executed placeholder, fsynced, BEFORE the
        // receipt is reported and long before execution.
        self.powerIntentInsert(.{
            .id = id,
            .type = @tagName(kind),
            .boot_id = self.boot_id,
            .ts = now_unix,
        }) catch {
            self.queuePending(.{ .id = id, .ok = false, .@"error" = "journal_failed" });
            return;
        };
        self.journalInsert(.{ .id = id, .ok = true }) catch {
            self.queuePending(.{ .id = id, .ok = false, .@"error" = "journal_failed" });
            return;
        };
        self.saveJournal() catch {
            self.queuePending(.{ .id = id, .ok = false, .@"error" = "journal_failed" });
            return;
        };
        const owned_id = self.gpa.dupe(u8, id) catch {
            self.queuePending(.{ .id = id, .ok = false, .@"error" = "journal_failed" });
            return;
        };
        self.power_pending = .{ .id = owned_id, .kind = kind };
        self.queuePending(.{ .id = id, .ok = true });
    }

    /// True when a power receipt is queued and main should report
    /// immediately instead of waiting for the next interval.
    pub fn powerReceiptPending(self: *const Engine) bool {
        return self.power_pending != null;
    }

    /// Execute the pending power action. Main calls this only after
    /// the report carrying the receipt succeeded, plus a delay.
    /// Failure updates the journal and queues an error receipt; the
    /// intent stays, so the command is never retried automatically.
    pub fn executePendingPower(self: *Engine) void {
        const pending_power = self.power_pending orelse return;
        self.power_pending = null;
        defer self.gpa.free(pending_power.id);
        const executor = self.power_executor orelse return;
        executor.run(pending_power.kind) catch |err| {
            const result: CommandResult = .{
                .id = pending_power.id,
                .ok = false,
                .@"error" = @errorName(err),
            };
            self.journalInsert(result) catch {};
            self.saveJournal() catch {};
            self.queuePending(result);
        };
    }

    /// Most recent reboot intent whose recorded boot_id differs from
    /// the current one: proof the reboot happened. Returns command id.
    pub fn rebootConfirmedId(self: *Engine, current_boot_id: []const u8) ?[]const u8 {
        if (current_boot_id.len == 0) return null;
        var i = self.power_intents.items.len;
        while (i > 0) {
            i -= 1;
            const intent = &self.power_intents.items[i];
            if (!std.mem.eql(u8, intent.type, "reboot")) continue;
            if (intent.boot_id.len == 0) return null;
            if (!std.mem.eql(u8, intent.boot_id, current_boot_id)) return intent.id;
            return null;
        }
        return null;
    }
};

fn normalizeId(value: std.json.Value, buf: *[32]u8) ?[]const u8 {
    return switch (value) {
        .string => |s| s,
        .integer => |n| std.fmt.bufPrint(buf, "{d}", .{n}) catch null,
        else => null,
    };
}

fn commandExpiry(cmd: Command) ?i64 {
    if (cmd.expires_at_unix) |v| return v;
    const raw = cmd.expires_at orelse return null;
    return switch (raw) {
        .integer => |n| n,
        .string => |s| parseIso8601Unix(s),
        else => null,
    };
}

/// Minimal ISO 8601: YYYY-MM-DDTHH:MM:SS[.fff](Z|+HH:MM|-HH:MM).
/// Fallback only; the protocol field is expires_at_unix.
fn parseIso8601Unix(s: []const u8) ?i64 {
    if (s.len < 20) return null;
    const num = struct {
        fn f(text: []const u8) ?i64 {
            var v: i64 = 0;
            for (text) |c| {
                if (!std.ascii.isDigit(c)) return null;
                v = v * 10 + (c - '0');
            }
            return v;
        }
    }.f;
    if (s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != ' ') or
        s[13] != ':' or s[16] != ':') return null;
    const year = num(s[0..4]) orelse return null;
    const month = num(s[5..7]) orelse return null;
    const day = num(s[8..10]) orelse return null;
    const hour = num(s[11..13]) orelse return null;
    const minute = num(s[14..16]) orelse return null;
    const second = num(s[17..19]) orelse return null;
    if (month < 1 or month > 12 or day < 1 or day > 31 or
        hour > 23 or minute > 59 or second > 60) return null;

    var rest = s[19..];
    if (rest.len > 0 and rest[0] == '.') {
        var i: usize = 1;
        while (i < rest.len and std.ascii.isDigit(rest[i])) : (i += 1) {}
        if (i == 1) return null;
        rest = rest[i..];
    }
    var offset: i64 = 0;
    if (std.mem.eql(u8, rest, "Z") or std.mem.eql(u8, rest, "z")) {
        // UTC
    } else if (rest.len == 6 and (rest[0] == '+' or rest[0] == '-') and rest[3] == ':') {
        const oh = num(rest[1..3]) orelse return null;
        const om = num(rest[4..6]) orelse return null;
        if (oh > 23 or om > 59) return null;
        offset = oh * 3600 + om * 60;
        if (rest[0] == '-') offset = -offset;
    } else if (rest.len == 5 and (rest[0] == '+' or rest[0] == '-')) {
        const oh = num(rest[1..3]) orelse return null;
        const om = num(rest[3..5]) orelse return null;
        if (oh > 23 or om > 59) return null;
        offset = oh * 3600 + om * 60;
        if (rest[0] == '-') offset = -offset;
    } else return null;

    // days-from-civil (Howard Hinnant's algorithm)
    const y = if (month <= 2) year - 1 else year;
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const mp = @mod(month + 9, 12);
    const doy = @divTrunc(153 * mp + 2, 5) + day - 1;
    const doe = yoe * 365 + @divTrunc(yoe, 4) - @divTrunc(yoe, 100) + doy;
    const days = era * 146097 + doe - 719468;
    return days * 86400 + hour * 3600 + minute * 60 + second - offset;
}

// ---------------------------------------------------------------------
// Target safety: hard block of non-global addresses (IANA special
// registries, reasonable subset). Every resolved address in the
// family-filtered set is checked; any hit rejects the whole probe so
// a DNS answer mixing public and private addresses (rebinding) cannot
// slip the private one through.

pub fn isBlockedAddress(addr: IpAddress) bool {
    return switch (addr) {
        .ip4 => |a| isBlockedV4(a.bytes),
        .ip6 => |a| isBlockedV6(a.bytes),
    };
}

pub fn isBlockedV4(b: [4]u8) bool {
    const a = b[0];
    const c = b[1];
    if (a == 0) return true; // 0.0.0.0/8 "this network"
    if (a == 10) return true; // private
    if (a == 100 and (c & 0xc0) == 0x40) return true; // 100.64.0.0/10 CGNAT
    if (a == 127) return true; // loopback
    if (a == 169 and c == 254) return true; // link-local
    if (a == 172 and (c & 0xf0) == 16) return true; // 172.16.0.0/12 private
    if (a == 192 and c == 0 and b[2] == 0) return true; // 192.0.0.0/24 protocol assignments
    if (a == 192 and c == 0 and b[2] == 2) return true; // TEST-NET-1
    if (a == 192 and c == 88 and b[2] == 99) return true; // 6to4 relay anycast (deprecated)
    if (a == 192 and c == 168) return true; // private
    if (a == 192 and c == 31 and b[2] == 196) return true; // AS112
    if (a == 192 and c == 52 and b[2] == 193) return true; // AMT
    if (a == 192 and c == 175 and b[2] == 48) return true; // direct-delegation AS112
    if (a == 198 and c == 51 and b[2] == 100) return true; // TEST-NET-2
    if (a == 198 and (c & 0xfe) == 18) return true; // 198.18.0.0/15 benchmarking
    if (a == 203 and c == 0 and b[2] == 113) return true; // TEST-NET-3
    if ((a & 0xf0) == 224) return true; // multicast
    if ((a & 0xf0) == 240) return true; // reserved, incl. 255.255.255.255
    return false;
}

pub fn isBlockedV6(b: [16]u8) bool {
    // IPv4-mapped ::ffff:0:0/96 and deprecated IPv4-compatible ::/96:
    // judge by the embedded IPv4 address (:: and ::1 land here too).
    if (std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xff and b[11] == 0xff)
        return isBlockedV4(b[12..16].*);
    if (std.mem.allEqual(u8, b[0..12], 0)) return true;
    if (b[0] == 0x00 and b[1] == 0x64 and b[2] == 0xff and b[3] == 0x9b and
        std.mem.allEqual(u8, b[4..12], 0)) return true; // 64:ff9b::/96 NAT64
    if (b[0] == 0x00 and b[1] == 0x64 and b[2] == 0xff and b[3] == 0x9b and
        b[4] == 0x00 and b[5] == 0x01) return true; // 64:ff9b:1::/48 local NAT64
    if (b[0] == 0x01 and std.mem.allEqual(u8, b[1..8], 0)) return true; // 100::/64 discard
    if (b[0] == 0x20 and b[1] == 0x01 and b[2] == 0x0d and b[3] == 0xb8)
        return true; // documentation
    if (b[0] == 0x20 and b[1] == 0x01 and b[2] == 0x00 and b[3] == 0x00)
        return true; // 2001::/32 Teredo (embeds IPv4)
    if (b[0] == 0x20 and b[1] == 0x01 and b[2] == 0x00 and b[3] == 0x02)
        return true; // 2001:2::/48 benchmarking
    if (b[0] == 0x20 and b[1] == 0x01 and b[2] == 0x00 and (b[3] & 0xf0) == 0x10)
        return true; // 2001:10::/28 ORCHID (deprecated)
    if (b[0] == 0x20 and b[1] == 0x01 and b[2] == 0x00 and (b[3] & 0xf0) == 0x20)
        return true; // 2001:20::/28 ORCHIDv2
    if (b[0] == 0x20 and b[1] == 0x02) return true; // 2002::/16 6to4 (embeds IPv4)
    if (b[0] == 0x5f and b[1] == 0x00) return true; // 5f00::/16 SRv6 SIDs
    if ((b[0] & 0xfe) == 0xfc) return true; // fc00::/7 unique local
    if (b[0] == 0xfe and (b[1] & 0xc0) == 0x80) return true; // fe80::/10 link-local
    if (b[0] == 0xfe and (b[1] & 0xc0) == 0xc0) return true; // fec0::/10 site-local (deprecated)
    if (b[0] == 0xff) return true; // multicast
    return false;
}

// ---------------------------------------------------------------------
// Resolution and probe execution.

const Outcome = struct {
    ok: bool,
    latency_ms: ?u64 = null,
    status_code: ?u16 = null,
    @"error": ?[]const u8 = null,
    resolved: ?[]const []const u8 = null,
};

fn elapsedMs(io: Io, start_ns: i96) u64 {
    const diff = Io.Clock.awake.now(io).nanoseconds - start_ns;
    if (diff <= 0) return 0;
    return @intCast(@divTrunc(diff, 1_000_000));
}

const ResolveError = error{
    InvalidTarget,
    DnsFailed,
    NoAddress,
} || Allocator.Error;

/// Resolve host (domain or IP literal) to the family-filtered address
/// set, deduplicated, capped at 64. Does not check blocked ranges;
/// callers validate the whole set before connecting.
fn resolveAll(
    io: Io,
    alloc: Allocator,
    host_raw: []const u8,
    port: u16,
    family: Family,
) ResolveError![]IpAddress {
    var host = std.mem.trim(u8, host_raw, " \t\r\n");
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']')
        host = host[1 .. host.len - 1];
    if (host.len == 0 or host.len > 254) return error.InvalidTarget;

    if (IpAddress.parse(host, port)) |addr| {
        const matches = switch (family) {
            .auto => true,
            .v4 => addr == .ip4,
            .v6 => addr == .ip6,
        };
        if (!matches) return error.NoAddress;
        const out = try alloc.alloc(IpAddress, 1);
        out[0] = addr;
        return out;
    } else |_| {}

    const hostname = Io.net.HostName.init(host) catch return error.InvalidTarget;
    var queue_buffer: [32]Io.net.HostName.LookupResult = undefined;
    var queue: Io.Queue(Io.net.HostName.LookupResult) = .init(&queue_buffer);
    var future = io.async(Io.net.HostName.lookup, .{ hostname, io, &queue, .{
        .port = port,
        .family = switch (family) {
            .auto => null,
            .v4 => .ip4,
            .v6 => .ip6,
        },
    } });
    var list: std.ArrayList(IpAddress) = .empty;
    while (queue.getOne(io)) |result| {
        switch (result) {
            .address => |addr| {
                if (list.items.len >= 64) continue;
                var dup = false;
                for (list.items) |existing| {
                    if (sameAddress(existing, addr)) dup = true;
                }
                if (!dup) try list.append(alloc, addr);
            },
            .canonical_name => continue,
        }
    } else |err| switch (err) {
        error.Closed => {},
        error.Canceled => return error.DnsFailed,
    }
    future.await(io) catch |err| switch (err) {
        error.UnknownHostName, error.NoAddressReturned => {
            if (list.items.len == 0) return error.DnsFailed;
        },
        else => {
            if (list.items.len == 0) return error.DnsFailed;
        },
    };
    if (list.items.len == 0) return error.NoAddress;
    return list.items;
}

fn sameAddress(a: IpAddress, b: IpAddress) bool {
    return switch (a) {
        .ip4 => |x| switch (b) {
            .ip4 => |y| std.mem.eql(u8, &x.bytes, &y.bytes),
            .ip6 => false,
        },
        .ip6 => |x| switch (b) {
            .ip6 => |y| std.mem.eql(u8, &x.bytes, &y.bytes),
            .ip4 => false,
        },
    };
}

fn formatAddress(alloc: Allocator, addr: IpAddress) Allocator.Error![]u8 {
    return switch (addr) {
        .ip4 => |a| std.fmt.allocPrint(alloc, "{d}.{d}.{d}.{d}", .{
            a.bytes[0], a.bytes[1], a.bytes[2], a.bytes[3],
        }),
        .ip6 => |a| std.fmt.allocPrint(alloc, "{f}", .{
            Io.net.Ip6Address.Unresolved{ .bytes = a.bytes, .interface_name = null },
        }),
    };
}

/// Resolve + validate; on failure returns the Outcome to report.
fn resolveChecked(
    io: Io,
    alloc: Allocator,
    host: []const u8,
    port: u16,
    family: Family,
    start_ns: i96,
) union(enum) { ok: []IpAddress, failed: Outcome } {
    const addrs = resolveAll(io, alloc, host, port, family) catch |err| {
        return .{ .failed = .{
            .ok = false,
            .latency_ms = elapsedMs(io, start_ns),
            .@"error" = switch (err) {
                error.InvalidTarget => "invalid_target",
                error.NoAddress => "no_address",
                else => "dns_failed",
            },
        } };
    };
    for (addrs) |addr| {
        if (isBlockedAddress(addr)) {
            return .{ .failed = .{
                .ok = false,
                .latency_ms = elapsedMs(io, start_ns),
                .@"error" = "blocked_private_target",
            } };
        }
    }
    return .{ .ok = addrs };
}

// Nonblocking connect with a poll deadline, via libc directly.
// IpAddress.connect's ConnectOptions.timeout cannot be used: in Zig
// 0.17.1 the Threaded implementation panics with
// "TODO implement netConnectIpPosix with timeout" (observed in local
// smoke), which would kill the daemon on the first TCP probe.
const SockaddrIn = extern struct {
    family: u16,
    port: u16, // network byte order
    addr: [4]u8,
    zero: [8]u8 = @splat(0),
};
const SockaddrIn6 = extern struct {
    family: u16,
    port: u16, // network byte order
    flowinfo: u32 = 0,
    addr: [16]u8,
    scope_id: u32 = 0,
};
const PollFd = extern struct {
    fd: c_int,
    events: i16,
    revents: i16 = 0,
};
extern "c" fn socket(domain: c_int, sock_type: c_int, protocol: c_int) c_int;
extern "c" fn connect(fd: c_int, addr: *const anyopaque, len: u32) c_int;
extern "c" fn poll(fds: [*]PollFd, nfds: c_ulong, timeout_ms: c_int) c_int;
extern "c" fn getsockopt(fd: c_int, level: c_int, optname: c_int, optval: *anyopaque, optlen: *u32) c_int;
extern "c" fn close(fd: c_int) c_int;
extern "c" fn sendto(fd: c_int, buf: *const anyopaque, len: usize, flags: c_int, addr: *const anyopaque, addr_len: u32) isize;
extern "c" fn recvfrom(fd: c_int, buf: *anyopaque, len: usize, flags: c_int, addr: ?*anyopaque, addr_len: ?*u32) isize;

fn errnoName(e: std.posix.E) []const u8 {
    return switch (e) {
        .CONNREFUSED => "connection_refused",
        .TIMEDOUT => "timeout",
        .HOSTUNREACH => "host_unreachable",
        .NETUNREACH => "network_unreachable",
        .CONNRESET => "connection_reset",
        .ACCES, .PERM => "access_denied",
        else => "connect_failed",
    };
}

/// One nonblocking connect attempt bounded by timeout_ms.
/// Returns null on success, else the error name for the receipt.
fn connectOne(addr: IpAddress, timeout_ms: i64) ?[]const u8 {
    const af_inet: c_int = 2;
    const af_inet6: c_int = 10;
    const sock_stream_nonblock_cloexec: c_int = 1 | 0o4000 | 0o2000000;
    const fd = socket(
        if (addr == .ip4) af_inet else af_inet6,
        sock_stream_nonblock_cloexec,
        0,
    );
    if (fd < 0) return "connect_failed";
    defer _ = close(fd);

    var in4: SockaddrIn = undefined;
    var in6: SockaddrIn6 = undefined;
    const sockaddr: *const anyopaque = switch (addr) {
        .ip4 => |a| blk: {
            in4 = .{ .family = 2, .port = std.mem.nativeToBig(u16, a.port), .addr = a.bytes };
            break :blk &in4;
        },
        .ip6 => |a| blk: {
            in6 = .{
                .family = 10,
                .port = std.mem.nativeToBig(u16, a.port),
                .addr = a.bytes,
                .scope_id = a.interface.index,
            };
            break :blk &in6;
        },
    };
    const addr_len: u32 = if (addr == .ip4) @sizeOf(SockaddrIn) else @sizeOf(SockaddrIn6);
    if (connect(fd, sockaddr, addr_len) == 0) return null;
    const connect_errno = std.posix.errno(-1);
    if (connect_errno != .INPROGRESS) return errnoName(connect_errno);

    var pfd: PollFd = .{ .fd = fd, .events = 0x4 }; // POLLOUT
    while (true) {
        const rc = poll(@ptrCast(&pfd), 1, @intCast(@max(timeout_ms, 0)));
        if (rc == 0) return "timeout";
        if (rc < 0) {
            if (std.posix.errno(-1) == .INTR) continue;
            return "connect_failed";
        }
        break;
    }
    var so_error: c_int = 0;
    var opt_len: u32 = @sizeOf(c_int);
    // SOL_SOCKET=1, SO_ERROR=4 on Linux.
    if (getsockopt(fd, 1, 4, &so_error, &opt_len) != 0) return "connect_failed";
    if (so_error == 0) return null;
    return errnoName(@fromBackingInt(@intCast(so_error)));
}

/// Try each address in order within the overall deadline; first success
/// wins. Returns null on success, else the last error name.
fn connectAny(
    io: Io,
    addrs: []const IpAddress,
    deadline_ns: i96,
) ?[]const u8 {
    var last: []const u8 = "connect_failed";
    for (addrs) |addr| {
        const remaining_ns = deadline_ns - Io.Clock.awake.now(io).nanoseconds;
        if (remaining_ns <= 0) return "timeout";
        const remaining_ms: i64 = @intCast(@max(@divTrunc(remaining_ns, 1_000_000), 1));
        if (connectOne(addr, remaining_ms)) |err_name| {
            last = err_name;
            continue;
        }
        return null;
    }
    return last;
}

fn execute(engine: *Engine, alloc: Allocator, payload: Payload, family: Family) Outcome {
    const io = engine.io;
    const timeout_ms = clampTimeoutMs(payload.timeout_ms);
    // std.http.Client and DNS lookup have no caller timeout. The alarm
    // watchdog is the backstop: timeout budget + 15s for DNS/TLS/read
    // slack. If it fires the process exits, the service manager
    // respawns it, the journal placeholder already recorded makes the
    // redelivered command replay "interrupted", and only this receipt
    // is lost. TCP connects use a poll deadline (see connectOne).
    _ = alarm(@intCast(timeout_ms / 1000 + 15));
    defer _ = alarm(0);

    const start_ns = Io.Clock.awake.now(io).nanoseconds;
    const deadline_ns = start_ns + @as(i96, @intCast(timeout_ms)) * 1_000_000;
    const target = std.mem.trim(u8, payload.target, " \t\r\n");
    if (target.len == 0 or target.len > 2048)
        return .{ .ok = false, .@"error" = "invalid_target" };

    if (std.mem.eql(u8, payload.kind, "dns")) {
        const port: u16 = if (payload.port) |p| @intCast(p) else 443;
        const addrs = switch (resolveChecked(io, alloc, target, port, family, start_ns)) {
            .ok => |a| a,
            .failed => |o| return o,
        };
        const count = @min(addrs.len, 8);
        const resolved = alloc.alloc([]const u8, count) catch
            return .{ .ok = false, .@"error" = "out_of_memory" };
        for (addrs[0..count], 0..) |addr, i| {
            resolved[i] = formatAddress(alloc, addr) catch
                return .{ .ok = false, .@"error" = "out_of_memory" };
        }
        return .{
            .ok = true,
            .latency_ms = elapsedMs(io, start_ns),
            .resolved = resolved,
        };
    }

    if (std.mem.eql(u8, payload.kind, "tcp")) {
        const port: u16 = if (payload.port) |p| @intCast(p) else 443;
        const addrs = switch (resolveChecked(io, alloc, target, port, family, start_ns)) {
            .ok => |a| a,
            .failed => |o| return o,
        };
        if (connectAny(io, addrs, deadline_ns)) |err_name| {
            return .{
                .ok = false,
                .latency_ms = elapsedMs(io, start_ns),
                .@"error" = err_name,
            };
        }
        return .{ .ok = true, .latency_ms = elapsedMs(io, start_ns) };
    }

    if (std.mem.eql(u8, payload.kind, "icmp")) {
        const addrs = switch (resolveChecked(io, alloc, target, 0, family, start_ns)) {
            .ok => |a| a,
            .failed => |o| return o,
        };
        if (icmpAny(io, addrs, deadline_ns)) |err_name| {
            return .{
                .ok = false,
                .latency_ms = elapsedMs(io, start_ns),
                .@"error" = err_name,
            };
        }
        return .{ .ok = true, .latency_ms = elapsedMs(io, start_ns) };
    }

    // http
    const uri = std.Uri.parse(target) catch
        return .{ .ok = false, .@"error" = "invalid_target" };
    const is_https = std.mem.eql(u8, uri.scheme, "https");
    if (!is_https and !std.mem.eql(u8, uri.scheme, "http"))
        return .{ .ok = false, .@"error" = "invalid_target" };
    if (uri.user != null or uri.password != null)
        return .{ .ok = false, .@"error" = "invalid_target" };
    const host_component = uri.host orelse
        return .{ .ok = false, .@"error" = "invalid_target" };
    var host_buf: [Io.net.HostName.max_len]u8 = undefined;
    const host = host_component.toRaw(&host_buf) catch
        return .{ .ok = false, .@"error" = "invalid_target" };
    const port: u16 = uri.port orelse if (is_https) 443 else 80;

    // Pre-validate and pre-connect against the checked address set.
    // std.http then re-resolves on its own (it cannot pin a validated
    // IP while keeping SNI/Host), so a rebinding answer between the
    // check and the fetch is a known residual risk; not following
    // redirects removes the redirect-to-private variant of it.
    const addrs = switch (resolveChecked(io, alloc, host, port, family, start_ns)) {
        .ok => |a| a,
        .failed => |o| return o,
    };
    if (connectAny(io, addrs, deadline_ns)) |err_name| {
        return .{
            .ok = false,
            .latency_ms = elapsedMs(io, start_ns),
            .@"error" = err_name,
        };
    }

    // std.http.Client has no timeout, so race the fetch against a
    // sleep for the remaining budget with Io.Select and cancel the
    // loser. Cancellation interrupts the socket waits; the alarm
    // watchdog in execute() remains the backstop if a fetch ever
    // ignores cancellation.
    const remaining_ms: i64 = @intCast(@divTrunc(deadline_ns - Io.Clock.awake.now(io).nanoseconds, 1_000_000));
    if (remaining_ms <= 0) {
        return .{
            .ok = false,
            .latency_ms = elapsedMs(io, start_ns),
            .@"error" = "timeout",
        };
    }
    const FetchRace = union(enum) {
        fetch: ?u16, // status code, null on fetch failure
        timeout: void,
    };
    const race = struct {
        fn fetchTask(
            task_io: Io,
            gpa: Allocator,
            url: []const u8,
            user_agent: []const u8,
        ) ?u16 {
            var client: std.http.Client = .{ .allocator = gpa, .io = task_io };
            defer client.deinit();
            var discard_buf: [4096]u8 = undefined;
            var discarding: Io.Writer.Discarding = .init(&discard_buf);
            const result = client.fetch(.{
                .location = .{ .url = url },
                .method = .GET,
                .extra_headers = &.{
                    .{ .name = "user-agent", .value = user_agent },
                },
                .headers = .{ .user_agent = .omit },
                .response_writer = &discarding.writer,
                .keep_alive = false,
                .redirect_behavior = .unhandled,
            }) catch return null;
            return @backingInt(result.status);
        }
        fn sleepTask(task_io: Io, ms: i64) void {
            Io.sleep(task_io, .fromMilliseconds(ms), .awake) catch {};
        }
    };
    var race_buffer: [2]FetchRace = undefined;
    var select: Io.Select(FetchRace) = .init(io, &race_buffer);
    select.concurrent(.fetch, race.fetchTask, .{
        io, engine.gpa, target, engine.user_agent,
    }) catch {
        return .{
            .ok = false,
            .latency_ms = elapsedMs(io, start_ns),
            .@"error" = "http_failed",
        };
    };
    select.async(.timeout, race.sleepTask, .{ io, remaining_ms });
    const winner = select.await() catch {
        select.cancelDiscard();
        return .{
            .ok = false,
            .latency_ms = elapsedMs(io, start_ns),
            .@"error" = "http_failed",
        };
    };
    select.cancelDiscard();
    const status_code = switch (winner) {
        .timeout => return .{
            .ok = false,
            .latency_ms = elapsedMs(io, start_ns),
            .@"error" = "timeout",
        },
        .fetch => |maybe_status| maybe_status orelse return .{
            .ok = false,
            .latency_ms = elapsedMs(io, start_ns),
            .@"error" = "http_failed",
        },
    };
    // Any HTTP response (including 3xx, which is not followed, and
    // 4xx/5xx) means the target answered; the panel judges the code.
    return .{
        .ok = true,
        .latency_ms = elapsedMs(io, start_ns),
        .status_code = status_code,
    };
}

// ---------------------------------------------------------------------
// ICMP echo. Packet construction, checksum, probe identity and reply
// matching adapted from luodaoyi/komari-zig-agent (MIT License,
// Copyright (c) 2026 luodaoyi), src/protocol/ping.zig. Differences:
// UDP ping socket (SOCK_DGRAM) is tried first and raw only as
// fallback, per this project's design for unprivileged containers;
// no Windows support. If neither socket can be opened the result is
// icmp_unsupported, never a fabricated latency.

var icmp_probe_counter = std.atomic.Value(u32).init(1);

const IcmpIdentity = struct { ident: u16, seq: u16, payload: [8]u8 };

fn icmpChecksum(bytes: []const u8) u16 {
    var sum: u32 = 0;
    var i: usize = 0;
    while (i + 1 < bytes.len) : (i += 2) {
        sum += (@as(u32, bytes[i]) << 8) | bytes[i + 1];
    }
    if (i < bytes.len) sum += @as(u32, bytes[i]) << 8;
    while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
    return @as(u16, @intCast(~sum & 0xffff));
}

fn nextIcmpIdentity() IcmpIdentity {
    const nonce = icmp_probe_counter.fetchAdd(1, .monotonic);
    const value: u64 = if (nonce == 0) 1 else nonce;
    var payload: [8]u8 = undefined;
    std.mem.writeInt(u64, payload[0..], value, .big);
    return .{
        .ident = @truncate(value >> 16),
        .seq = @truncate(value),
        .payload = payload,
    };
}

const IcmpSocket = struct { fd: c_int, privileged: bool };

/// UDP ping socket first (unprivileged where ping_group_range
/// allows), raw socket as fallback.
fn openIcmpSocket(is_v6: bool) ?IcmpSocket {
    const domain: c_int = if (is_v6) 10 else 2; // AF_INET6 / AF_INET
    const proto: c_int = if (is_v6) 58 else 1; // IPPROTO_ICMPV6 / ICMP
    const cloexec: c_int = 0o2000000;
    const dgram = socket(domain, 2 | cloexec, proto); // SOCK_DGRAM
    if (dgram >= 0) return .{ .fd = dgram, .privileged = false };
    const raw = socket(domain, 3 | cloexec, proto); // SOCK_RAW
    if (raw >= 0) return .{ .fd = raw, .privileged = true };
    return null;
}

fn isEchoReply(bytes: []const u8, is_v6: bool, ident: u16, seq: u16, payload: []const u8, privileged: bool) bool {
    var off: usize = 0;
    if (!is_v6 and bytes.len >= 20 and (bytes[0] >> 4) == 4)
        off = (bytes[0] & 0x0f) * 4;
    if (is_v6 and bytes.len >= 40 and (bytes[0] >> 4) == 6) off = 40;
    if (bytes.len < off + 8) return false;
    const want_type: u8 = if (is_v6) 129 else 0;
    if (bytes[off] != want_type or bytes[off + 1] != 0) return false;
    if (privileged) {
        const got_ident = (@as(u16, bytes[off + 4]) << 8) | bytes[off + 5];
        if (got_ident != ident) return false;
    }
    const got_seq = (@as(u16, bytes[off + 6]) << 8) | bytes[off + 7];
    if (got_seq != seq) return false;
    const body = bytes[off + 8 ..];
    return body.len == payload.len and std.mem.eql(u8, body, payload);
}

/// One echo attempt; null on reply, else error name.
fn icmpOne(addr: IpAddress, deadline_ns: i96, io: Io) ?[]const u8 {
    const is_v6 = addr == .ip6;
    const opened = openIcmpSocket(is_v6) orelse return "icmp_unsupported";
    defer _ = close(opened.fd);

    const identity = nextIcmpIdentity();
    var packet: [16]u8 = @splat(0);
    packet[0] = if (is_v6) 128 else 8; // echo request
    std.mem.writeInt(u16, packet[4..6], identity.ident, .big);
    std.mem.writeInt(u16, packet[6..8], identity.seq, .big);
    @memcpy(packet[8..16], &identity.payload);
    if (!is_v6) {
        // ICMPv6 checksum is filled by the kernel (needs pseudo-header).
        std.mem.writeInt(u16, packet[2..4], icmpChecksum(&packet), .big);
    }

    var in4: SockaddrIn = undefined;
    var in6: SockaddrIn6 = undefined;
    const sockaddr: *const anyopaque = switch (addr) {
        .ip4 => |a| blk: {
            in4 = .{ .family = 2, .port = 0, .addr = a.bytes };
            break :blk &in4;
        },
        .ip6 => |a| blk: {
            in6 = .{ .family = 10, .port = 0, .addr = a.bytes, .scope_id = a.interface.index };
            break :blk &in6;
        },
    };
    const addr_len: u32 = if (is_v6) @sizeOf(SockaddrIn6) else @sizeOf(SockaddrIn);
    if (sendto(opened.fd, &packet, packet.len, 0, sockaddr, addr_len) < 0) {
        return switch (std.posix.errno(-1)) {
            .PERM, .ACCES => "icmp_unsupported",
            else => "icmp_failed",
        };
    }
    while (true) {
        const remaining_ns = deadline_ns - Io.Clock.awake.now(io).nanoseconds;
        if (remaining_ns <= 0) return "timeout";
        var pfd: PollFd = .{ .fd = opened.fd, .events = 0x1 }; // POLLIN
        const rc = poll(@ptrCast(&pfd), 1, @intCast(@max(@divTrunc(remaining_ns, 1_000_000), 1)));
        if (rc == 0) return "timeout";
        if (rc < 0) {
            if (std.posix.errno(-1) == .INTR) continue;
            return "icmp_failed";
        }
        var buf: [1500]u8 = undefined;
        const n = recvfrom(opened.fd, &buf, buf.len, 0, null, null);
        if (n < 0) {
            if (std.posix.errno(-1) == .INTR) continue;
            return "icmp_failed";
        }
        if (isEchoReply(buf[0..@intCast(n)], is_v6, identity.ident, identity.seq, &identity.payload, opened.privileged))
            return null;
        // Not our reply; keep waiting until the deadline.
    }
}

fn icmpAny(io: Io, addrs: []const IpAddress, deadline_ns: i96) ?[]const u8 {
    var last: []const u8 = "icmp_failed";
    for (addrs) |addr| {
        if (Io.Clock.awake.now(io).nanoseconds >= deadline_ns) return "timeout";
        if (icmpOne(addr, deadline_ns, io)) |err_name| {
            if (std.mem.eql(u8, err_name, "icmp_unsupported")) return err_name;
            last = err_name;
            continue;
        }
        return null;
    }
    return last;
}

// ---------------------------------------------------------------------
// Service monitor scheduling. Definitions arrive in full on every
// report response; the agent keeps the latest set, runs due checks
// locally (reusing execute() and its private-target blocking), and
// queues results for the next report. Scheduling uses the awake
// clock; result timestamps use unix time.

pub const max_monitors: usize = 64;
pub const max_monitor_results: usize = 128;
pub const max_monitors_per_round: usize = 4;

const OwnedMonitor = struct {
    id: []u8,
    version: []u8,
    kind: []u8,
    target: []u8,
    port: ?i64 = null,
    family: ?[]u8 = null,
    interval_seconds: i64 = 60,
    timeout_ms: ?i64 = null,
    next_due_ns: i96 = 0,

    fn clone(gpa: Allocator, def: MonitorDef, due_ns: i96) Allocator.Error!OwnedMonitor {
        var out: OwnedMonitor = .{
            .id = try gpa.dupe(u8, def.id),
            .version = try gpa.dupe(u8, def.version),
            .kind = try gpa.dupe(u8, def.kind),
            .target = try gpa.dupe(u8, def.target),
            .port = def.port,
            .interval_seconds = std.math.clamp(def.interval_seconds, 30, 3600),
            .timeout_ms = def.timeout_ms,
            .next_due_ns = due_ns,
        };
        errdefer out.deinit(gpa);
        if (def.family) |f| out.family = try gpa.dupe(u8, f);
        return out;
    }

    fn deinit(self: *OwnedMonitor, gpa: Allocator) void {
        gpa.free(self.id);
        gpa.free(self.version);
        gpa.free(self.kind);
        gpa.free(self.target);
        if (self.family) |f| gpa.free(f);
        self.* = undefined;
    }

    fn sameDefinition(self: *const OwnedMonitor, def: MonitorDef) bool {
        if (!std.mem.eql(u8, self.version, def.version)) return false;
        if (!std.mem.eql(u8, self.kind, def.kind)) return false;
        if (!std.mem.eql(u8, self.target, def.target)) return false;
        if (self.port != def.port) return false;
        const fam_a = self.family orelse "auto";
        const fam_b = def.family orelse "auto";
        if (!std.mem.eql(u8, fam_a, fam_b)) return false;
        if (self.interval_seconds != std.math.clamp(def.interval_seconds, 30, 3600)) return false;
        if (self.timeout_ms != def.timeout_ms) return false;
        return true;
    }
};

const OwnedMonitorResult = struct {
    monitor_id: []u8,
    ts: i64,
    ok: bool,
    latency_ms: ?u64 = null,
    status_code: ?u16 = null,
    @"error": ?[]u8 = null,

    fn deinit(self: *OwnedMonitorResult, gpa: Allocator) void {
        gpa.free(self.monitor_id);
        if (self.@"error") |e| gpa.free(e);
        self.* = undefined;
    }

    fn view(self: *const OwnedMonitorResult) MonitorResult {
        return .{
            .monitor_id = self.monitor_id,
            .ts = self.ts,
            .ok = self.ok,
            .latency_ms = self.latency_ms,
            .status_code = self.status_code,
            .@"error" = self.@"error",
        };
    }
};

pub const MonitorScheduler = struct {
    io: Io,
    gpa: Allocator,
    engine: *Engine,
    monitors: std.ArrayList(OwnedMonitor) = .empty,
    results: std.ArrayList(OwnedMonitorResult) = .empty,

    pub fn init(io: Io, gpa: Allocator, engine: *Engine) MonitorScheduler {
        return .{ .io = io, .gpa = gpa, .engine = engine };
    }

    pub fn deinit(self: *MonitorScheduler) void {
        for (self.monitors.items) |*m| m.deinit(self.gpa);
        self.monitors.deinit(self.gpa);
        for (self.results.items) |*r| r.deinit(self.gpa);
        self.results.deinit(self.gpa);
    }

    /// Replace the definition set. New or changed monitors are due
    /// immediately; unchanged ones keep their schedule; removed ones
    /// are dropped.
    pub fn applyDefinitions(self: *MonitorScheduler, defs: []const MonitorDef, now_ns: i96) void {
        var next: std.ArrayList(OwnedMonitor) = .empty;
        for (defs[0..@min(defs.len, max_monitors)]) |def| {
            if (def.id.len == 0 or def.id.len > 128) continue;
            var kept: ?OwnedMonitor = null;
            for (self.monitors.items) |*existing| {
                if (std.mem.eql(u8, existing.id, def.id) and existing.sameDefinition(def)) {
                    kept = existing.*;
                    existing.id = &.{};
                    existing.version = &.{};
                    existing.kind = &.{};
                    existing.target = &.{};
                    existing.family = null;
                    break;
                }
            }
            if (kept) |m| {
                next.append(self.gpa, m) catch {
                    var copy = m;
                    copy.deinit(self.gpa);
                };
            } else {
                const owned = OwnedMonitor.clone(self.gpa, def, now_ns) catch continue;
                next.append(self.gpa, owned) catch {
                    var copy = owned;
                    copy.deinit(self.gpa);
                };
            }
        }
        for (self.monitors.items) |*m| {
            if (m.id.len > 0) m.deinit(self.gpa);
        }
        self.monitors.deinit(self.gpa);
        self.monitors = next;
    }

    pub fn nextDueNs(self: *const MonitorScheduler) ?i96 {
        var best: ?i96 = null;
        for (self.monitors.items) |*m| {
            if (best == null or m.next_due_ns < best.?) best = m.next_due_ns;
        }
        return best;
    }

    /// Run due monitors, at most max_monitors_per_round per call.
    /// Returns how many ran. now_unix stamps results.
    pub fn runDue(self: *MonitorScheduler, now_ns: i96, now_unix: i64) usize {
        var ran: usize = 0;
        for (self.monitors.items) |*m| {
            if (ran >= max_monitors_per_round) break;
            if (m.next_due_ns > now_ns) continue;
            // Schedule from now, not from the missed slot, so a long
            // offline period does not burst catch-up checks.
            m.next_due_ns = now_ns + @as(i96, @intCast(m.interval_seconds)) * 1_000_000_000;
            ran += 1;
            self.runOne(m, now_unix);
        }
        return ran;
    }

    fn runOne(self: *MonitorScheduler, m: *OwnedMonitor, now_unix: i64) void {
        const family = parseFamily(m.family) orelse {
            self.queueResult(m.id, now_unix, .{ .ok = false, .@"error" = "unsupported" });
            return;
        };
        const kind_known = std.mem.eql(u8, m.kind, "tcp") or
            std.mem.eql(u8, m.kind, "http") or
            std.mem.eql(u8, m.kind, "dns") or
            std.mem.eql(u8, m.kind, "icmp");
        if (!kind_known) {
            self.queueResult(m.id, now_unix, .{ .ok = false, .@"error" = "unsupported" });
            return;
        }
        if (m.port) |port| {
            if (port < 1 or port > 65535) {
                self.queueResult(m.id, now_unix, .{ .ok = false, .@"error" = "invalid_payload" });
                return;
            }
        }
        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        const outcome = execute(self.engine, arena_state.allocator(), .{
            .kind = m.kind,
            .target = m.target,
            .port = m.port,
            .family = m.family,
            .timeout_ms = m.timeout_ms,
        }, family);
        self.queueResult(m.id, now_unix, outcome);
    }

    fn queueResult(self: *MonitorScheduler, monitor_id: []const u8, ts: i64, outcome: Outcome) void {
        var owned: OwnedMonitorResult = .{
            .monitor_id = self.gpa.dupe(u8, monitor_id) catch return,
            .ts = ts,
            .ok = outcome.ok,
            .latency_ms = outcome.latency_ms,
            .status_code = outcome.status_code,
        };
        if (outcome.@"error") |e| {
            owned.@"error" = self.gpa.dupe(u8, e) catch null;
        }
        self.results.append(self.gpa, owned) catch {
            owned.deinit(self.gpa);
            return;
        };
        while (self.results.items.len > max_monitor_results) {
            var oldest = self.results.orderedRemove(0);
            oldest.deinit(self.gpa);
        }
    }

    pub fn pendingViews(self: *MonitorScheduler, alloc: Allocator) Allocator.Error![]MonitorResult {
        const views = try alloc.alloc(MonitorResult, self.results.items.len);
        for (self.results.items, 0..) |*r, i| views[i] = r.view();
        return views;
    }

    pub fn ackSent(self: *MonitorScheduler, count: usize) void {
        const n = @min(count, self.results.items.len);
        for (self.results.items[0..n]) |*r| r.deinit(self.gpa);
        self.results.replaceRange(self.gpa, 0, n, &.{}) catch {
            std.mem.copyForwards(OwnedMonitorResult, self.results.items, self.results.items[n..]);
            self.results.shrinkRetainingCapacity(self.results.items.len - n);
        };
    }
};

// ---------------------------------------------------------------------
// Tests

test "blocked address table" {
    const blocked = [_][]const u8{
        "0.0.0.0",         "0.1.2.3",                "10.0.0.1",           "10.255.255.255",
        "100.64.0.0",      "100.100.1.1",            "100.127.255.255",    "127.0.0.1",
        "127.53.0.1",      "169.254.169.254",        "172.16.0.1",         "172.31.255.255",
        "192.0.0.1",       "192.0.2.1",              "192.88.99.1",        "192.168.1.1",
        "198.51.100.1",    "198.18.0.1",             "198.19.255.255",     "203.0.113.1",
        "224.0.0.1",       "239.1.1.1",              "240.0.0.1",          "255.255.255.255",
        "::",              "::1",                    "::127.0.0.1",        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1",
        "100::1",          "2001:db8::1",            "2001::1",            "2001:2::1",
        "2001:10::1",      "2001:20::1",             "2002:7f00:1::1",     "5f00::1",
        "fc00::1",         "fd12:3456::1",           "fe80::1",            "febf::1",
        "fec0::1",         "ff02::1",
    };
    for (blocked) |text| {
        const addr = try IpAddress.parse(text, 443);
        if (!isBlockedAddress(addr)) std.debug.print("should block: {s}\n", .{text});
        try std.testing.expect(isBlockedAddress(addr));
    }
    const allowed = [_][]const u8{
        "1.1.1.1",              "8.8.8.8",        "93.184.216.34",
        "100.63.255.255",       "100.128.0.1",    "172.15.0.1",
        "172.32.0.1",           "192.0.1.1",      "192.0.3.1",
        "192.167.1.1",          "192.169.1.1",    "198.17.0.1",
        "198.20.0.1",           "198.51.99.1",    "203.0.114.1",
        "223.255.255.255",      "::ffff:8.8.8.8", "2606:4700:4700::1111",
        "2001:4860:4860::8888", "2001:db9::1",    "2003::1",
        "3fff::1",
    };
    for (allowed) |text| {
        const addr = try IpAddress.parse(text, 443);
        if (isBlockedAddress(addr)) std.debug.print("should allow: {s}\n", .{text});
        try std.testing.expect(!isBlockedAddress(addr));
    }
}

test "command json parse and result serialize" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    const resp = try std.json.parseFromSliceLeaky(ReportResponse, alloc,
        \\{"next_interval_seconds":30,"commands":[
        \\ {"id":"c1","type":"probe","expires_at_unix":4102444800,
        \\  "payload":{"kind":"tcp","target":"example.com","port":443,
        \\             "family":"v4","timeout_ms":2000}},
        \\ {"id":"c2","type":"reboot","payload":{"kind":"tcp","target":"x"}},
        \\ {"id":"c3","type":"probe","expires_at":"2100-01-01T00:00:00Z",
        \\  "payload":{"kind":"dns","target":"example.com"}},
        \\ {"id":42,"type":"probe","payload":{"kind":"http","target":"https://example.com/"}}
        \\]}
    , .{ .ignore_unknown_fields = true });
    try std.testing.expectEqual(@as(usize, 4), resp.commands.len);
    try std.testing.expectEqualStrings("tcp", resp.commands[0].payload.?.kind);
    try std.testing.expectEqual(@as(?i64, 443), resp.commands[0].payload.?.port);
    try std.testing.expectEqual(@as(?i64, 4102444800), commandExpiry(resp.commands[0]));
    try std.testing.expectEqual(@as(?i64, 4102444800), commandExpiry(resp.commands[2]));

    var out: Io.Writer.Allocating = .init(alloc);
    try std.json.Stringify.value(CommandResult{
        .id = "c1",
        .ok = true,
        .latency_ms = 12,
        .resolved = &.{"93.184.216.34"},
    }, .{ .emit_null_optional_fields = false }, &out.writer);
    try std.testing.expectEqualStrings(
        \\{"id":"c1","ok":true,"latency_ms":12,"resolved":["93.184.216.34"]}
    , out.written());
}

test "iso8601 expiry parse" {
    try std.testing.expectEqual(@as(?i64, 0), parseIso8601Unix("1970-01-01T00:00:00Z"));
    try std.testing.expectEqual(@as(?i64, 946684800), parseIso8601Unix("2000-01-01T00:00:00Z"));
    try std.testing.expectEqual(@as(?i64, 946684800), parseIso8601Unix("2000-01-01T08:00:00+08:00"));
    try std.testing.expectEqual(@as(?i64, 946684800), parseIso8601Unix("1999-12-31T19:00:00.500-05:00"));
    try std.testing.expectEqual(@as(?i64, null), parseIso8601Unix("not a date"));
    try std.testing.expectEqual(@as(?i64, null), parseIso8601Unix("2000-13-01T00:00:00Z"));
}

fn testEngineDir(alloc: Allocator, tmp: *std.testing.TmpDir) ![]u8 {
    return std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/state", .{tmp.sub_path});
}

fn parseCommands(alloc: Allocator, json: []const u8) ![]Command {
    const resp = try std.json.parseFromSliceLeaky(ReportResponse, alloc, json, .{
        .ignore_unknown_fields = true,
    });
    return resp.commands;
}

test "journal round trip, dedup across restart, terminal receipts" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try testEngineDir(alloc, &tmp);

    const now: i64 = 1_800_000_000;
    {
        var engine = Engine.init(io, std.testing.allocator, dir);
        defer engine.deinit();
        const commands = try parseCommands(alloc,
            \\{"commands":[
            \\ {"id":"u1","type":"shell","payload":{"kind":"tcp","target":"example.com"}},
            \\ {"id":"u2","type":"probe","payload":{"kind":"ping","target":"example.com"}},
            \\ {"id":"e1","type":"probe","expires_at_unix":100,
            \\  "payload":{"kind":"tcp","target":"example.com"}},
            \\ {"id":"b1","type":"probe","payload":{"kind":"tcp","target":"127.0.0.1","port":443}},
            \\ {"id":"b2","type":"probe","payload":{"kind":"dns","target":"10.0.0.5"}}
            \\]}
        );
        engine.process(commands, now);
        const views = try engine.pendingViews(alloc);
        try std.testing.expectEqual(@as(usize, 5), views.len);
        try std.testing.expectEqualStrings("unsupported", views[0].@"error".?);
        try std.testing.expectEqualStrings("unsupported", views[1].@"error".?);
        try std.testing.expectEqualStrings("expired", views[2].@"error".?);
        try std.testing.expectEqualStrings("blocked_private_target", views[3].@"error".?);
        try std.testing.expectEqualStrings("blocked_private_target", views[4].@"error".?);
        for (views) |v| try std.testing.expect(!v.ok);

        // Redelivery in the same run: receipts already pending, no dupes.
        engine.process(commands, now);
        try std.testing.expectEqual(@as(usize, 5), engine.pending.items.len);

        // Journal file: 600 perms, holds the executed ids.
        const path = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ dir, journal_file_name });
        const stat = try Io.Dir.cwd().statFile(io, path, .{});
        try std.testing.expectEqual(@as(u32, 0o600), stat.permissions.toMode() & 0o777);
        const data = try Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(1 << 20));
        try std.testing.expect(std.mem.findPosLinear(u8, data, 0, "\"b1\"") != null);

        engine.ackSent(views.len);
        try std.testing.expectEqual(@as(usize, 0), engine.pending.items.len);
    }
    {
        // Restart: journal reloaded, redelivered commands replay the
        // cached result instead of executing again.
        var engine = Engine.init(io, std.testing.allocator, dir);
        defer engine.deinit();
        try std.testing.expectEqual(@as(usize, 5), engine.journal.items.len);
        const commands = try parseCommands(alloc,
            \\{"commands":[
            \\ {"id":"b1","type":"probe","payload":{"kind":"tcp","target":"127.0.0.1","port":443}}
            \\]}
        );
        engine.process(commands, now);
        const views = try engine.pendingViews(alloc);
        try std.testing.expectEqual(@as(usize, 1), views.len);
        try std.testing.expectEqualStrings("blocked_private_target", views[0].@"error".?);
    }
}

test "corrupt journal tolerated" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try testEngineDir(alloc, &tmp);
    try Io.Dir.cwd().createDirPath(io, dir);
    const path = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ dir, journal_file_name });
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = "{not json" });
    var engine = Engine.init(io, std.testing.allocator, dir);
    defer engine.deinit();
    try std.testing.expectEqual(@as(usize, 0), engine.journal.items.len);
}

test "probe rate limit and pending/journal caps" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try testEngineDir(alloc, &tmp);
    var engine = Engine.init(io, std.testing.allocator, dir);
    defer engine.deinit();
    const now: i64 = 1_800_000_000;

    // Five executable probes in one round (all blocked targets, so no
    // network): the fifth is rate_limited.
    var json: Io.Writer.Allocating = .init(alloc);
    try json.writer.writeAll("{\"commands\":[");
    for (0..5) |i| {
        if (i > 0) try json.writer.writeByte(',');
        try json.writer.print(
            "{{\"id\":\"r{d}\",\"type\":\"probe\",\"payload\":{{\"kind\":\"tcp\",\"target\":\"127.0.0.1\"}}}}",
            .{i},
        );
    }
    try json.writer.writeAll("]}");
    engine.process(try parseCommands(alloc, json.written()), now);
    const views = try engine.pendingViews(alloc);
    try std.testing.expectEqual(@as(usize, 5), views.len);
    try std.testing.expectEqualStrings("blocked_private_target", views[3].@"error".?);
    try std.testing.expectEqualStrings("rate_limited", views[4].@"error".?);
    engine.ackSent(views.len);

    // Pending queue drops oldest beyond 64.
    for (0..3) |round| {
        var batch: Io.Writer.Allocating = .init(alloc);
        try batch.writer.writeAll("{\"commands\":[");
        for (0..30) |i| {
            if (i > 0) try batch.writer.writeByte(',');
            try batch.writer.print(
                "{{\"id\":\"p{d}-{d}\",\"type\":\"nope\",\"payload\":{{\"kind\":\"tcp\",\"target\":\"x\"}}}}",
                .{ round, i },
            );
        }
        try batch.writer.writeAll("]}");
        engine.process(try parseCommands(alloc, batch.written()), now);
    }
    try std.testing.expectEqual(max_pending_results, engine.pending.items.len);
    try std.testing.expectEqualStrings("p0-26", engine.pending.items[0].id);
}

test "connectOne loopback success and refused" {
    const io = std.testing.io;
    var addr = try IpAddress.parse("127.0.0.1", 0);
    var server = try addr.listen(io, .{});
    const bound_port = server.socket.address.getPort();
    try std.testing.expect(bound_port != 0);
    // Direct connectOne call: the blocked-range check lives in
    // resolveChecked, this only exercises the poll-deadline connect.
    try std.testing.expectEqual(
        @as(?[]const u8, null),
        connectOne(try IpAddress.parse("127.0.0.1", bound_port), 2000),
    );
    server.deinit(io);
    const refused = connectOne(try IpAddress.parse("127.0.0.1", bound_port), 2000);
    try std.testing.expectEqualStrings("connection_refused", refused.?);
}

test "icmp checksum and reply matching" {
    // RFC 1071 example checksum.
    const data = [_]u8{ 0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7 };
    try std.testing.expectEqual(@as(u16, 0x220d), icmpChecksum(&data));

    const identity = nextIcmpIdentity();
    var reply: [16]u8 = @splat(0);
    reply[0] = 0; // echo reply v4
    std.mem.writeInt(u16, reply[4..6], identity.ident, .big);
    std.mem.writeInt(u16, reply[6..8], identity.seq, .big);
    @memcpy(reply[8..16], &identity.payload);
    try std.testing.expect(isEchoReply(&reply, false, identity.ident, identity.seq, &identity.payload, true));
    // Datagram ping sockets rewrite the ident; matching must not
    // require it when not privileged.
    try std.testing.expect(isEchoReply(&reply, false, 0x1234, identity.seq, &identity.payload, false));
    try std.testing.expect(!isEchoReply(&reply, false, identity.ident, identity.seq +% 1, &identity.payload, true));
    // With an IPv4 header prepended (raw socket).
    var raw_reply: [36]u8 = @splat(0);
    raw_reply[0] = 0x45;
    @memcpy(raw_reply[20..36], &reply);
    try std.testing.expect(isEchoReply(&raw_reply, false, identity.ident, identity.seq, &identity.payload, true));

    var reply6: [16]u8 = @splat(0);
    reply6[0] = 129; // echo reply v6
    std.mem.writeInt(u16, reply6[4..6], identity.ident, .big);
    std.mem.writeInt(u16, reply6[6..8], identity.seq, .big);
    @memcpy(reply6[8..16], &identity.payload);
    try std.testing.expect(isEchoReply(&reply6, true, identity.ident, identity.seq, &identity.payload, true));
    try std.testing.expect(!isEchoReply(&reply6, false, identity.ident, identity.seq, &identity.payload, true));
}

test "icmp unsupported when no socket can open" {
    // An address family the kernel rejects for ICMP sockets exercises
    // the unsupported path without depending on privileges: use a v6
    // address but force failure by passing an already-past deadline
    // is timeout, so instead directly check openIcmpSocket behavior
    // is either a socket or null, and icmpOne on a blocked-by-policy
    // target is handled before this layer. The deterministic part:
    // reply matching and checksum above; here we only assert that a
    // past-deadline attempt reports timeout/unsupported, never ok.
    const io = std.testing.io;
    const addr = try IpAddress.parse("1.1.1.1", 0);
    const past = Io.Clock.awake.now(io).nanoseconds - 1_000_000;
    const result = icmpOne(addr, past, io);
    try std.testing.expect(result != null);
    try std.testing.expect(
        std.mem.eql(u8, result.?, "timeout") or
            std.mem.eql(u8, result.?, "icmp_unsupported") or
            std.mem.eql(u8, result.?, "icmp_failed"),
    );
}

test "monitor scheduler due, reschedule, definition sync, result cap" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try testEngineDir(alloc, &tmp);
    var engine = Engine.init(io, std.testing.allocator, dir);
    defer engine.deinit();
    var scheduler = MonitorScheduler.init(io, std.testing.allocator, &engine);
    defer scheduler.deinit();

    const t0: i96 = 1_000_000_000_000;
    // Blocked target: no network traffic, deterministic failure.
    const defs = [_]MonitorDef{
        .{ .id = "m1", .kind = "tcp", .target = "127.0.0.1", .port = 443, .interval_seconds = 60, .version = "v1" },
        .{ .id = "m2", .kind = "bogus", .target = "example.com", .interval_seconds = 30, .version = "v1" },
    };
    scheduler.applyDefinitions(&defs, t0);
    try std.testing.expectEqual(@as(usize, 2), scheduler.monitors.items.len);
    // New definitions are due immediately.
    try std.testing.expectEqual(@as(usize, 2), scheduler.runDue(t0, 1_800_000_000));
    try std.testing.expectEqual(@as(usize, 2), scheduler.results.items.len);
    try std.testing.expectEqualStrings("blocked_private_target", scheduler.results.items[0].@"error".?);
    try std.testing.expectEqualStrings("unsupported", scheduler.results.items[1].@"error".?);
    // Not due again until the interval passes.
    try std.testing.expectEqual(@as(usize, 0), scheduler.runDue(t0 + 10_000_000_000, 1_800_000_010));
    // m2 (30s) due, m1 (60s) not yet.
    try std.testing.expectEqual(@as(usize, 1), scheduler.runDue(t0 + 31_000_000_000, 1_800_000_031));

    // Unchanged definitions keep schedule; changed version is due now;
    // removed definitions drop out.
    const defs2 = [_]MonitorDef{
        .{ .id = "m1", .kind = "tcp", .target = "127.0.0.1", .port = 443, .interval_seconds = 60, .version = "v2" },
    };
    scheduler.applyDefinitions(&defs2, t0 + 40_000_000_000);
    try std.testing.expectEqual(@as(usize, 1), scheduler.monitors.items.len);
    try std.testing.expectEqual(@as(usize, 1), scheduler.runDue(t0 + 40_000_000_000, 1_800_000_040));

    // Result queue cap: 128, oldest dropped.
    for (0..200) |i| {
        scheduler.queueResult("m1", @intCast(i), .{ .ok = true, .latency_ms = 1 });
    }
    try std.testing.expectEqual(max_monitor_results, scheduler.results.items.len);
    const views = try scheduler.pendingViews(alloc);
    try std.testing.expectEqual(max_monitor_results, views.len);
    scheduler.ackSent(views.len);
    try std.testing.expectEqual(@as(usize, 0), scheduler.results.items.len);
}

test "power shutdown gate, expiry, dedup, boot confirm" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try testEngineDir(alloc, &tmp);
    const now: i64 = 1_800_000_000;

    const Fake = struct {
        calls: usize = 0,
        last: ?power.Kind = null,
        fail: bool = false,
        fn run(ctx: *anyopaque, kind: power.Kind) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            self.last = kind;
            if (self.fail) return error.FakeFailure;
        }
    };
    var fake: Fake = .{};

    {
        var engine = Engine.init(io, std.testing.allocator, dir);
        defer engine.deinit();
        engine.power_executor = .{ .ctx = &fake, .run_fn = Fake.run };
        engine.boot_id = "boot-a";
        // Shutdown switch defaults off: refused, executor untouched.
        try std.testing.expect(!engine.capabilities.shutdown_enabled);
        engine.process(try parseCommands(alloc,
            \\{"commands":[
            \\ {"id":"s1","type":"shutdown","payload":{},"expires_at_unix":1800000300},
            \\ {"id":"r0","type":"reboot","payload":{},"expires_at_unix":100},
            \\ {"id":"c1","type":"capabilities","payload":{"shutdown_enabled":true},"expires_at_unix":1800000300}
            \\]}
        ), now);
        const views = try engine.pendingViews(alloc);
        try std.testing.expectEqual(@as(usize, 3), views.len);
        try std.testing.expectEqualStrings("shutdown_disabled", views[0].@"error".?);
        try std.testing.expectEqualStrings("expired", views[1].@"error".?);
        try std.testing.expectEqualStrings("unsupported", views[2].@"error".?);
        try std.testing.expectEqual(@as(usize, 0), fake.calls);
        try std.testing.expect(!engine.powerReceiptPending());
        engine.ackSent(views.len);

        // Reboot accepted: intent journaled, receipt queued, not yet run.
        engine.process(try parseCommands(alloc,
            \\{"commands":[{"id":"r1","type":"reboot","payload":{},"expires_at_unix":1800000300}]}
        ), now);
        try std.testing.expect(engine.powerReceiptPending());
        try std.testing.expectEqual(@as(usize, 0), fake.calls);
        const receipt = try engine.pendingViews(alloc);
        try std.testing.expect(receipt[0].ok);
        engine.ackSent(receipt.len);
        engine.executePendingPower();
        try std.testing.expectEqual(@as(usize, 1), fake.calls);
        try std.testing.expectEqual(power.Kind.reboot, fake.last.?);

        // Redelivery never re-executes.
        engine.process(try parseCommands(alloc,
            \\{"commands":[{"id":"r1","type":"reboot","payload":{},"expires_at_unix":1800000300}]}
        ), now);
        engine.executePendingPower();
        try std.testing.expectEqual(@as(usize, 1), fake.calls);
        // Same boot id: not confirmed yet.
        try std.testing.expect(engine.rebootConfirmedId("boot-a") == null);
    }
    {
        // Restart with a different boot id: reboot confirmed, and a
        // redelivered reboot still does not execute again.
        var engine = Engine.init(io, std.testing.allocator, dir);
        defer engine.deinit();
        engine.power_executor = .{ .ctx = &fake, .run_fn = Fake.run };
        engine.boot_id = "boot-b";
        try std.testing.expectEqualStrings("r1", engine.rebootConfirmedId("boot-b").?);
        engine.process(try parseCommands(alloc,
            \\{"commands":[{"id":"r1","type":"reboot","payload":{},"expires_at_unix":1800000300}]}
        ), now);
        engine.executePendingPower();
        try std.testing.expectEqual(@as(usize, 1), fake.calls);

        // Shutdown with local switch on executes via fake only.
        engine.capabilities.shutdown_enabled = true;
        engine.process(try parseCommands(alloc,
            \\{"commands":[{"id":"s2","type":"shutdown","payload":{},"expires_at_unix":1800000300}]}
        ), now);
        try std.testing.expect(engine.powerReceiptPending());
        engine.executePendingPower();
        try std.testing.expectEqual(@as(usize, 2), fake.calls);
        try std.testing.expectEqual(power.Kind.shutdown, fake.last.?);
    }
}
