const std = @import("std");
const build_options = @import("build_options");
const collect = @import("collect.zig");
const probe = @import("probe.zig");
const power = @import("power.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const variant: []const u8 = build_options.variant;
const proxy_capable: bool = build_options.proxy_capable;
const version = "v0.6.0-dev";
const default_state_dir = "/etc/sub-agent";
const sample_interval_ns: i96 = 3_000_000_000;
const max_pending: usize = 28800;
const max_response_bytes: usize = 1 << 20;

const PanelState = struct {
    panel_url: []const u8,
    node_id: []const u8,
    token: []const u8,
    variant: []const u8 = "",
};

const EnrollRequest = struct {
    code: []const u8,
    variant: []const u8,
    static: collect.StaticInfo,
};

const EnrollResponse = struct {
    node_id: []const u8,
    token: []const u8,
    next_interval_seconds: i64 = 0,
};

const Event = struct {
    type: []const u8,
    ts: i64,
    command_id: ?[]const u8 = null,
};

const ReportRequest = struct {
    seq: u64,
    samples: []const collect.Sample,
    events: ?[]const Event = null,
    static: ?*const collect.StaticInfo = null,
    /// Receipts for commands from earlier report responses; omitted
    /// (emit_null_optional_fields=false) when nothing is pending.
    command_results: ?[]const probe.CommandResult = null,
    /// Service monitor results since the last successful report.
    monitor_results: ?[]const probe.MonitorResult = null,
    /// Local capability switch state; panel can observe, never set.
    capabilities: power.Capabilities = .{},
};

const ReportResponse = probe.ReportResponse;

const Ctx = struct {
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    power_dry_run: bool = false,
};

pub fn main(init: std.process.Init) void {
    // Own Io instance with a real async limit: the default is cpu_count-1,
    // which is 0 on single-core containers, and then std.http's
    // happy-eyeballs connect cannot race IPv6 against IPv4, so a domain
    // resolving to AAAA on a host without IPv6 route hangs forever.
    // Worker stack must stay >= 512KiB: with link_libc on glibc,
    // pthread_create returns EINVAL for a 256KiB stack (TLS + guard),
    // and std.Thread.spawn treats EINVAL as unreachable, so the first
    // async task (any http fetch) panics the process. 1MiB is virtual
    // reservation; only touched pages count against RAM.
    var threaded: Io.Threaded = .init(init.gpa, .{
        .async_limit = .limited(16),
        .concurrent_limit = .limited(16),
        .stack_size = 1024 * 1024,
    });
    defer threaded.deinit();
    const dry_run_value = init.environ_map.get(power.dry_run_env) orelse "";
    const ctx: Ctx = .{
        .io = threaded.io(),
        .gpa = init.gpa,
        .arena = init.arena.allocator(),
        .power_dry_run = std.mem.eql(u8, dry_run_value, "1"),
    };
    const args = init.minimal.args.toSlice(ctx.arena) catch std.process.exit(1);
    run(ctx, if (args.len > 0) args[1..] else &.{}) catch |err| {
        if (err != error.Reported) {
            errPrint(ctx.io, "error: {s}\n", .{@errorName(err)});
        }
        std.process.exit(1);
    };
}

/// Print "error: ..." to stderr and return error.Reported so main exits 1
/// without printing the error name again.
fn fail(io: Io, comptime fmt: []const u8, args: anytype) error{Reported} {
    errPrint(io, "error: " ++ fmt ++ "\n", args);
    return error.Reported;
}

fn outPrint(io: Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [4096]u8 = undefined;
    var w = Io.File.stdout().writerStreaming(io, &buf);
    w.interface.print(fmt, args) catch {};
    w.interface.flush() catch {};
}

fn errPrint(io: Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [4096]u8 = undefined;
    var w = Io.File.stderr().writerStreaming(io, &buf);
    w.interface.print(fmt, args) catch {};
    w.interface.flush() catch {};
}

fn run(ctx: Ctx, args: []const [:0]const u8) !void {
    if (args.len == 0) return usage(ctx.io);
    const cmd = args[0];
    if (std.mem.eql(u8, cmd, "enroll")) {
        return cmdEnroll(ctx, args[1..]);
    } else if (std.mem.eql(u8, cmd, "daemon")) {
        return cmdDaemon(ctx, args[1..]);
    } else if (std.mem.eql(u8, cmd, "capabilities")) {
        return cmdCapabilities(ctx, args[1..]);
    } else if (std.mem.eql(u8, cmd, "status")) {
        return cmdStatus(ctx, args[1..]);
    } else if (std.mem.eql(u8, cmd, "version") or std.mem.eql(u8, cmd, "--version") or
        std.mem.eql(u8, cmd, "-v"))
    {
        outPrint(ctx.io, "{s} {s}\n", .{ variant, version });
    } else if (std.mem.eql(u8, cmd, "help") or std.mem.eql(u8, cmd, "--help") or
        std.mem.eql(u8, cmd, "-h"))
    {
        usage(ctx.io);
    } else {
        return fail(ctx.io, "unknown command \"{s}\"", .{cmd});
    }
}

fn usage(io: Io) void {
    outPrint(io,
        \\{s} {s}
        \\
        \\Usage:
        \\  {s} enroll --panel https://panel.example.com --code CODE [--state-dir /etc/sub-agent]
        \\  {s} daemon [--state-dir /etc/sub-agent]
        \\  {s} status [--state-dir /etc/sub-agent]
        \\  {s} capabilities [--shutdown on|off] [--state-dir /etc/sub-agent]
        \\  {s} version
        \\
    , .{ variant, version, variant, variant, variant, variant, variant });
}

const Opts = struct {
    panel: []const u8 = "",
    code: []const u8 = "",
    state_dir: []const u8 = default_state_dir,
    shutdown: ?bool = null,
};

fn parseOpts(io: Io, args: []const [:0]const u8) !Opts {
    var opts: Opts = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        var key: []const u8 = arg;
        var inline_value: ?[]const u8 = null;
        if (std.mem.findScalar(u8, arg, '=')) |eq| {
            key = arg[0..eq];
            inline_value = arg[eq + 1 ..];
        }
        const is_panel = std.mem.eql(u8, key, "--panel");
        const is_code = std.mem.eql(u8, key, "--code");
        const is_state_dir = std.mem.eql(u8, key, "--state-dir");
        const is_shutdown = std.mem.eql(u8, key, "--shutdown");
        if (!is_panel and !is_code and !is_state_dir and !is_shutdown) {
            return fail(io, "unknown flag {s}", .{key});
        }
        const value = inline_value orelse blk: {
            i += 1;
            if (i >= args.len) return fail(io, "{s} requires a value", .{key});
            break :blk args[i];
        };
        if (is_panel) {
            opts.panel = value;
        } else if (is_code) {
            opts.code = value;
        } else if (is_shutdown) {
            if (std.mem.eql(u8, value, "on")) {
                opts.shutdown = true;
            } else if (std.mem.eql(u8, value, "off")) {
                opts.shutdown = false;
            } else {
                return fail(io, "--shutdown must be on or off", .{});
            }
        } else {
            opts.state_dir = value;
        }
    }
    return opts;
}

fn cmdEnroll(ctx: Ctx, args: []const [:0]const u8) !void {
    const opts = try parseOpts(ctx.io, args);
    if (opts.panel.len == 0 or opts.code.len == 0) {
        return fail(ctx.io, "--panel and --code are required", .{});
    }
    const base = normalizePanelUrl(ctx.arena, opts.panel) catch |err| switch (err) {
        error.MustUseHttps => return fail(ctx.io, "panel URL must use https outside localhost", .{}),
        error.InvalidUrl => return fail(ctx.io, "panel must be an http(s) URL", .{}),
        else => return err,
    };
    var client = PanelClient.init(ctx, base);
    defer client.deinit();
    const col = collect.Collector.init(ctx.io, "/");
    var msg: ?[]const u8 = null;
    const resp = client.enroll(ctx.arena, .{
        .code = opts.code,
        .variant = variant,
        .static = col.staticInfo(ctx.arena, variant, proxy_capable, version),
    }, &msg) catch {
        return fail(ctx.io, "{s}", .{msg orelse "enroll failed"});
    };
    try saveState(ctx, opts.state_dir, .{
        .panel_url = base,
        .node_id = resp.node_id,
        .token = resp.token,
        .variant = variant,
    });
    outPrint(ctx.io, "enrolled node {s} ({s}), next report in {d}s\n", .{
        resp.node_id, variant, clampInterval(resp.next_interval_seconds),
    });
}

/// Local-only capability switch. The panel can observe the state in
/// reports but has no command to change it.
fn cmdCapabilities(ctx: Ctx, args: []const [:0]const u8) !void {
    const opts = try parseOpts(ctx.io, args);
    var caps = power.loadCapabilities(ctx.io, ctx.gpa, opts.state_dir);
    if (opts.shutdown) |enabled| {
        caps.shutdown_enabled = enabled;
        try power.saveCapabilities(ctx.io, ctx.gpa, opts.state_dir, caps);
    }
    outPrint(ctx.io, "shutdown_enabled: {s}\n", .{
        if (caps.shutdown_enabled) "true" else "false",
    });
}

fn cmdStatus(ctx: Ctx, args: []const [:0]const u8) !void {
    const opts = try parseOpts(ctx.io, args);
    const state = try loadState(ctx, opts.state_dir);
    var scratch = std.heap.ArenaAllocator.init(ctx.gpa);
    defer scratch.deinit();

    var col = collect.Collector.init(ctx.io, "/");
    _ = col.sample(scratch.allocator());
    _ = scratch.reset(.retain_capacity);
    Io.sleep(ctx.io, .fromMilliseconds(200), .awake) catch {};
    const sample = col.sample(scratch.allocator());
    outPrint(ctx.io,
        \\variant: {s}
        \\version: {s}
        \\panel: {s}
        \\node: {s}
        \\cpu: {d:.1}%
        \\memory: {d}/{d} bytes
        \\uptime: {d}s
        \\
    , .{
        variant,            version,            state.panel_url,     state.node_id,
        sample.cpu_percent, sample.memory_used, sample.memory_total, sample.uptime_seconds,
    });
}

var stop_flag = std.atomic.Value(bool).init(false);

fn onStopSignal(_: std.posix.SIG) callconv(.c) void {
    stop_flag.store(true, .seq_cst);
}

extern "c" fn alarm(seconds: c_uint) c_uint;
extern "c" fn _exit(status: c_int) noreturn;

fn onAlarmSignal(_: std.posix.SIG) callconv(.c) void {
    // std.http.Client has no timeout; a hung report kills the process and
    // the service manager respawns it.
    _exit(1);
}

fn installSignal(sig: std.posix.SIG, handler: std.posix.Sigaction.handler_fn) void {
    const act: std.posix.Sigaction = .{
        .handler = .{ .handler = handler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(sig, &act, null);
}

fn cmdDaemon(ctx: Ctx, args: []const [:0]const u8) !void {
    const opts = try parseOpts(ctx.io, args);
    const state = try loadState(ctx, opts.state_dir);
    if (state.variant.len > 0 and !std.mem.eql(u8, state.variant, variant)) {
        return fail(ctx.io, "state was enrolled as {s} but binary is {s}", .{ state.variant, variant });
    }
    installSignal(.INT, onStopSignal);
    installSignal(.TERM, onStopSignal);
    installSignal(.ALRM, onAlarmSignal);

    var client = PanelClient.init(ctx, state.panel_url);
    defer client.deinit();
    var col = collect.Collector.init(ctx.io, "/");
    try runDaemon(ctx, &state, opts.state_dir, &col, &client);
}

fn runDaemon(ctx: Ctx, state: *const PanelState, state_dir: []const u8, col: *collect.Collector, client: *PanelClient) !void {
    const static_info = col.staticInfo(ctx.arena, variant, proxy_capable, version);

    var pending: std.ArrayList(collect.Sample) = .empty;
    defer pending.deinit(ctx.gpa);
    var events: std.ArrayList(Event) = .empty;
    defer events.deinit(ctx.gpa);

    var scratch = std.heap.ArenaAllocator.init(ctx.gpa);
    defer scratch.deinit();

    var engine = probe.Engine.init(ctx.io, ctx.gpa, state_dir);
    defer engine.deinit();
    engine.user_agent = "sub-agent/" ++ version ++ " (" ++ variant ++ ")";
    var power_executor: power.SpawnExecutor = .{ .io = ctx.io, .dry_run = ctx.power_dry_run };
    engine.power_executor = power_executor.executor();
    engine.boot_id = static_info.boot_id orelse "";
    if (ctx.power_dry_run) {
        errPrint(ctx.io, "power dry-run enabled ({s}=1): reboot/shutdown will be logged, not executed\n", .{power.dry_run_env});
    }
    var scheduler = probe.MonitorScheduler.init(ctx.io, ctx.gpa, &engine);
    defer scheduler.deinit();

    try pending.append(ctx.gpa, col.sample(scratch.allocator()));
    _ = scratch.reset(.retain_capacity);
    try events.append(ctx.gpa, .{ .type = "boot", .ts = unixNow(ctx.io) });
    if (engine.rebootConfirmedId(engine.boot_id)) |command_id| {
        try events.append(ctx.gpa, .{
            .type = "reboot_confirmed",
            .ts = unixNow(ctx.io),
            .command_id = command_id,
        });
    }

    var seq: u64 = @intCast(@max(unixNow(ctx.io), 0));
    var first_report = true;
    var failures: u32 = 0;
    var next_report_ns = Io.Clock.awake.now(ctx.io).nanoseconds;
    var next_sample_ns = next_report_ns + sample_interval_ns;

    while (!stop_flag.load(.seq_cst)) {
        const now_ns = Io.Clock.awake.now(ctx.io).nanoseconds;
        if (now_ns >= next_report_ns) {
            seq += 1;
            var msg: ?[]const u8 = null;
            const result_views = engine.pendingViews(scratch.allocator()) catch &.{};
            const sent_results = result_views.len;
            const monitor_views = scheduler.pendingViews(scratch.allocator()) catch &.{};
            const sent_monitor_results = monitor_views.len;
            engine.capabilities = power.loadCapabilities(ctx.io, ctx.gpa, state_dir);
            const req: ReportRequest = .{
                .seq = seq,
                .samples = pending.items,
                .events = if (events.items.len > 0) events.items else null,
                .static = if (first_report) &static_info else null,
                .command_results = if (sent_results > 0) result_views else null,
                .monitor_results = if (sent_monitor_results > 0) monitor_views else null,
                .capabilities = engine.capabilities,
            };
            _ = alarm(25);
            const result = client.report(scratch.allocator(), state.token, req, &msg);
            _ = alarm(0);
            if (result) |resp| {
                first_report = false;
                pending.clearRetainingCapacity();
                events.clearRetainingCapacity();
                failures = 0;
                // Receipts are only dropped once the report carrying
                // them succeeded; a failed report keeps them queued.
                const power_receipt_delivered = engine.powerReceiptPending() and sent_results > 0;
                engine.ackSent(sent_results);
                scheduler.ackSent(sent_monitor_results);
                if (power_receipt_delivered) {
                    // Receipt is safely at the panel; give it a
                    // moment, then execute the fixed power action.
                    Io.sleep(ctx.io, .fromMilliseconds(2000), .awake) catch {};
                    engine.executePendingPower();
                }
                // Execute commands after the report alarm is cleared
                // and before the next sample; receipts ride the next
                // report. resp lives in scratch, engine clones what
                // it keeps.
                if (resp.commands.len > 0) {
                    engine.process(resp.commands, unixNow(ctx.io));
                }
                scheduler.applyDefinitions(
                    resp.monitors,
                    Io.Clock.awake.now(ctx.io).nanoseconds,
                );
                next_report_ns = Io.Clock.awake.now(ctx.io).nanoseconds +
                    @as(i96, @intCast(clampInterval(resp.next_interval_seconds))) * 1_000_000_000;
                if (engine.powerReceiptPending()) {
                    // Power receipt goes out immediately, not next interval.
                    next_report_ns = Io.Clock.awake.now(ctx.io).nanoseconds;
                }
            } else |_| {
                failures += 1;
                next_report_ns = Io.Clock.awake.now(ctx.io).nanoseconds + backoffNs(ctx.io, failures);
                errPrint(ctx.io, "report failed: {s}\n", .{msg orelse "unknown error"});
            }
            _ = scratch.reset(.retain_capacity);
        }
        const after_ns = Io.Clock.awake.now(ctx.io).nanoseconds;
        if (after_ns >= next_sample_ns) {
            try pending.append(ctx.gpa, col.sample(scratch.allocator()));
            _ = scratch.reset(.retain_capacity);
            if (pending.items.len > max_pending) {
                const excess = pending.items.len - max_pending;
                try pending.replaceRange(ctx.gpa, 0, excess, &.{});
            }
            next_sample_ns = after_ns + sample_interval_ns;
        }
        _ = scheduler.runDue(
            Io.Clock.awake.now(ctx.io).nanoseconds,
            unixNow(ctx.io),
        );
        var wake_ns = @min(next_report_ns, next_sample_ns);
        if (scheduler.nextDueNs()) |due_ns| wake_ns = @min(wake_ns, due_ns);
        const wait_ns = wake_ns - Io.Clock.awake.now(ctx.io).nanoseconds;
        if (wait_ns > 0) {
            const capped: i64 = @intCast(@min(wait_ns, 200_000_000));
            Io.sleep(ctx.io, .fromNanoseconds(capped), .awake) catch {};
        }
    }
}

fn unixNow(io: Io) i64 {
    return Io.Clock.real.now(io).toSeconds();
}

fn clampInterval(seconds: i64) u64 {
    return @intCast(std.math.clamp(seconds, 3, 300));
}

fn backoffSeconds(failures: u32) u64 {
    const shift: u6 = @intCast(@min(failures -| 1, 6));
    return @min(@as(u64, 3) << shift, 300);
}

fn backoffNs(io: Io, failures: u32) i96 {
    var rand_bytes: [2]u8 = undefined;
    io.random(&rand_bytes);
    const jitter_ms: i96 = std.mem.readInt(u16, &rand_bytes, .little) % 1000;
    return @as(i96, @intCast(backoffSeconds(failures))) * 1_000_000_000 + jitter_ms * 1_000_000;
}

const NormalizeError = error{ InvalidUrl, MustUseHttps } || Allocator.Error;

fn normalizePanelUrl(alloc: Allocator, raw_in: []const u8) NormalizeError![]u8 {
    const raw = std.mem.trim(u8, raw_in, " \t\r\n");
    const scheme_end = std.mem.findPosLinear(u8, raw, 0, "://") orelse return error.InvalidUrl;
    const scheme = raw[0..scheme_end];
    if (!std.mem.eql(u8, scheme, "https") and !std.mem.eql(u8, scheme, "http")) {
        return error.InvalidUrl;
    }
    const rest = raw[scheme_end + 3 ..];
    var authority_end = rest.len;
    for (rest, 0..) |c, i| {
        if (c == '/' or c == '?' or c == '#') {
            authority_end = i;
            break;
        }
    }
    const authority = rest[0..authority_end];
    if (authority.len == 0) return error.InvalidUrl;

    var hostport = authority;
    if (std.mem.findScalarLast(u8, authority, '@')) |at| hostport = authority[at + 1 ..];
    var host = hostport;
    if (std.mem.startsWith(u8, hostport, "[")) {
        if (std.mem.findScalar(u8, hostport, ']')) |i| host = hostport[1..i];
    } else if (std.mem.findScalar(u8, hostport, ':')) |i| {
        host = hostport[0..i];
    }
    if (std.mem.eql(u8, scheme, "http") and
        !std.mem.eql(u8, host, "localhost") and
        !std.mem.eql(u8, host, "127.0.0.1") and
        !std.mem.eql(u8, host, "::1"))
    {
        return error.MustUseHttps;
    }
    var path = rest[authority_end..];
    for (path, 0..) |c, i| {
        if (c == '?' or c == '#') {
            path = path[0..i];
            break;
        }
    }
    path = std.mem.trimEnd(u8, path, "/");
    return std.fmt.allocPrint(alloc, "{s}://{s}{s}", .{ scheme, authority, path });
}

fn statePath(alloc: Allocator, dir: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(alloc, "{s}/.panel.json", .{dir});
}

fn saveState(ctx: Ctx, dir: []const u8, state: PanelState) !void {
    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(ctx.io, dir);
    var dir_handle = try cwd.openDir(ctx.io, dir, .{ .iterate = true });
    defer dir_handle.close(ctx.io);
    try dir_handle.setPermissions(ctx.io, .fromMode(0o700));

    var out: Io.Writer.Allocating = .init(ctx.arena);
    try std.json.Stringify.value(state, .{ .whitespace = .indent_2 }, &out.writer);
    try out.writer.writeByte('\n');

    try dir_handle.writeFile(ctx.io, .{
        .sub_path = ".panel.json.tmp",
        .data = out.written(),
        .flags = .{ .permissions = .fromMode(0o600) },
    });
    try dir_handle.setFilePermissions(ctx.io, ".panel.json.tmp", .fromMode(0o600), .{});
    try dir_handle.rename(".panel.json.tmp", dir_handle, ".panel.json", ctx.io);
}

fn loadState(ctx: Ctx, dir: []const u8) !PanelState {
    const path = try statePath(ctx.arena, dir);
    const data = Io.Dir.cwd().readFileAlloc(ctx.io, path, ctx.arena, .limited(max_response_bytes)) catch |err| {
        return fail(ctx.io, "read panel state: {s}", .{@errorName(err)});
    };
    const state = std.json.parseFromSliceLeaky(PanelState, ctx.arena, data, .{
        .ignore_unknown_fields = true,
    }) catch |err| {
        return fail(ctx.io, "parse panel state: {s}", .{@errorName(err)});
    };
    if (state.panel_url.len == 0 or state.node_id.len == 0 or state.token.len == 0) {
        return fail(ctx.io, "panel state is incomplete; run enroll again", .{});
    }
    return state;
}

const PanelClient = struct {
    io: Io,
    base: []const u8,
    http: std.http.Client,

    fn init(ctx: Ctx, base: []const u8) PanelClient {
        return .{
            .io = ctx.io,
            .base = std.mem.trimEnd(u8, base, "/"),
            .http = .{ .allocator = ctx.gpa, .io = ctx.io },
        };
    }

    fn deinit(self: *PanelClient) void {
        self.http.deinit();
    }

    fn enroll(
        self: *PanelClient,
        alloc: Allocator,
        req: EnrollRequest,
        msg: *?[]const u8,
    ) !EnrollResponse {
        const resp = try self.postJson(alloc, "/api/v1/enroll", null, req, EnrollResponse, msg);
        if (resp.node_id.len == 0 or resp.token.len == 0) {
            msg.* = "panel returned incomplete enrollment response";
            return error.PanelError;
        }
        return resp;
    }

    fn report(
        self: *PanelClient,
        alloc: Allocator,
        token: []const u8,
        req: ReportRequest,
        msg: *?[]const u8,
    ) !ReportResponse {
        return self.postJson(alloc, "/api/v1/report", token, req, ReportResponse, msg);
    }

    fn postJson(
        self: *PanelClient,
        alloc: Allocator,
        path: []const u8,
        token: ?[]const u8,
        body_value: anytype,
        comptime Resp: type,
        msg: *?[]const u8,
    ) !Resp {
        const url = try std.fmt.allocPrint(alloc, "{s}{s}", .{ self.base, path });
        var body_out: Io.Writer.Allocating = .init(alloc);
        std.json.Stringify.value(body_value, .{ .emit_null_optional_fields = false }, &body_out.writer) catch |err| {
            msg.* = @errorName(err);
            return err;
        };

        const user_agent = "sub-agent/" ++ version ++ " (" ++ variant ++ ")";
        var headers_buf: [3]std.http.Header = undefined;
        var headers_len: usize = 0;
        headers_buf[headers_len] = .{ .name = "content-type", .value = "application/json" };
        headers_len += 1;
        headers_buf[headers_len] = .{ .name = "user-agent", .value = user_agent };
        headers_len += 1;
        if (token) |t| {
            headers_buf[headers_len] = .{
                .name = "authorization",
                .value = try std.fmt.allocPrint(alloc, "Bearer {s}", .{t}),
            };
            headers_len += 1;
        }

        const response_buf = try alloc.alloc(u8, max_response_bytes);
        var response_writer = Io.Writer.fixed(response_buf);
        const result = self.http.fetch(.{
            .location = .{ .url = url },
            .method = .POST,
            .payload = body_out.written(),
            .extra_headers = headers_buf[0..headers_len],
            .headers = .{ .user_agent = .omit },
            .response_writer = &response_writer,
            .keep_alive = false,
            .redirect_behavior = .unhandled,
        }) catch |err| {
            msg.* = if (err == error.WriteFailed)
                "panel response exceeds 1MiB limit"
            else
                @errorName(err);
            return err;
        };
        const data = response_buf[0..response_writer.end];
        const status: u16 = @backingInt(result.status);
        if (status < 200 or status >= 300) {
            msg.* = try std.fmt.allocPrint(alloc, "panel returned {d}: {s}", .{
                status, std.mem.trim(u8, data, " \t\r\n"),
            });
            return error.PanelError;
        }
        if (data.len == 0) {
            msg.* = "panel returned empty response";
            return error.PanelError;
        }
        return std.json.parseFromSliceLeaky(Resp, alloc, data, .{
            .ignore_unknown_fields = true,
        }) catch |err| {
            msg.* = @errorName(err);
            return err;
        };
    }
};

test "interval and backoff" {
    try std.testing.expectEqual(@as(u64, 3), clampInterval(1));
    try std.testing.expectEqual(@as(u64, 30), clampInterval(30));
    try std.testing.expectEqual(@as(u64, 300), clampInterval(999));
    try std.testing.expectEqual(@as(u64, 3), backoffSeconds(1));
    try std.testing.expectEqual(@as(u64, 6), backoffSeconds(2));
    try std.testing.expectEqual(@as(u64, 192), backoffSeconds(7));
    try std.testing.expectEqual(@as(u64, 192), backoffSeconds(20));
    const ns = backoffNs(std.testing.io, 1);
    try std.testing.expect(ns >= 3_000_000_000 and ns < 4_000_000_000);
}

test "normalize panel url" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    try std.testing.expectError(error.MustUseHttps, normalizePanelUrl(alloc, "http://example.com"));
    try std.testing.expectError(error.InvalidUrl, normalizePanelUrl(alloc, "example.com"));
    try std.testing.expectError(error.InvalidUrl, normalizePanelUrl(alloc, "ftp://example.com"));
    try std.testing.expectEqualStrings(
        "https://panel.example.com",
        try normalizePanelUrl(alloc, "https://panel.example.com/"),
    );
    try std.testing.expectEqualStrings(
        "http://127.0.0.1:8787",
        try normalizePanelUrl(alloc, "http://127.0.0.1:8787/"),
    );
    try std.testing.expectEqualStrings(
        "http://[::1]:8787",
        try normalizePanelUrl(alloc, "http://[::1]:8787/"),
    );
    try std.testing.expectEqualStrings(
        "https://panel.example.com/prefix",
        try normalizePanelUrl(alloc, " https://panel.example.com/prefix/?x=1#frag "),
    );
}

test "state round trip" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    const ctx: Ctx = .{ .io = io, .gpa = std.testing.allocator, .arena = alloc };

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/state", .{tmp.sub_path});

    const state: PanelState = .{
        .panel_url = "https://panel.example.com",
        .node_id = "n1",
        .token = "secret",
        .variant = variant,
    };
    try saveState(ctx, dir, state);

    const path = try statePath(alloc, dir);
    const stat = try Io.Dir.cwd().statFile(io, path, .{});
    try std.testing.expectEqual(@as(u32, 0o600), stat.permissions.toMode() & 0o777);
    const dir_stat = try Io.Dir.cwd().statFile(io, dir, .{});
    try std.testing.expectEqual(@as(u32, 0o700), dir_stat.permissions.toMode() & 0o777);

    const data = try Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(1 << 20));
    try std.testing.expect(std.mem.endsWith(u8, data, "}\n"));
    try std.testing.expect(std.mem.findPosLinear(u8, data, 0, "\n  \"panel_url\"") != null);

    const loaded = try loadState(ctx, dir);
    try std.testing.expectEqualStrings(state.panel_url, loaded.panel_url);
    try std.testing.expectEqualStrings(state.node_id, loaded.node_id);
    try std.testing.expectEqualStrings(state.token, loaded.token);
    try std.testing.expectEqualStrings(state.variant, loaded.variant);
}

test {
    _ = collect;
    _ = probe;
    _ = power;
}
