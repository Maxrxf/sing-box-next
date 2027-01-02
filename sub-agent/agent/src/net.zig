//! Self-managed TCP connections and a minimal HTTP/1.1 client.
//!
//! The non-blocking connect and dual-stack racing are adapted from
//! luodaoyi/komari-zig-agent (MIT License, Copyright (c) 2026
//! luodaoyi), src/net/connect.zig and src/protocol/happy_eyeballs.zig.
//! Changes: Linux only (no Winsock/multi-platform branches), no
//! shutdown-wakeup plumbing, no family cache; the race keeps the
//! original shape — per-family queues, 300ms fallback delay, attempt
//! deadlines sharing the overall budget, first success wins and the
//! loser is closed.
//!
//! Why not std.http.Client: in Zig 0.17.1 it cannot accept a
//! caller-connected stream (`connectTcpOptions` takes only a host
//! and connects internally via HostName.connect, whose happy-eyeballs
//! racing needs Io async quota — zero on single-core containers,
//! which hung reports on AAAA-first domains without an IPv6 route),
//! and it has no overall request timeout. So connections are managed
//! here with poll deadlines, TLS stays the standard library
//! (std.crypto.tls.Client + system CA bundle, SNI/hostname
//! verification always on), and HTTP is the smallest client our
//! traffic needs: POST JSON / GET, status, Content-Length and
//! chunked bodies, up to 5 redirects for downloads.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const IpAddress = Io.net.IpAddress;

pub const Family = enum { auto, v4, v6 };

pub const fallback_delay_ms: i64 = 300;
pub const min_attempt_timeout_ms: i64 = 2_000;

// ---------------------------------------------------------------------
// Resolution (std lookup; literal IPs skip DNS entirely).

pub const ResolveError = error{
    InvalidTarget,
    DnsFailed,
    NoAddress,
} || Allocator.Error;

pub fn resolve(
    io: Io,
    alloc: Allocator,
    host_raw: []const u8,
    port: u16,
    family: Family,
) ResolveError![]IpAddress {
    var host = std.mem.trim(u8, host_raw, " \t\r\n");
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') {
        host = host[1 .. host.len - 1];
    }
    if (IpAddress.parse(host, port)) |addr| {
        if (!familyMatches(addr, family)) return error.NoAddress;
        const list = try alloc.alloc(IpAddress, 1);
        list[0] = addr;
        return list;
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
    errdefer list.deinit(alloc);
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
    future.await(io) catch {
        if (list.items.len == 0) return error.DnsFailed;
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

pub fn familyMatches(addr: IpAddress, family: Family) bool {
    return switch (family) {
        .auto => true,
        .v4 => addr == .ip4,
        .v6 => addr == .ip6,
    };
}

// ---------------------------------------------------------------------
// Non-blocking connect + dual-stack race (adapted, see header).

extern "c" fn socket(domain: c_int, sock_type: c_int, protocol: c_int) c_int;
extern "c" fn connect(fd: c_int, addr: *const anyopaque, len: u32) c_int;
extern "c" fn poll(fds: [*]PollFd, nfds: c_ulong, timeout_ms: c_int) c_int;
extern "c" fn getsockopt(fd: c_int, level: c_int, optname: c_int, optval: *anyopaque, optlen: *u32) c_int;
extern "c" fn setsockopt(fd: c_int, level: c_int, optname: c_int, optval: *const anyopaque, optlen: u32) c_int;
extern "c" fn fcntl(fd: c_int, cmd: c_int, arg: c_int) c_int;
const libc_close = @extern(*const fn (c_int) callconv(.c) c_int, .{ .name = "close" });

const PollFd = extern struct {
    fd: c_int,
    events: i16,
    revents: i16 = 0,
};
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
const Timeval = extern struct {
    sec: i64,
    usec: i64,
};

pub const ConnectError = error{
    ConnectionRefused,
    HostUnreachable,
    NetworkUnreachable,
    NetworkDown,
    ConnectionReset,
    AccessDenied,
    Timeout,
    ConnectFailed,
    NoAddress,
};

pub const Conn = struct {
    fd: c_int,
    addr: IpAddress,

    pub fn close(self: Conn) void {
        _ = libc_close(self.fd);
    }

    /// Restore blocking mode and bound every read/write by the
    /// remaining budget, so TLS and HTTP phases cannot hang past
    /// the caller's deadline.
    pub fn finalize(self: Conn, io_timeout_ms: u64) void {
        _ = fcntl(self.fd, 4, 0); // F_SETFL, clear O_NONBLOCK
        if (io_timeout_ms > 0) {
            const tv: Timeval = .{
                .sec = @intCast(io_timeout_ms / 1000),
                .usec = @intCast((io_timeout_ms % 1000) * 1000),
            };
            // SOL_SOCKET=1, SO_RCVTIMEO=20, SO_SNDTIMEO=21 on Linux.
            _ = setsockopt(self.fd, 1, 20, &tv, @sizeOf(Timeval));
            _ = setsockopt(self.fd, 1, 21, &tv, @sizeOf(Timeval));
        }
    }

    pub fn stream(self: Conn) Io.net.Stream {
        return .{ .socket = .{ .handle = self.fd, .address = self.addr } };
    }
};

const ConnectStart = union(enum) { connected: Conn, pending: Conn };
const PollSlot = union(enum) { idle, ready, failed: ConnectError };

fn startNonblockingConnect(addr: IpAddress) ConnectError!ConnectStart {
    const af_inet: c_int = 2;
    const af_inet6: c_int = 10;
    // SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC on Linux.
    const sock_type: c_int = 1 | 0o4000 | 0o2000000;
    const fd = socket(if (addr == .ip4) af_inet else af_inet6, sock_type, 0);
    if (fd < 0) return error.ConnectFailed;
    errdefer _ = libc_close(fd);
    const conn: Conn = .{ .fd = fd, .addr = addr };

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
    if (connect(fd, sockaddr, addr_len) == 0) return .{ .connected = conn };
    return switch (std.posix.errno(-1)) {
        .INPROGRESS, .ALREADY, .AGAIN, .INTR => .{ .pending = conn },
        else => |e| connectErrno(e),
    };
}

fn connectErrno(e: std.posix.E) ConnectError {
    return switch (e) {
        .CONNREFUSED => error.ConnectionRefused,
        .HOSTUNREACH => error.HostUnreachable,
        .NETUNREACH => error.NetworkUnreachable,
        .NETDOWN => error.NetworkDown,
        .TIMEDOUT => error.Timeout,
        .CONNRESET => error.ConnectionReset,
        .ACCES, .PERM => error.AccessDenied,
        else => error.ConnectFailed,
    };
}

/// Poll up to two pending connects. A timeout leaves slots idle;
/// readiness consumes SO_ERROR exactly once.
fn pollPendingConnects(
    primary: ?Conn,
    fallback: ?Conn,
    timeout_ms: u64,
) [2]PollSlot {
    const conns = [2]?Conn{ primary, fallback };
    var slots = [2]PollSlot{ .idle, .idle };
    var fds: [2]PollFd = undefined;
    for (conns, 0..) |maybe, i| {
        fds[i] = .{
            .fd = if (maybe) |c| c.fd else -1,
            .events = 0x4, // POLLOUT
            .revents = 0,
        };
    }
    while (true) {
        const rc = poll(&fds, fds.len, @intCast(@min(timeout_ms, std.math.maxInt(i32))));
        if (rc == 0) return slots;
        if (rc < 0) {
            if (std.posix.errno(-1) == .INTR) continue;
            for (conns, &slots) |maybe, *slot| {
                if (maybe != null) slot.* = .{ .failed = error.ConnectFailed };
            }
            return slots;
        }
        for (fds, &slots) |pfd, *slot| {
            if (pfd.fd < 0 or pfd.revents == 0) continue;
            slot.* = if (checkConnect(pfd.fd)) .ready else |err| .{ .failed = err };
        }
        return slots;
    }
}

fn checkConnect(fd: c_int) ConnectError!void {
    var so_error: c_int = 0;
    var opt_len: u32 = @sizeOf(c_int);
    // SOL_SOCKET=1, SO_ERROR=4 on Linux.
    if (getsockopt(fd, 1, 4, &so_error, &opt_len) != 0) return error.ConnectFailed;
    if (so_error == 0) return;
    return connectErrno(@fromBackingInt(@intCast(so_error)));
}

fn nowMs(io: Io) i64 {
    return Io.Clock.awake.now(io).toMilliseconds();
}

/// Race the addresses dual-stack style within `timeout_ms` overall:
/// the first family's queue starts immediately, the other family's
/// first attempt starts after `fallback_delay_ms` (or at once if the
/// first queue is empty/failed), each attempt gets a share of the
/// remaining budget, first success wins and losers are closed.
/// The returned connection is still non-blocking; call `finalize`.
pub fn connectRace(
    io: Io,
    alloc: Allocator,
    addrs: []const IpAddress,
    family: Family,
    timeout_ms: u64,
) (ConnectError || Allocator.Error)!Conn {
    var queues: [2]std.ArrayList(usize) = .{ .empty, .empty };
    defer for (&queues) |*q| q.deinit(alloc);
    var primary: ?IpAddress.Family = null;
    candidates: for (addrs, 0..) |addr, i| {
        if (!familyMatches(addr, family)) continue;
        if (primary == null) primary = addr;
        const q = &queues[@intFromBool(primary.? != addr)];
        for (q.items) |j| {
            if (sameAddress(addrs[j], addr)) continue :candidates;
        }
        try q.append(alloc, i);
    }
    if (queues[0].items.len == 0 and queues[1].items.len == 0)
        return error.NoAddress;

    const deadline_ms = nowMs(io) +| @as(i64, @intCast(@min(timeout_ms, 600_000)));
    const fallback_at = nowMs(io) +| fallback_delay_ms;
    var pending: [2]?Conn = .{ null, null };
    defer for (pending) |maybe| if (maybe) |c| c.close();
    var next = [2]usize{ 0, 0 };
    var expires: [2]i64 = undefined;
    var results = [2]PollSlot{ .idle, .idle };
    var last_err: ConnectError = error.ConnectFailed;

    while (true) {
        const now = nowMs(io);
        if (now >= deadline_ms) return error.Timeout;
        var wake = deadline_ms;
        for (&queues, 0..) |*q, i| {
            if (pending[i]) |c| {
                switch (results[i]) {
                    .ready => {},
                    .failed => |err| last_err = err,
                    .idle => {
                        if (now < expires[i]) {
                            wake = @min(wake, expires[i]);
                            continue;
                        }
                        last_err = error.Timeout;
                    },
                }
                if (results[i] != .ready) {
                    c.close();
                    pending[i] = null;
                }
            }
            if (i == 1 and pending[0] != null and now < fallback_at and q.items.len != 0) {
                wake = @min(wake, fallback_at);
                continue;
            }
            while (pending[i] == null and next[i] < q.items.len) {
                const start = nowMs(io);
                if (start >= deadline_ms) return error.Timeout;
                const count: i64 = @intCast(q.items.len - next[i]);
                const share = @divTrunc(deadline_ms - start, count);
                expires[i] = @min(deadline_ms, start +| @max(min_attempt_timeout_ms, share));
                const index = q.items[next[i]];
                next[i] += 1;
                const attempt = startNonblockingConnect(addrs[index]) catch |err| {
                    last_err = err;
                    continue;
                };
                switch (attempt) {
                    .connected => |c| {
                        pending[i] = c;
                        results[i] = .ready;
                    },
                    .pending => |c| {
                        pending[i] = c;
                        results[i] = .idle;
                        wake = @min(wake, expires[i]);
                    },
                }
            }
            if (results[i] == .ready) {
                const winner = pending[i].?;
                pending[i] = null;
                return winner;
            }
        }
        if (pending[0] == null and pending[1] == null) return last_err;
        const wait: u64 = @intCast(@max(0, wake - nowMs(io)));
        results = pollPendingConnects(pending[0], pending[1], wait);
    }
}

/// Resolve then race. The returned connection is finalized
/// (blocking, socket timeouts set to the remaining budget).
pub fn connectHost(
    io: Io,
    alloc: Allocator,
    host: []const u8,
    port: u16,
    family: Family,
    timeout_ms: u64,
) !Conn {
    const start = nowMs(io);
    const addrs = try resolve(io, alloc, host, port, family);
    const elapsed: u64 = @intCast(@max(0, nowMs(io) - start));
    if (elapsed >= timeout_ms) return error.Timeout;
    const conn = try connectRace(io, alloc, addrs, family, timeout_ms - elapsed);
    const total: u64 = @intCast(@max(0, nowMs(io) - start));
    conn.finalize(if (total < timeout_ms) timeout_ms - total else 1);
    return conn;
}

// ---------------------------------------------------------------------
// Minimal HTTP/1.1 client over Conn + std TLS.

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const HttpOptions = struct {
    method: enum { GET, POST } = .GET,
    url: []const u8,
    headers: []const Header = &.{},
    body: ?[]const u8 = null,
    /// Overall budget for connect + TLS + request + response.
    timeout_ms: u64 = 20_000,
    /// 0 = never follow (probe/panel), up to 5 for downloads.
    max_redirects: u8 = 0,
    max_response_bytes: usize = 1 << 20,
    /// Return after headers without reading the body (probe).
    discard_body: bool = false,
    family: Family = .auto,
    /// Pre-validated addresses to connect to instead of resolving
    /// the URL host (probe private-target checks pin the address,
    /// closing the DNS-rebinding gap std.http had). SNI and the
    /// Host header still use the URL host. Only applies to the
    /// first request, not redirect targets.
    pinned_addrs: ?[]const IpAddress = null,
};

pub const HttpResponse = struct {
    status: u16,
    body: []u8,
};

pub const HttpError = error{
    InvalidUrl,
    Timeout,
    HttpFailed,
    ResponseTooLarge,
    TooManyRedirects,
} || ConnectError || ResolveError;

var ca_bundle: std.crypto.Certificate.Bundle = .empty;
var ca_bundle_lock: Io.RwLock = .init;
var ca_bundle_loaded = false;

fn ensureCaBundle(io: Io) !void {
    ca_bundle_lock.lockUncancelable(io);
    defer ca_bundle_lock.unlock(io);
    if (ca_bundle_loaded) return;
    // The bundle outlives any single request arena, so it owns its
    // storage from the page allocator and is never freed.
    try ca_bundle.rescan(std.heap.page_allocator, io, Io.Clock.real.now(io));
    ca_bundle_loaded = true;
}

pub fn httpFetch(io: Io, alloc: Allocator, options: HttpOptions) HttpError!HttpResponse {
    var opts = options;
    var redirects: u8 = 0;
    while (true) {
        const result = try httpFetchOnce(io, alloc, opts);
        if (result.response) |resp| return resp;
        const location = result.redirect orelse return error.HttpFailed;
        if (redirects >= options.max_redirects) return error.TooManyRedirects;
        redirects += 1;
        opts.url = try resolveRedirectUrl(alloc, opts.url, location);
        opts.pinned_addrs = null;
        if (result.status == 303) {
            opts.method = .GET;
            opts.body = null;
        }
    }
}

const FetchOnce = struct {
    status: u16,
    response: ?HttpResponse = null,
    redirect: ?[]const u8 = null,
};

fn httpFetchOnce(io: Io, alloc: Allocator, options: HttpOptions) HttpError!FetchOnce {
    const start_ms = nowMs(io);
    const deadline_ms = start_ms +| @as(i64, @intCast(@min(options.timeout_ms, 600_000)));
    const remaining = struct {
        fn ms(io_: Io, deadline: i64) HttpError!u64 {
            const left = deadline - nowMs(io_);
            if (left <= 0) return error.Timeout;
            return @intCast(left);
        }
    }.ms;

    const uri = std.Uri.parse(options.url) catch return error.InvalidUrl;
    const is_https = std.mem.eql(u8, uri.scheme, "https");
    if (!is_https and !std.mem.eql(u8, uri.scheme, "http")) return error.InvalidUrl;
    if (uri.user != null or uri.password != null) return error.InvalidUrl;
    const host_component = uri.host orelse return error.InvalidUrl;
    var host_buf: [Io.net.HostName.max_len]u8 = undefined;
    const host = host_component.toRaw(&host_buf) catch return error.InvalidUrl;
    const port: u16 = uri.port orelse if (is_https) 443 else 80;

    const addrs = options.pinned_addrs orelse
        try resolve(io, alloc, host, port, options.family);
    const conn = try connectRace(io, alloc, addrs, options.family, try remaining(io, deadline_ms));
    defer conn.close();
    conn.finalize(try remaining(io, deadline_ms));

    const stream = conn.stream();
    // TLS asserts both underlying buffers hold a full record.
    const plain_buf_len: usize = if (is_https)
        std.crypto.tls.Client.min_buffer_len
    else
        16 * 1024;
    const plain_read_buf = try alloc.alloc(u8, plain_buf_len);
    const plain_write_buf = try alloc.alloc(u8, plain_buf_len);
    var stream_reader = stream.reader(io, plain_read_buf);
    var stream_writer = stream.writer(io, plain_write_buf);

    var tls_client: std.crypto.tls.Client = undefined;
    var reader: *Io.Reader = &stream_reader.interface;
    var writer: *Io.Writer = &stream_writer.interface;
    if (is_https) {
        ensureCaBundle(io) catch return error.HttpFailed;
        const tls_read_buf = try alloc.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        const tls_write_buf = try alloc.alloc(u8, std.crypto.tls.Client.min_buffer_len);
        var entropy: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;
        io.random(&entropy);
        // IP-literal hosts verify against IP SANs via the same
        // explicit-host path; SNI carries the host as given.
        tls_client = std.crypto.tls.Client.init(
            &stream_reader.interface,
            &stream_writer.interface,
            .{
                .host = .{ .explicit = host },
                .ca = .{ .bundle = .{
                    .gpa = std.heap.page_allocator,
                    .io = io,
                    .lock = &ca_bundle_lock,
                    .bundle = &ca_bundle,
                } },
                .write_buffer = tls_write_buf,
                .read_buffer = tls_read_buf,
                .entropy = &entropy,
                .realtime_now = Io.Clock.real.now(io),
                // HTTP framing (Content-Length/chunked) detects
                // truncation; many servers close without close_notify.
                .allow_truncation_attacks = true,
            },
        ) catch return error.HttpFailed;
        reader = &tls_client.reader;
        writer = &tls_client.writer;
    }

    // Request line + headers.
    const path = if (uri.path.percent_encoded.len == 0) "/" else uri.path.percent_encoded;
    writer.print("{s} {s}", .{ @tagName(options.method), path }) catch return error.HttpFailed;
    if (uri.query) |query| {
        writer.print("?{s}", .{query.percent_encoded}) catch return error.HttpFailed;
    }
    writer.writeAll(" HTTP/1.1\r\n") catch return error.HttpFailed;
    if (std.mem.findScalar(u8, host, ':') != null) {
        writer.print("host: [{s}]\r\n", .{host}) catch return error.HttpFailed;
    } else {
        writer.print("host: {s}\r\n", .{host}) catch return error.HttpFailed;
    }
    for (options.headers) |header| {
        writer.print("{s}: {s}\r\n", .{ header.name, header.value }) catch
            return error.HttpFailed;
    }
    if (options.body) |body| {
        writer.print("content-length: {d}\r\n", .{body.len}) catch return error.HttpFailed;
    }
    writer.writeAll("connection: close\r\n\r\n") catch return error.HttpFailed;
    if (options.body) |body| writer.writeAll(body) catch return error.HttpFailed;
    writer.flush() catch return error.HttpFailed;
    // TLS writer flush only encrypts into the stream writer buffer.
    stream_writer.interface.flush() catch return error.HttpFailed;
    _ = try remaining(io, deadline_ms);

    // Status line + headers, capped.
    var head: std.ArrayList(u8) = .empty;
    defer head.deinit(alloc);
    while (!std.mem.endsWith(u8, head.items, "\r\n\r\n")) {
        if (head.items.len > 64 * 1024) return error.HttpFailed;
        const byte = reader.takeByte() catch |err| return mapReadError(err, io, deadline_ms);
        try head.append(alloc, byte);
    }
    var lines = std.mem.splitSequence(u8, head.items, "\r\n");
    const status_line = lines.next() orelse return error.HttpFailed;
    const status = parseStatusLine(status_line) orelse return error.HttpFailed;
    var content_length: ?usize = null;
    var chunked = false;
    var location: ?[]const u8 = null;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_length = std.fmt.parseInt(usize, value, 10) catch null;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (std.ascii.findIgnoreCase(value, "chunked") != null) chunked = true;
        } else if (std.ascii.eqlIgnoreCase(name, "location")) {
            location = value;
        }
    }

    if (options.max_redirects > 0 and isRedirectStatus(status)) {
        if (location) |loc| {
            return .{ .status = status, .redirect = try alloc.dupe(u8, loc) };
        }
    }
    if (options.discard_body or status == 204 or status == 304) {
        return .{ .status = status, .response = .{ .status = status, .body = &.{} } };
    }

    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(alloc);
    if (chunked) {
        try readChunked(io, alloc, reader, &body, options.max_response_bytes, deadline_ms);
    } else if (content_length) |len| {
        if (len > options.max_response_bytes) return error.ResponseTooLarge;
        try body.resize(alloc, len);
        reader.readSliceAll(body.items) catch |err|
            return mapReadError(err, io, deadline_ms);
    } else {
        // No framing: read to EOF (we asked for connection: close).
        var buf: [16 * 1024]u8 = undefined;
        while (true) {
            const n = reader.readSliceShort(&buf) catch |err|
                return mapReadError(err, io, deadline_ms);
            if (n == 0) break;
            if (body.items.len + n > options.max_response_bytes)
                return error.ResponseTooLarge;
            try body.appendSlice(alloc, buf[0..n]);
            _ = try remaining(io, deadline_ms);
        }
    }
    return .{ .status = status, .response = .{ .status = status, .body = body.items } };
}

fn mapReadError(err: anyerror, io: Io, deadline_ms: i64) HttpError {
    if (nowMs(io) >= deadline_ms) return error.Timeout;
    return switch (err) {
        error.Timeout => error.Timeout,
        else => error.HttpFailed,
    };
}

fn parseStatusLine(line: []const u8) ?u16 {
    // HTTP/1.1 200 OK
    if (!std.mem.startsWith(u8, line, "HTTP/")) return null;
    const space = std.mem.findScalar(u8, line, ' ') orelse return null;
    const rest = line[space + 1 ..];
    if (rest.len < 3) return null;
    return std.fmt.parseInt(u16, rest[0..3], 10) catch null;
}

fn isRedirectStatus(status: u16) bool {
    return status == 301 or status == 302 or status == 303 or
        status == 307 or status == 308;
}

fn readChunked(
    io: Io,
    alloc: Allocator,
    reader: *Io.Reader,
    body: *std.ArrayList(u8),
    max_bytes: usize,
    deadline_ms: i64,
) HttpError!void {
    while (true) {
        // Chunk size line.
        var line_buf: [128]u8 = undefined;
        var line_len: usize = 0;
        while (true) {
            const byte = reader.takeByte() catch |err|
                return mapReadError(err, io, deadline_ms);
            if (byte == '\n') break;
            if (line_len >= line_buf.len) return error.HttpFailed;
            line_buf[line_len] = byte;
            line_len += 1;
        }
        const line = std.mem.trim(u8, line_buf[0..line_len], " \t\r");
        const size_text = if (std.mem.findScalar(u8, line, ';')) |semi|
            line[0..semi]
        else
            line;
        const size = std.fmt.parseInt(usize, std.mem.trim(u8, size_text, " \t"), 16) catch
            return error.HttpFailed;
        if (size == 0) {
            // Trailers until an empty line; we do not need them.
            var prev_crlf = true;
            while (true) {
                const byte = reader.takeByte() catch break;
                if (byte == '\n' and prev_crlf) break;
                prev_crlf = byte == '\r' or (prev_crlf and byte == '\n');
                if (byte != '\r' and byte != '\n') prev_crlf = false;
            }
            return;
        }
        if (body.items.len + size > max_bytes) return error.ResponseTooLarge;
        const start = body.items.len;
        try body.resize(alloc, start + size);
        reader.readSliceAll(body.items[start..]) catch |err|
            return mapReadError(err, io, deadline_ms);
        // Trailing CRLF after each chunk.
        var crlf: [2]u8 = undefined;
        reader.readSliceAll(&crlf) catch |err|
            return mapReadError(err, io, deadline_ms);
        if (nowMs(io) >= deadline_ms) return error.Timeout;
    }
}

fn resolveRedirectUrl(alloc: Allocator, base: []const u8, location: []const u8) HttpError![]u8 {
    if (std.mem.startsWith(u8, location, "http://") or
        std.mem.startsWith(u8, location, "https://"))
    {
        return alloc.dupe(u8, location);
    }
    const uri = std.Uri.parse(base) catch return error.InvalidUrl;
    const host_component = uri.host orelse return error.InvalidUrl;
    var host_buf: [Io.net.HostName.max_len]u8 = undefined;
    const host = host_component.toRaw(&host_buf) catch return error.InvalidUrl;
    const host_part = if (std.mem.findScalar(u8, host, ':') != null)
        try std.fmt.allocPrint(alloc, "[{s}]", .{host})
    else
        host;
    if (std.mem.startsWith(u8, location, "//")) {
        return std.fmt.allocPrint(alloc, "{s}:{s}", .{ uri.scheme, location });
    }
    if (std.mem.startsWith(u8, location, "/")) {
        if (uri.port) |port| {
            return std.fmt.allocPrint(alloc, "{s}://{s}:{d}{s}", .{
                uri.scheme, host_part, port, location,
            });
        }
        return std.fmt.allocPrint(alloc, "{s}://{s}{s}", .{ uri.scheme, host_part, location });
    }
    // Relative to the base path's directory.
    const base_path = uri.path.percent_encoded;
    const dir = if (std.mem.findScalarLast(u8, base_path, '/')) |slash|
        base_path[0 .. slash + 1]
    else
        "/";
    if (uri.port) |port| {
        return std.fmt.allocPrint(alloc, "{s}://{s}:{d}{s}{s}", .{
            uri.scheme, host_part, port, dir, location,
        });
    }
    return std.fmt.allocPrint(alloc, "{s}://{s}{s}{s}", .{
        uri.scheme, host_part, dir, location,
    });
}

// ---------------------------------------------------------------------
// Tests: local listeners only, no external network.

const testing = std.testing;

fn listenLoopback(io: Io) !Io.net.Server {
    const addr = try IpAddress.parse("127.0.0.1", 0);
    return addr.listen(io, .{ .reuse_address = true });
}

test "net: race falls back from unreachable v6 to listening v4" {
    const io = testing.io;
    var server = try listenLoopback(io);
    defer server.deinit(io);
    const port = server.socket.address.ip4.port;

    // ::1 with nothing listening refuses fast; a documentation-range
    // v6 would hang until its attempt deadline. Use a refused v6
    // first to prove queue ordering/fallback, then the real check:
    // v6 attempt pending past fallback delay is covered by the
    // blackhole test below.
    const addrs = [_]IpAddress{
        try IpAddress.parse("::1", port),
        try IpAddress.parse("127.0.0.1", port),
    };
    const conn = try connectRace(io, testing.allocator, &addrs, .auto, 5_000);
    defer conn.close();
    try testing.expect(conn.addr == .ip4);
}

test "net: race wins v4 while v6 attempt is still pending" {
    const io = testing.io;
    // A listener whose backlog is full leaves new connects pending
    // (SYN unanswered) instead of refusing: a local stand-in for a
    // blackholed AAAA route, which is the single-core hang this
    // race exists to survive.
    const v6_addr = try IpAddress.parse("::1", 0);
    var v6_server = v6_addr.listen(io, .{ .kernel_backlog = 1 }) catch
        return error.SkipZigTest;
    defer v6_server.deinit(io);
    const v6_port = v6_server.socket.address.ip6.port;
    var fillers: [8]?Conn = @splat(null);
    defer for (fillers) |maybe| if (maybe) |c| c.close();
    for (&fillers) |*slot| {
        const attempt = startNonblockingConnect(try IpAddress.parse("::1", v6_port)) catch continue;
        slot.* = switch (attempt) {
            .connected => |c| c,
            .pending => |c| c,
        };
    }

    var server = try listenLoopback(io);
    defer server.deinit(io);
    const port = server.socket.address.ip4.port;
    const addrs = [_]IpAddress{
        try IpAddress.parse("::1", v6_port),
        try IpAddress.parse("127.0.0.1", port),
    };
    const start = nowMs(io);
    const conn = try connectRace(io, testing.allocator, &addrs, .auto, 10_000);
    defer conn.close();
    try testing.expect(conn.addr == .ip4);
    // Won via the fallback queue, not by waiting out the v6 attempt.
    try testing.expect(nowMs(io) - start < 5_000);
}

test "net: family constraint and refused error" {
    const io = testing.io;
    var server = try listenLoopback(io);
    const port = server.socket.address.ip4.port;
    server.deinit(io);

    const addrs = [_]IpAddress{try IpAddress.parse("127.0.0.1", port)};
    try testing.expectError(
        error.NoAddress,
        connectRace(io, testing.allocator, &addrs, .v6, 2_000),
    );
    try testing.expectError(
        error.ConnectionRefused,
        connectRace(io, testing.allocator, &addrs, .v4, 2_000),
    );
}

test "net: http fetch against local server, chunked and redirect" {
    const io = testing.io;
    var server = try listenLoopback(io);
    defer server.deinit(io);
    const port = server.socket.address.ip4.port;

    const ServerCtx = struct {
        server: *Io.net.Server,
        fn run(ctx: *@This()) void {
            // Two requests: /redir then /final.
            for (0..2) |i| {
                var stream = ctx.server.accept(io) catch return;
                defer stream.close(io);
                var read_buf: [4096]u8 = undefined;
                var reader = stream.reader(io, &read_buf);
                var head: [4096]u8 = undefined;
                var head_len: usize = 0;
                while (!std.mem.endsWith(u8, head[0..head_len], "\r\n\r\n")) {
                    const byte = reader.interface.takeByte() catch return;
                    head[head_len] = byte;
                    head_len += 1;
                }
                var write_buf: [4096]u8 = undefined;
                var writer = stream.writer(io, &write_buf);
                if (i == 0) {
                    writer.interface.writeAll(
                        "HTTP/1.1 302 Found\r\nlocation: /final\r\ncontent-length: 0\r\n\r\n",
                    ) catch return;
                } else {
                    writer.interface.writeAll(
                        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" ++
                            "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                    ) catch return;
                }
                writer.interface.flush() catch return;
            }
        }
    };
    var ctx: ServerCtx = .{ .server = &server };
    const thread = try std.Thread.spawn(.{}, ServerCtx.run, .{&ctx});
    defer thread.join();

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/redir", .{port});
    const resp = try httpFetch(io, alloc, .{
        .url = url,
        .max_redirects = 5,
        .timeout_ms = 5_000,
    });
    try testing.expectEqual(@as(u16, 200), resp.status);
    try testing.expectEqualStrings("hello world", resp.body);
}
