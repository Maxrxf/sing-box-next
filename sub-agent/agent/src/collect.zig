const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;

/// Static node information. Optional fields are omitted from JSON when null
/// (callers serialize with emit_null_optional_fields=false), mirroring the
/// Rust serde skip_serializing_if behavior for empty/zero values.
pub const StaticInfo = struct {
    hostname: ?[]const u8 = null,
    os: ?[]const u8 = null,
    kernel: ?[]const u8 = null,
    arch: ?[]const u8 = null,
    cpu_model: ?[]const u8 = null,
    cpu_cores: ?usize = null,
    memory_total: ?u64 = null,
    disk_total: ?u64 = null,
    boot_id: ?[]const u8 = null,
    boot_time: ?i64 = null,
    variant: []const u8,
    proxy_capable: bool,
    agent_version: []const u8,
    ipv4: ?[]const []const u8 = null,
    ipv6: ?[]const []const u8 = null,
};

pub const Sample = struct {
    ts: i64 = 0,
    cpu_percent: f64 = 0,
    load1: f64 = 0,
    load5: f64 = 0,
    load15: f64 = 0,
    memory_used: u64 = 0,
    memory_total: u64 = 0,
    swap_used: u64 = 0,
    swap_total: u64 = 0,
    disk_used: u64 = 0,
    disk_total: u64 = 0,
    disk_read_bytes: u64 = 0,
    disk_write_bytes: u64 = 0,
    disk_read_rate: f64 = 0,
    disk_write_rate: f64 = 0,
    net_rx_bytes: u64 = 0,
    net_tx_bytes: u64 = 0,
    net_rx_rate: f64 = 0,
    net_tx_rate: f64 = 0,
    tcp4: usize = 0,
    tcp6: usize = 0,
    udp4: usize = 0,
    udp6: usize = 0,
    uptime_seconds: u64 = 0,
    processes: usize = 0,
};

const CpuTimes = struct { total: u64 = 0, idle: u64 = 0 };
const NetTotals = struct { rx: u64 = 0, tx: u64 = 0 };
const DiskTotals = struct { read: u64 = 0, write: u64 = 0 };

pub const Collector = struct {
    io: Io,
    root: []const u8,
    prev_cpu: CpuTimes = .{},
    prev_net: NetTotals = .{},
    prev_disk: DiskTotals = .{},
    prev_time_ns: ?i96 = null,

    pub fn init(io: Io, root: []const u8) Collector {
        return .{ .io = io, .root = root };
    }

    fn readRel(self: *const Collector, alloc: Allocator, rel: []const u8) ?[]u8 {
        const path = std.fmt.allocPrint(alloc, "{s}/{s}", .{ self.root, rel }) catch return null;
        // Streaming read: readFileAlloc trusts the stat size, which is 0
        // for most /proc files and would return empty content.
        var file = Io.Dir.cwd().openFile(self.io, path, .{}) catch return null;
        defer file.close(self.io);
        var buf: [4096]u8 = undefined;
        var reader = file.readerStreaming(self.io, &buf);
        return reader.interface.allocRemaining(alloc, .limited(1 << 20)) catch null;
    }

    fn readTrim(self: *const Collector, alloc: Allocator, rel: []const u8) []const u8 {
        const text = self.readRel(alloc, rel) orelse return "";
        return trim(text);
    }

    pub fn staticInfo(
        self: *const Collector,
        alloc: Allocator,
        variant: []const u8,
        proxy_capable: bool,
        version: []const u8,
    ) StaticInfo {
        const mem = parseMeminfo(self.readRel(alloc, "proc/meminfo") orelse "");
        var memory_total = mem.mem_total;
        const limit = self.cgroupMemoryLimit(alloc);
        if (limit > 0 and (memory_total == 0 or limit < memory_total)) memory_total = limit;
        const disk = diskUsage(alloc, self.root);
        const ips = interfaceIps(alloc);
        const cpuinfo = self.readRel(alloc, "proc/cpuinfo") orelse "";
        const boot_time = parseBootTime(self.readRel(alloc, "proc/stat") orelse "");
        return .{
            .hostname = optStr(self.readTrim(alloc, "proc/sys/kernel/hostname")),
            .os = optStr(osRelease(self.readRel(alloc, "etc/os-release"))),
            .kernel = optStr(self.readTrim(alloc, "proc/sys/kernel/osrelease")),
            .arch = optStr(archName()),
            .cpu_model = optStr(cpuModel(cpuinfo)),
            .cpu_cores = optUsize(cpuCores(cpuinfo)),
            .memory_total = optU64(memory_total),
            .disk_total = optU64(disk.total),
            .boot_id = optStr(self.readTrim(alloc, "proc/sys/kernel/random/boot_id")),
            .boot_time = if (boot_time != 0) boot_time else null,
            .variant = variant,
            .proxy_capable = proxy_capable,
            .agent_version = version,
            .ipv4 = if (ips.v4.len > 0) ips.v4 else null,
            .ipv6 = if (ips.v6.len > 0) ips.v6 else null,
        };
    }

    pub fn sample(self: *Collector, alloc: Allocator) Sample {
        const now_ns = Io.Clock.awake.now(self.io).nanoseconds;
        var s: Sample = .{ .ts = @max(Io.Clock.real.now(self.io).toSeconds(), 0) };

        const cpu = parseCpuTimes(self.readRel(alloc, "proc/stat") orelse "");
        const net = parseNetDev(self.readRel(alloc, "proc/net/dev") orelse "");
        const disk = parseDiskStats(self.readRel(alloc, "proc/diskstats") orelse "");
        s.disk_read_bytes = disk.read;
        s.disk_write_bytes = disk.write;
        s.net_rx_bytes = net.rx;
        s.net_tx_bytes = net.tx;

        if (self.prev_time_ns) |prev_ns| {
            if (cpu.total > self.prev_cpu.total) {
                const total = cpu.total - self.prev_cpu.total;
                const idle = cpu.idle -| self.prev_cpu.idle;
                if (total > 0 and idle <= total) {
                    s.cpu_percent = @as(f64, @floatFromInt(total - idle)) * 100.0 /
                        @as(f64, @floatFromInt(total));
                }
            }
            const seconds = @as(f64, @floatFromInt(now_ns - prev_ns)) / 1e9;
            if (seconds > 0) {
                if (net.rx >= self.prev_net.rx)
                    s.net_rx_rate = @as(f64, @floatFromInt(net.rx - self.prev_net.rx)) / seconds;
                if (net.tx >= self.prev_net.tx)
                    s.net_tx_rate = @as(f64, @floatFromInt(net.tx - self.prev_net.tx)) / seconds;
                if (disk.read >= self.prev_disk.read)
                    s.disk_read_rate = @as(f64, @floatFromInt(disk.read - self.prev_disk.read)) / seconds;
                if (disk.write >= self.prev_disk.write)
                    s.disk_write_rate = @as(f64, @floatFromInt(disk.write - self.prev_disk.write)) / seconds;
            }
        }
        self.prev_cpu = cpu;
        self.prev_net = net;
        self.prev_disk = disk;
        self.prev_time_ns = now_ns;

        const load = parseLoad(self.readRel(alloc, "proc/loadavg") orelse "");
        s.load1 = load[0];
        s.load5 = load[1];
        s.load15 = load[2];

        const mem = parseMeminfo(self.readRel(alloc, "proc/meminfo") orelse "");
        const meminfo_total = mem.mem_total;
        s.memory_total = meminfo_total;
        const limit = self.cgroupMemoryLimit(alloc);
        if (limit > 0 and (s.memory_total == 0 or limit < s.memory_total)) s.memory_total = limit;
        // Nezha/gopsutil口径: used = total - available. cgroup memory.current
        // includes reclaimable page cache; use its working set only when
        // /proc/meminfo is host-wide and larger than the cgroup limit.
        const avail = mem.mem_available;
        if (avail > 0 and avail <= s.memory_total and (limit == 0 or meminfo_total <= limit)) {
            s.memory_used = s.memory_total - avail;
        } else {
            const used = self.cgroupMemoryWorkingSet(alloc);
            if (used > 0 and s.memory_total > 0) s.memory_used = @min(used, s.memory_total);
        }
        s.swap_total = mem.swap_total;
        s.swap_used = mem.swap_total -| mem.swap_free;

        const usage = diskUsage(alloc, self.root);
        s.disk_used = usage.used;
        s.disk_total = usage.total;
        s.tcp4 = countLines(self.readRel(alloc, "proc/net/tcp") orelse "");
        s.tcp6 = countLines(self.readRel(alloc, "proc/net/tcp6") orelse "");
        s.udp4 = countLines(self.readRel(alloc, "proc/net/udp") orelse "");
        s.udp6 = countLines(self.readRel(alloc, "proc/net/udp6") orelse "");
        s.uptime_seconds = parseUptime(self.readRel(alloc, "proc/uptime") orelse "");
        s.processes = self.countProcesses(alloc);
        return s;
    }

    fn countProcesses(self: *const Collector, alloc: Allocator) usize {
        const path = std.fmt.allocPrint(alloc, "{s}/proc", .{self.root}) catch return 0;
        var dir = Io.Dir.cwd().openDir(self.io, path, .{ .iterate = true }) catch return 0;
        defer dir.close(self.io);
        var count: usize = 0;
        var it = dir.iterate();
        while (it.next(self.io) catch null) |entry| {
            if (std.fmt.parseInt(u32, entry.name, 10)) |_| {
                count += 1;
            } else |_| {}
        }
        return count;
    }

    fn cgroupMemoryLimit(self: *const Collector, alloc: Allocator) u64 {
        for ([_][]const u8{
            "sys/fs/cgroup/memory.max",
            "sys/fs/cgroup/memory/memory.limit_in_bytes",
        }) |rel| {
            const value = self.readTrim(alloc, rel);
            if (value.len == 0 or std.mem.eql(u8, value, "max")) continue;
            if (std.fmt.parseInt(u64, value, 10)) |n| {
                if (n > 0 and n < (1 << 60)) return n;
            } else |_| {}
        }
        return 0;
    }

    fn cgroupMemoryWorkingSet(self: *const Collector, alloc: Allocator) u64 {
        for ([_][]const u8{
            "sys/fs/cgroup/memory.current",
            "sys/fs/cgroup/memory/memory.usage_in_bytes",
        }) |rel| {
            const n = std.fmt.parseInt(u64, self.readTrim(alloc, rel), 10) catch continue;
            if (n == 0) continue;
            const stat_rel = if (std.mem.findPosLinear(u8, rel, 0, "/memory/") != null)
                "sys/fs/cgroup/memory/memory.stat"
            else
                "sys/fs/cgroup/memory.stat";
            const inactive = cgroupStatValue(self.readRel(alloc, stat_rel) orelse "", "inactive_file");
            if (inactive < n) return n - inactive;
            return n;
        }
        return 0;
    }
};

fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

fn optStr(s: []const u8) ?[]const u8 {
    return if (s.len > 0) s else null;
}
fn optUsize(n: usize) ?usize {
    return if (n > 0) n else null;
}
fn optU64(n: u64) ?u64 {
    return if (n > 0) n else null;
}

fn archName() []const u8 {
    return switch (builtin.cpu.arch) {
        .x86_64 => "amd64",
        .aarch64 => "arm64",
        else => @tagName(builtin.cpu.arch),
    };
}

fn osRelease(text: ?[]const u8) []const u8 {
    if (text) |t| {
        var lines = std.mem.splitScalar(u8, t, '\n');
        while (lines.next()) |line| {
            if (std.mem.startsWith(u8, line, "PRETTY_NAME=")) {
                return trim(std.mem.trim(u8, trim(line["PRETTY_NAME=".len..]), "\""));
            }
        }
    }
    return "linux";
}

fn cpuModel(text: []const u8) []const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "model name")) {
            if (std.mem.findScalar(u8, line, ':')) |i| return trim(line[i + 1 ..]);
        }
    }
    return "";
}

fn cpuCores(text: []const u8) usize {
    var count: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "processor")) count += 1;
    }
    if (count > 0) return count;
    return std.Thread.getCpuCount() catch 0;
}

fn parseCpuTimes(text: []const u8) CpuTimes {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const first = fields.next() orelse continue;
        if (!std.mem.eql(u8, first, "cpu")) continue;
        var out: CpuTimes = .{};
        var i: usize = 0;
        var nfields: usize = 1;
        while (fields.next()) |f| : (i += 1) {
            nfields += 1;
            const n = std.fmt.parseInt(u64, f, 10) catch 0;
            out.total +%= n;
            if (i == 3 or i == 4) out.idle +%= n;
        }
        if (nfields < 5) return .{};
        return out;
    }
    return .{};
}

const MemInfo = struct {
    mem_total: u64 = 0,
    mem_available: u64 = 0,
    swap_total: u64 = 0,
    swap_free: u64 = 0,
};

fn parseMeminfo(text: []const u8) MemInfo {
    var out: MemInfo = .{};
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const key = fields.next() orelse continue;
        const value = fields.next() orelse continue;
        const n = std.fmt.parseInt(u64, value, 10) catch continue;
        const bytes = n *% 1024;
        if (std.mem.eql(u8, key, "MemTotal:")) {
            out.mem_total = bytes;
        } else if (std.mem.eql(u8, key, "MemAvailable:")) {
            out.mem_available = bytes;
        } else if (std.mem.eql(u8, key, "SwapTotal:")) {
            out.swap_total = bytes;
        } else if (std.mem.eql(u8, key, "SwapFree:")) {
            out.swap_free = bytes;
        }
    }
    return out;
}

fn parseLoad(text: []const u8) [3]f64 {
    var out: [3]f64 = .{ 0, 0, 0 };
    var fields = std.mem.tokenizeAny(u8, text, " \t\r\n");
    for (&out) |*slot| {
        const f = fields.next() orelse return .{ 0, 0, 0 };
        slot.* = std.fmt.parseFloat(f64, f) catch 0;
    }
    return out;
}

fn parseNetDev(text: []const u8) NetTotals {
    var out: NetTotals = .{};
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        if (std.mem.eql(u8, trim(line[0..colon]), "lo")) continue;
        var fields = std.mem.tokenizeAny(u8, line[colon + 1 ..], " \t");
        var rx: u64 = 0;
        var tx: u64 = 0;
        var i: usize = 0;
        while (fields.next()) |f| : (i += 1) {
            if (i == 0) rx = std.fmt.parseInt(u64, f, 10) catch 0;
            if (i == 8) tx = std.fmt.parseInt(u64, f, 10) catch 0;
        }
        if (i < 16) continue;
        out.rx +%= rx;
        out.tx +%= tx;
    }
    return out;
}

/// Connection count: lines in /proc/net/{tcp,udp}* minus the header line.
fn countLines(text: []const u8) usize {
    if (text.len == 0) return 0;
    var lines: usize = 0;
    for (text) |c| {
        if (c == '\n') lines += 1;
    }
    if (text[text.len - 1] != '\n') lines += 1;
    return lines -| 1;
}

fn parseUptime(text: []const u8) u64 {
    var fields = std.mem.tokenizeAny(u8, text, " \t\r\n");
    const first = fields.next() orelse return 0;
    const n = std.fmt.parseFloat(f64, first) catch 0;
    if (!(n >= 0)) return 0;
    return @intFromFloat(n);
}

fn parseDiskStats(text: []const u8) DiskTotals {
    var out: DiskTotals = .{};
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        var name: []const u8 = "";
        var read_sectors: u64 = 0;
        var write_sectors: u64 = 0;
        var i: usize = 0;
        while (fields.next()) |f| : (i += 1) {
            switch (i) {
                2 => name = f,
                5 => read_sectors = std.fmt.parseInt(u64, f, 10) catch 0,
                9 => write_sectors = std.fmt.parseInt(u64, f, 10) catch 0,
                else => {},
            }
        }
        if (i < 14) continue;
        if (std.mem.startsWith(u8, name, "loop") or std.mem.startsWith(u8, name, "ram")) continue;
        const whole = (std.mem.startsWith(u8, name, "sd") and name.len == 3) or
            (std.mem.startsWith(u8, name, "vd") and name.len == 3) or
            (std.mem.startsWith(u8, name, "xvd") and name.len == 4) or
            (std.mem.startsWith(u8, name, "nvme") and
                std.mem.findScalar(u8, name, 'n') != null and
                std.mem.findScalar(u8, name, 'p') == null) or
            (std.mem.startsWith(u8, name, "mmcblk") and
                std.mem.findScalar(u8, name, 'p') == null);
        if (!whole) continue;
        out.read +%= read_sectors *% 512;
        out.write +%= write_sectors *% 512;
    }
    return out;
}

fn parseBootTime(text: []const u8) i64 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const key = fields.next() orelse continue;
        if (!std.mem.eql(u8, key, "btime")) continue;
        const value = fields.next() orelse continue;
        if (fields.next() != null) continue;
        return std.fmt.parseInt(i64, value, 10) catch 0;
    }
    return 0;
}

fn cgroupStatValue(text: []const u8, key: []const u8) u64 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const k = fields.next() orelse continue;
        const v = fields.next() orelse continue;
        if (fields.next() != null) continue;
        if (std.mem.eql(u8, k, key)) return std.fmt.parseInt(u64, v, 10) catch 0;
    }
    return 0;
}

// --- statfs / getifaddrs via libc (64-bit layout, x86_64 and aarch64) ---

const Statfs = extern struct {
    f_type: c_long,
    f_bsize: c_long,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_fsid: [2]c_int,
    f_namelen: c_long,
    f_frsize: c_long,
    f_flags: c_long,
    f_spare: [4]c_long,
};
extern "c" fn statfs(path: [*:0]const u8, buf: *Statfs) c_int;

const DiskUsage = struct { used: u64 = 0, total: u64 = 0 };

fn diskUsage(alloc: Allocator, root: []const u8) DiskUsage {
    const c_path = alloc.dupeSentinel(u8, root, 0) catch return .{};
    var st: Statfs = undefined;
    if (statfs(c_path.ptr, &st) != 0) return .{};
    const bsize: u64 = @intCast(@max(st.f_bsize, 0));
    const total = st.f_blocks *| bsize;
    const free = st.f_bavail *| bsize;
    return .{ .used = total -| free, .total = total };
}

const Sockaddr = extern struct {
    family: u16,
    data: [14]u8,
};
const SockaddrIn = extern struct {
    family: u16,
    port: u16,
    addr: [4]u8,
    zero: [8]u8,
};
const SockaddrIn6 = extern struct {
    family: u16,
    port: u16,
    flowinfo: u32,
    addr: [16]u8,
    scope_id: u32,
};
const Ifaddrs = extern struct {
    next: ?*Ifaddrs,
    name: [*:0]u8,
    flags: c_uint,
    addr: ?*Sockaddr,
    netmask: ?*Sockaddr,
    dstaddr: ?*Sockaddr,
    data: ?*anyopaque,
};
extern "c" fn getifaddrs(ifap: *?*Ifaddrs) c_int;
extern "c" fn freeifaddrs(ifa: *Ifaddrs) void;

const IFF_UP: c_uint = 0x1;
const IFF_LOOPBACK: c_uint = 0x8;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

const InterfaceIps = struct {
    v4: []const []const u8 = &.{},
    v6: []const []const u8 = &.{},
};

fn interfaceIps(alloc: Allocator) InterfaceIps {
    var v4: std.ArrayList([]const u8) = .empty;
    var v6: std.ArrayList([]const u8) = .empty;
    var ifaddr: ?*Ifaddrs = null;
    if (getifaddrs(&ifaddr) != 0) return .{};
    const head = ifaddr orelse return .{};
    defer freeifaddrs(head);
    var cur: ?*Ifaddrs = head;
    while (cur) |ifa| : (cur = ifa.next) {
        const addr = ifa.addr orelse continue;
        if (ifa.flags & IFF_UP == 0 or ifa.flags & IFF_LOOPBACK != 0) continue;
        if (addr.family == AF_INET) {
            const sin: *const SockaddrIn = @ptrCast(@alignCast(addr));
            const ip = sin.addr;
            const loopback = ip[0] == 127;
            const link_local = ip[0] == 169 and ip[1] == 254;
            if (loopback or link_local) continue;
            const text = std.fmt.allocPrint(alloc, "{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] }) catch continue;
            v4.append(alloc, text) catch {};
        } else if (addr.family == AF_INET6) {
            const sin6: *const SockaddrIn6 = @ptrCast(@alignCast(addr));
            const ip = sin6.addr;
            var loopback = ip[15] == 1;
            for (ip[0..15]) |b| {
                if (b != 0) loopback = false;
            }
            const link_local = ip[0] == 0xfe and (ip[1] & 0xc0) == 0x80;
            if (loopback or link_local) continue;
            const text = formatIpv6(alloc, ip) catch continue;
            v6.append(alloc, text) catch {};
        }
    }
    return .{ .v4 = sortDedup(&v4), .v6 = sortDedup(&v6) };
}

fn sortDedup(list: *std.ArrayList([]const u8)) []const []const u8 {
    std.mem.sort([]const u8, list.items, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);
    var out: usize = 0;
    for (list.items) |item| {
        if (out > 0 and std.mem.eql(u8, list.items[out - 1], item)) continue;
        list.items[out] = item;
        out += 1;
    }
    return list.items[0..out];
}

/// RFC 5952-style compressed form, matching Rust Ipv6Addr Display:
/// longest run of >=2 zero groups (first on ties) becomes "::".
fn formatIpv6(alloc: Allocator, ip: [16]u8) Allocator.Error![]u8 {
    var groups: [8]u16 = undefined;
    for (&groups, 0..) |*g, i| {
        g.* = (@as(u16, ip[2 * i]) << 8) | ip[2 * i + 1];
    }
    var best_start: ?usize = null;
    var best_len: usize = 0;
    var i: usize = 0;
    while (i < 8) {
        if (groups[i] != 0) {
            i += 1;
            continue;
        }
        var j = i;
        while (j < 8 and groups[j] == 0) j += 1;
        if (j - i > best_len) {
            best_len = j - i;
            best_start = i;
        }
        i = j;
    }
    if (best_len < 2) best_start = null;

    var out: Io.Writer.Allocating = .init(alloc);
    errdefer out.deinit();
    const w = &out.writer;
    var idx: usize = 0;
    var need_sep = false;
    while (idx < 8) {
        if (best_start != null and idx == best_start.?) {
            w.writeAll("::") catch return error.OutOfMemory;
            idx += best_len;
            need_sep = false;
            continue;
        }
        if (need_sep) w.writeByte(':') catch return error.OutOfMemory;
        w.print("{x}", .{groups[idx]}) catch return error.OutOfMemory;
        need_sep = true;
        idx += 1;
    }
    return out.toOwnedSlice();
}

test "parsers" {
    const mem = parseMeminfo("MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 100 kB\nSwapFree: 40 kB\n");
    try std.testing.expectEqual(@as(u64, 1000 * 1024), mem.mem_total);
    try std.testing.expectEqual(@as(u64, 250 * 1024), mem.mem_available);
    try std.testing.expectEqual(@as(u64, 100 * 1024), mem.swap_total);
    try std.testing.expectEqual(@as(u64, 40 * 1024), mem.swap_free);

    const net = parseNetDev("Inter-| Receive | Transmit\n face |bytes\n  lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n");
    try std.testing.expectEqual(@as(u64, 1000), net.rx);
    try std.testing.expectEqual(@as(u64, 2000), net.tx);

    const disk = parseDiskStats(
        \\   8       0 sda 100 0 2000 0 100 0 4000 0 0 0 0
        \\   8       1 sda1 100 0 9999 0 100 0 9999 0 0 0 0
        \\ 259       0 nvme0n1 100 0 1000 0 100 0 2000 0 0 0 0
        \\ 259       1 nvme0n1p1 100 0 9999 0 100 0 9999 0 0 0 0
        \\   7       0 loop0 100 0 9999 0 100 0 9999 0 0 0 0
        \\ 179       0 mmcblk0 100 0 500 0 100 0 600 0 0 0 0
        \\
    );
    try std.testing.expectEqual(@as(u64, (2000 + 1000 + 500) * 512), disk.read);
    try std.testing.expectEqual(@as(u64, (4000 + 2000 + 600) * 512), disk.write);

    try std.testing.expectEqual(@as(i64, 1700000000), parseBootTime("cpu 1 2 3\nbtime 1700000000\n"));
    try std.testing.expectEqual(@as(usize, 2), countLines("header\none\ntwo\n"));
    try std.testing.expectEqual(@as(usize, 0), countLines("header\n"));
    try std.testing.expectEqual(@as(usize, 0), countLines(""));
    try std.testing.expectEqual(@as(u64, 123), parseUptime("123.45 100.00\n"));
    try std.testing.expectEqual(@as(u64, 0), parseUptime(""));

    const cpu = parseCpuTimes("cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 1 1 1\n");
    try std.testing.expectEqual(@as(u64, 1000), cpu.total);
    try std.testing.expectEqual(@as(u64, 800), cpu.idle);
}

test "ipv6 formatting" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();
    const cases = [_]struct { ip: [16]u8, text: []const u8 }{
        .{ .ip = @splat(0), .text = "::" },
        .{ .ip = (@as([15]u8, @splat(0)) ++ [1]u8{1}), .text = "::1" },
        .{ .ip = ([4]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([11]u8, @splat(0)) ++ [1]u8{1}), .text = "2001:db8::1" },
        .{ .ip = ([2]u8{ 0xfe, 0x80 } ++ @as([13]u8, @splat(0)) ++ [1]u8{1}), .text = "fe80::1" },
        .{ .ip = .{ 0x20, 0x01, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1 }, .text = "2001:0:0:1::1" },
        .{ .ip = .{ 0x20, 0x01, 0x0d, 0xb8, 0x85, 0xa3, 0, 0, 0, 0, 0x8a, 0x2e, 0x03, 0x70, 0x73, 0x34 }, .text = "2001:db8:85a3::8a2e:370:7334" },
        .{ .ip = .{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb }, .text = "ff02::fb" },
    };
    for (cases) |case| {
        try std.testing.expectEqualStrings(case.text, try formatIpv6(alloc, case.ip));
    }
}

test "collector fixture" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const alloc = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const Fixture = struct {
        fn write(dir: Io.Dir, rel: []const u8, content: []const u8) !void {
            if (std.mem.findScalarLast(u8, rel, '/')) |i| {
                try dir.createDirPath(std.testing.io, rel[0..i]);
            }
            try dir.writeFile(std.testing.io, .{ .sub_path = rel, .data = content });
        }
    };
    try Fixture.write(tmp.dir, "proc/stat", "cpu  100 0 100 800 0 0 0 0 0 0\nbtime 1700000000\n");
    try Fixture.write(tmp.dir, "proc/meminfo", "MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 100 kB\nSwapFree: 40 kB\n");
    try Fixture.write(tmp.dir, "proc/loadavg", "1.00 0.50 0.25 1/100 123\n");
    try Fixture.write(tmp.dir, "proc/net/dev", "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n");
    try Fixture.write(tmp.dir, "proc/net/tcp", "header\none\ntwo\n");
    try Fixture.write(tmp.dir, "proc/net/tcp6", "header\none\n");
    try Fixture.write(tmp.dir, "proc/net/udp", "header\n");
    try Fixture.write(tmp.dir, "proc/net/udp6", "header\none\ntwo\nthree\n");
    try Fixture.write(tmp.dir, "proc/uptime", "123.45 100.00\n");
    try Fixture.write(tmp.dir, "proc/1/status", "Name: init\n");
    try Fixture.write(tmp.dir, "proc/2/status", "Name: worker\n");
    try Fixture.write(tmp.dir, "sys/fs/cgroup/memory.max", "524288\n");
    try Fixture.write(tmp.dir, "sys/fs/cgroup/memory.current", "262144\n");
    try Fixture.write(tmp.dir, "sys/fs/cgroup/memory.stat", "anon 100000\ninactive_file 65536\n");

    var col = Collector.init(io, root);
    const first = col.sample(alloc);
    // meminfo (1024000) > cgroup limit (524288): host-wide口径, working set
    // 262144-65536=196608.
    try std.testing.expectEqual(@as(u64, 196608), first.memory_used);
    try std.testing.expectEqual(@as(u64, 524288), first.memory_total);
    try std.testing.expectEqual(@as(usize, 2), first.tcp4);
    try std.testing.expectEqual(@as(usize, 1), first.tcp6);
    try std.testing.expectEqual(@as(usize, 0), first.udp4);
    try std.testing.expectEqual(@as(usize, 3), first.udp6);
    try std.testing.expectEqual(@as(usize, 2), first.processes);
    try std.testing.expectEqual(@as(u64, 123), first.uptime_seconds);
    try std.testing.expectEqual(@as(u64, 60 * 1024), first.swap_used);
    try std.testing.expectEqual(@as(f64, 1.0), first.load1);
    try std.testing.expectEqual(@as(f64, 0.5), first.load5);
    try std.testing.expectEqual(@as(f64, 0.25), first.load15);

    try Fixture.write(tmp.dir, "proc/stat", "cpu  200 0 200 1600 0 0 0 0 0 0\n");
    try Fixture.write(tmp.dir, "proc/net/dev", "header\nheader\n eth0: 4000 1 0 0 0 0 0 0 8000 1 0 0 0 0 0 0\n");
    // Force a measurable interval for rate calculation.
    col.prev_time_ns = Io.Clock.awake.now(io).nanoseconds - 3_000_000_000;
    const second = col.sample(alloc);
    try std.testing.expectEqual(@as(f64, 20.0), second.cpu_percent);
    try std.testing.expect(@abs(second.net_rx_rate - 1000.0) < 1.0);
    try std.testing.expect(@abs(second.net_tx_rate - 2000.0) < 1.0);
}
