use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct StaticInfo {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub os: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kernel: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub arch: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cpu_model: String,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub cpu_cores: usize,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub memory_total: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub disk_total: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub boot_id: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub boot_time: i64,
    pub variant: String,
    pub proxy_capable: bool,
    pub agent_version: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipv4: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipv6: Vec<String>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct Sample {
    pub ts: i64,
    pub cpu_percent: f64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub memory_used: u64,
    pub memory_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    pub disk_used: u64,
    pub disk_total: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub disk_read_rate: f64,
    pub disk_write_rate: f64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub net_rx_rate: f64,
    pub net_tx_rate: f64,
    pub tcp4: usize,
    pub tcp6: usize,
    pub udp4: usize,
    pub udp6: usize,
    pub uptime_seconds: u64,
    pub processes: usize,
}

#[derive(Default, Clone, Copy)]
struct CpuTimes {
    total: u64,
    idle: u64,
}
#[derive(Default, Clone, Copy)]
struct NetTotals {
    rx: u64,
    tx: u64,
}
#[derive(Default, Clone, Copy)]
struct DiskTotals {
    read: u64,
    write: u64,
}

pub struct Collector {
    root: PathBuf,
    prev_cpu: CpuTimes,
    prev_net: NetTotals,
    prev_disk: DiskTotals,
    prev_time: Option<Instant>,
}

impl Collector {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            prev_cpu: CpuTimes::default(),
            prev_net: NetTotals::default(),
            prev_disk: DiskTotals::default(),
            prev_time: None,
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    pub fn static_info(&self, variant: &str, proxy_capable: bool, version: &str) -> StaticInfo {
        let mem = parse_meminfo(&self.path("proc/meminfo"));
        let mut memory_total = *mem.get("MemTotal").unwrap_or(&0);
        let limit = cgroup_memory_limit(&self.root);
        if limit > 0 && (memory_total == 0 || limit < memory_total) {
            memory_total = limit;
        }
        let (_, disk_total) = disk_usage(&self.root);
        let (ipv4, ipv6) = interface_ips();
        StaticInfo {
            hostname: read_trim(&self.path("proc/sys/kernel/hostname")),
            os: os_release(&self.path("etc/os-release")),
            kernel: read_trim(&self.path("proc/sys/kernel/osrelease")),
            arch: arch_name().to_string(),
            cpu_model: cpu_model(&self.path("proc/cpuinfo")),
            cpu_cores: cpu_cores(&self.path("proc/cpuinfo")),
            memory_total,
            disk_total,
            boot_id: read_trim(&self.path("proc/sys/kernel/random/boot_id")),
            boot_time: parse_boot_time(&self.path("proc/stat")),
            variant: variant.to_string(),
            proxy_capable,
            agent_version: version.to_string(),
            ipv4,
            ipv6,
        }
    }

    pub fn sample(&mut self) -> Sample {
        let now = Instant::now();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let cpu = parse_cpu_times(&self.path("proc/stat"));
        let net = parse_net_dev(&self.path("proc/net/dev"));
        let disk = parse_disk_stats(&self.path("proc/diskstats"));
        let mut s = Sample {
            ts,
            cpu_percent: 0.0,
            load1: 0.0,
            load5: 0.0,
            load15: 0.0,
            memory_used: 0,
            memory_total: 0,
            swap_used: 0,
            swap_total: 0,
            disk_used: 0,
            disk_total: 0,
            disk_read_bytes: disk.read,
            disk_write_bytes: disk.write,
            disk_read_rate: 0.0,
            disk_write_rate: 0.0,
            net_rx_bytes: net.rx,
            net_tx_bytes: net.tx,
            net_rx_rate: 0.0,
            net_tx_rate: 0.0,
            tcp4: 0,
            tcp6: 0,
            udp4: 0,
            udp6: 0,
            uptime_seconds: 0,
            processes: 0,
        };
        if let Some(prev_time) = self.prev_time {
            if cpu.total > self.prev_cpu.total {
                let total = cpu.total - self.prev_cpu.total;
                let idle = cpu.idle.saturating_sub(self.prev_cpu.idle);
                if total > 0 && idle <= total {
                    s.cpu_percent = (total - idle) as f64 * 100.0 / total as f64;
                }
            }
            let seconds = now.duration_since(prev_time).as_secs_f64();
            if seconds > 0.0 {
                if net.rx >= self.prev_net.rx {
                    s.net_rx_rate = (net.rx - self.prev_net.rx) as f64 / seconds;
                }
                if net.tx >= self.prev_net.tx {
                    s.net_tx_rate = (net.tx - self.prev_net.tx) as f64 / seconds;
                }
                if disk.read >= self.prev_disk.read {
                    s.disk_read_rate = (disk.read - self.prev_disk.read) as f64 / seconds;
                }
                if disk.write >= self.prev_disk.write {
                    s.disk_write_rate = (disk.write - self.prev_disk.write) as f64 / seconds;
                }
            }
        }
        self.prev_cpu = cpu;
        self.prev_net = net;
        self.prev_disk = disk;
        self.prev_time = Some(now);

        let (load1, load5, load15) = parse_load(&self.path("proc/loadavg"));
        s.load1 = load1;
        s.load5 = load5;
        s.load15 = load15;

        let mem = parse_meminfo(&self.path("proc/meminfo"));
        let meminfo_total = *mem.get("MemTotal").unwrap_or(&0);
        s.memory_total = meminfo_total;
        let limit = cgroup_memory_limit(&self.root);
        if limit > 0 && (s.memory_total == 0 || limit < s.memory_total) {
            s.memory_total = limit;
        }
        // Nezha/gopsutil口径: used = total - available. cgroup memory.current
        // includes reclaimable page cache; use its working set only when
        // /proc/meminfo is host-wide and larger than the cgroup limit.
        let avail = *mem.get("MemAvailable").unwrap_or(&0);
        if avail > 0 && avail <= s.memory_total && (limit == 0 || meminfo_total <= limit) {
            s.memory_used = s.memory_total - avail;
        } else {
            let used = cgroup_memory_working_set(&self.root);
            if used > 0 && s.memory_total > 0 {
                s.memory_used = used.min(s.memory_total);
            }
        }
        s.swap_total = *mem.get("SwapTotal").unwrap_or(&0);
        let swap_free = *mem.get("SwapFree").unwrap_or(&0);
        s.swap_used = s.swap_total.saturating_sub(swap_free);

        let (disk_used, disk_total) = disk_usage(&self.root);
        s.disk_used = disk_used;
        s.disk_total = disk_total;
        s.tcp4 = count_lines(&self.path("proc/net/tcp"));
        s.tcp6 = count_lines(&self.path("proc/net/tcp6"));
        s.udp4 = count_lines(&self.path("proc/net/udp"));
        s.udp6 = count_lines(&self.path("proc/net/udp6"));
        s.uptime_seconds = parse_uptime(&self.path("proc/uptime"));
        s.processes = count_processes(&self.path("proc"));
        s
    }
}

fn arch_name() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn read_trim(path: &Path) -> String {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn os_release(path: &Path) -> String {
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                return v.trim().trim_matches('"').to_string();
            }
        }
    }
    "linux".to_string()
}

fn cpu_model(path: &Path) -> String {
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            if line.starts_with("model name") {
                if let Some((_, v)) = line.split_once(':') {
                    return v.trim().to_string();
                }
            }
        }
    }
    String::new()
}

fn cpu_cores(path: &Path) -> usize {
    let from_proc = fs::read_to_string(path)
        .map(|t| t.lines().filter(|l| l.starts_with("processor")).count())
        .unwrap_or(0);
    if from_proc > 0 {
        return from_proc;
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0)
}

fn parse_cpu_times(path: &Path) -> CpuTimes {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return CpuTimes::default(),
    };
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 || fields[0] != "cpu" {
            continue;
        }
        let mut out = CpuTimes::default();
        for (i, f) in fields[1..].iter().enumerate() {
            let n: u64 = f.parse().unwrap_or(0);
            out.total += n;
            if i == 3 || i == 4 {
                out.idle += n;
            }
        }
        return out;
    }
    CpuTimes::default()
}

fn parse_meminfo(path: &Path) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 2 {
                continue;
            }
            if let Ok(n) = fields[1].parse::<u64>() {
                out.insert(fields[0].trim_end_matches(':').to_string(), n * 1024);
            }
        }
    }
    out
}

fn parse_load(path: &Path) -> (f64, f64, f64) {
    let text = read_trim(path);
    let f: Vec<&str> = text.split_whitespace().collect();
    if f.len() < 3 {
        return (0.0, 0.0, 0.0);
    }
    (
        f[0].parse().unwrap_or(0.0),
        f[1].parse().unwrap_or(0.0),
        f[2].parse().unwrap_or(0.0),
    )
}

fn parse_net_dev(path: &Path) -> NetTotals {
    let mut out = NetTotals::default();
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            let Some((name, rest)) = line.split_once(':') else {
                continue;
            };
            if name.trim() == "lo" {
                continue;
            }
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if fields.len() < 16 {
                continue;
            }
            out.rx += fields[0].parse::<u64>().unwrap_or(0);
            out.tx += fields[8].parse::<u64>().unwrap_or(0);
        }
    }
    out
}

fn count_lines(path: &Path) -> usize {
    fs::read_to_string(path)
        .map(|t| t.lines().count().saturating_sub(1))
        .unwrap_or(0)
}

fn parse_uptime(path: &Path) -> u64 {
    let text = read_trim(path);
    let first = text.split_whitespace().next().unwrap_or("0");
    let n: f64 = first.parse().unwrap_or(0.0);
    if n < 0.0 {
        0
    } else {
        n as u64
    }
}

fn count_processes(proc_dir: &Path) -> usize {
    fs::read_dir(proc_dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().parse::<u32>().is_ok())
                .count()
        })
        .unwrap_or(0)
}

fn disk_usage(root: &Path) -> (u64, u64) {
    let c_path = match std::ffi::CString::new(root.as_os_str().as_encoded_bytes()) {
        Ok(p) => p,
        Err(_) => return (0, 0),
    };
    unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        if libc::statfs(c_path.as_ptr(), &mut st) != 0 {
            return (0, 0);
        }
        let total = (st.f_blocks as u64).saturating_mul(st.f_bsize as u64);
        let free = (st.f_bavail as u64).saturating_mul(st.f_bsize as u64);
        (total.saturating_sub(free), total)
    }
}

fn interface_ips() -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    unsafe {
        let mut ifaddr: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifaddr) != 0 || ifaddr.is_null() {
            return (v4, v6);
        }
        let mut cur = ifaddr;
        while !cur.is_null() {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            if ifa.ifa_addr.is_null() {
                continue;
            }
            let flags = ifa.ifa_flags as i32;
            if flags & libc::IFF_UP == 0 || flags & libc::IFF_LOOPBACK != 0 {
                continue;
            }
            let family = (*ifa.ifa_addr).sa_family as i32;
            if family == libc::AF_INET {
                let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if !ip.is_loopback() && !ip.is_link_local() {
                    v4.push(IpAddr::V4(ip).to_string());
                }
            } else if family == libc::AF_INET6 {
                let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                if !ip.is_loopback() && !ip.is_unicast_link_local() {
                    v6.push(IpAddr::V6(ip).to_string());
                }
            }
        }
        libc::freeifaddrs(ifaddr);
    }
    v4.sort();
    v4.dedup();
    v6.sort();
    v6.dedup();
    (v4, v6)
}

fn cgroup_memory_limit(root: &Path) -> u64 {
    for rel in [
        "sys/fs/cgroup/memory.max",
        "sys/fs/cgroup/memory/memory.limit_in_bytes",
    ] {
        let value = read_trim(&root.join(rel));
        if value.is_empty() || value == "max" {
            continue;
        }
        if let Ok(n) = value.parse::<u64>() {
            if n > 0 && n < (1u64 << 60) {
                return n;
            }
        }
    }
    0
}

fn cgroup_memory_working_set(root: &Path) -> u64 {
    for rel in [
        "sys/fs/cgroup/memory.current",
        "sys/fs/cgroup/memory/memory.usage_in_bytes",
    ] {
        let Ok(n) = read_trim(&root.join(rel)).parse::<u64>() else {
            continue;
        };
        if n == 0 {
            continue;
        }
        let stat_rel = if rel.contains("/memory/") {
            "sys/fs/cgroup/memory/memory.stat"
        } else {
            "sys/fs/cgroup/memory.stat"
        };
        let inactive = cgroup_stat_value(&root.join(stat_rel), "inactive_file");
        if inactive < n {
            return n - inactive;
        }
        return n;
    }
    0
}

fn cgroup_stat_value(path: &Path, key: &str) -> u64 {
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() == 2 && f[0] == key {
                return f[1].parse().unwrap_or(0);
            }
        }
    }
    0
}

fn parse_disk_stats(path: &Path) -> DiskTotals {
    let mut out = DiskTotals::default();
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 14 {
                continue;
            }
            let name = f[2];
            if name.starts_with("loop") || name.starts_with("ram") {
                continue;
            }
            let whole = (name.starts_with("sd") && name.len() == 3)
                || (name.starts_with("vd") && name.len() == 3)
                || (name.starts_with("xvd") && name.len() == 4)
                || (name.starts_with("nvme") && name.contains('n') && !name.contains('p'))
                || (name.starts_with("mmcblk") && !name.contains('p'));
            if !whole {
                continue;
            }
            out.read += f[5].parse::<u64>().unwrap_or(0) * 512;
            out.write += f[9].parse::<u64>().unwrap_or(0) * 512;
        }
    }
    out
}

fn parse_boot_time(path: &Path) -> i64 {
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() == 2 && f[0] == "btime" {
                return f[1].parse().unwrap_or(0);
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn fixture(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut f = fs::File::create(path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
    }

    #[test]
    fn collector_parsers() {
        let root = std::env::temp_dir().join(format!("sub-agent-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fixture(
            &root,
            "proc/stat",
            "cpu  100 0 100 800 0 0 0 0 0 0\nbtime 1700000000\n",
        );
        fixture(
            &root,
            "proc/meminfo",
            "MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 100 kB\nSwapFree: 40 kB\n",
        );
        fixture(&root, "proc/loadavg", "1.00 0.50 0.25 1/100 123\n");
        fixture(&root, "proc/net/dev", "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n");
        fixture(&root, "proc/net/tcp", "header\none\ntwo\n");
        fixture(&root, "proc/net/tcp6", "header\none\n");
        fixture(&root, "proc/net/udp", "header\n");
        fixture(&root, "proc/net/udp6", "header\none\ntwo\nthree\n");
        fixture(&root, "proc/uptime", "123.45 100.00\n");
        fixture(&root, "proc/1/status", "Name: init\n");
        fixture(&root, "proc/2/status", "Name: worker\n");
        fixture(&root, "sys/fs/cgroup/memory.max", "524288\n");
        fixture(&root, "sys/fs/cgroup/memory.current", "262144\n");
        fixture(
            &root,
            "sys/fs/cgroup/memory.stat",
            "anon 100000\ninactive_file 65536\n",
        );

        let mut col = Collector::new(root.clone());
        let first = col.sample();
        assert_eq!((first.memory_used, first.memory_total), (196608, 524288));
        assert_eq!(
            (first.tcp4, first.tcp6, first.udp4, first.udp6),
            (2, 1, 0, 3)
        );
        assert_eq!((first.processes, first.uptime_seconds), (2, 123));
        assert_eq!(parse_boot_time(&root.join("proc/stat")), 1700000000);

        fixture(&root, "proc/stat", "cpu  200 0 200 1600 0 0 0 0 0 0\n");
        fixture(
            &root,
            "proc/net/dev",
            "header\nheader\n eth0: 4000 1 0 0 0 0 0 0 8000 1 0 0 0 0 0 0\n",
        );
        // Force a measurable interval for rate calculation.
        col.prev_time = Some(Instant::now() - std::time::Duration::from_secs(3));
        let second = col.sample();
        assert_eq!(second.cpu_percent, 20.0);
        assert!(
            (second.net_rx_rate - 1000.0).abs() < 1.0,
            "rx rate {}",
            second.net_rx_rate
        );
        assert!(
            (second.net_tx_rate - 2000.0).abs() < 1.0,
            "tx rate {}",
            second.net_tx_rate
        );
        let _ = fs::remove_dir_all(&root);
    }
}
