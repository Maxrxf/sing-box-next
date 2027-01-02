package main

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type StaticInfo struct {
	Hostname     string   `json:"hostname,omitempty"`
	OS           string   `json:"os,omitempty"`
	Kernel       string   `json:"kernel,omitempty"`
	Arch         string   `json:"arch,omitempty"`
	CPUModel     string   `json:"cpu_model,omitempty"`
	CPUCores     int      `json:"cpu_cores,omitempty"`
	MemoryTotal  uint64   `json:"memory_total,omitempty"`
	DiskTotal    uint64   `json:"disk_total,omitempty"`
	BootID       string   `json:"boot_id,omitempty"`
	BootTime     int64    `json:"boot_time,omitempty"`
	Variant      string   `json:"variant"`
	ProxyCapable bool     `json:"proxy_capable"`
	AgentVersion string   `json:"agent_version"`
	IPv4         []string `json:"ipv4,omitempty"`
	IPv6         []string `json:"ipv6,omitempty"`
}

type Sample struct {
	TS             int64   `json:"ts"`
	CPUPercent     float64 `json:"cpu_percent"`
	Load1          float64 `json:"load1"`
	Load5          float64 `json:"load5"`
	Load15         float64 `json:"load15"`
	MemoryUsed     uint64  `json:"memory_used"`
	MemoryTotal    uint64  `json:"memory_total"`
	SwapUsed       uint64  `json:"swap_used"`
	SwapTotal      uint64  `json:"swap_total"`
	DiskUsed       uint64  `json:"disk_used"`
	DiskTotal      uint64  `json:"disk_total"`
	DiskReadBytes  uint64  `json:"disk_read_bytes"`
	DiskWriteBytes uint64  `json:"disk_write_bytes"`
	DiskReadRate   float64 `json:"disk_read_rate"`
	DiskWriteRate  float64 `json:"disk_write_rate"`
	NetRXBytes     uint64  `json:"net_rx_bytes"`
	NetTXBytes     uint64  `json:"net_tx_bytes"`
	NetRXRate      float64 `json:"net_rx_rate"`
	NetTXRate      float64 `json:"net_tx_rate"`
	TCP4           int     `json:"tcp4"`
	TCP6           int     `json:"tcp6"`
	UDP4           int     `json:"udp4"`
	UDP6           int     `json:"udp6"`
	UptimeSeconds  uint64  `json:"uptime_seconds"`
	Processes      int     `json:"processes"`
}

type collector struct {
	root     string
	prevCPU  cpuTimes
	prevNet  netTotals
	prevDisk diskTotals
	prevTime time.Time
	hasPrev  bool
}

type cpuTimes struct{ total, idle uint64 }
type netTotals struct{ rx, tx uint64 }
type diskTotals struct{ read, write uint64 }

func newCollector(root string) *collector {
	if root == "" {
		root = "/"
	}
	return &collector{root: root}
}

func (c *collector) path(parts ...string) string {
	all := append([]string{c.root}, parts...)
	return filepath.Join(all...)
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (c *collector) static() StaticInfo {
	hostname, _ := os.Hostname()
	info := StaticInfo{
		Hostname: hostname, OS: osRelease(c.path("etc", "os-release")),
		Kernel: readTrim(c.path("proc", "sys", "kernel", "osrelease")), Arch: runtime.GOARCH,
		CPUModel: cpuModel(c.path("proc", "cpuinfo")), CPUCores: runtime.NumCPU(),
		BootID: readTrim(c.path("proc", "sys", "kernel", "random", "boot_id")), BootTime: parseBootTime(c.path("proc", "stat")),
		Variant: variantName, ProxyCapable: proxyCapable, AgentVersion: version,
	}
	mem := parseMeminfo(c.path("proc", "meminfo"))
	info.MemoryTotal = mem["MemTotal"]
	if limit := cgroupMemoryLimit(c.root); limit > 0 && (info.MemoryTotal == 0 || limit < info.MemoryTotal) {
		info.MemoryTotal = limit
	}
	_, info.DiskTotal = diskUsage(c.root)
	info.IPv4, info.IPv6 = interfaceIPs()
	return info
}

func (c *collector) sample(now time.Time) Sample {
	s := Sample{TS: now.Unix()}
	cpu := parseCPUTimes(c.path("proc", "stat"))
	netNow := parseNetDev(c.path("proc", "net", "dev"))
	diskNow := parseDiskStats(c.path("proc", "diskstats"))
	if c.hasPrev {
		if cpu.total > c.prevCPU.total {
			total := cpu.total - c.prevCPU.total
			idle := uint64(0)
			if cpu.idle > c.prevCPU.idle {
				idle = cpu.idle - c.prevCPU.idle
			}
			if total > 0 && idle <= total {
				s.CPUPercent = float64(total-idle) * 100 / float64(total)
			}
		}
		seconds := now.Sub(c.prevTime).Seconds()
		if seconds > 0 {
			if netNow.rx >= c.prevNet.rx {
				s.NetRXRate = float64(netNow.rx-c.prevNet.rx) / seconds
			}
			if netNow.tx >= c.prevNet.tx {
				s.NetTXRate = float64(netNow.tx-c.prevNet.tx) / seconds
			}
			if diskNow.read >= c.prevDisk.read {
				s.DiskReadRate = float64(diskNow.read-c.prevDisk.read) / seconds
			}
			if diskNow.write >= c.prevDisk.write {
				s.DiskWriteRate = float64(diskNow.write-c.prevDisk.write) / seconds
			}
		}
	}
	c.prevCPU, c.prevNet, c.prevDisk, c.prevTime, c.hasPrev = cpu, netNow, diskNow, now, true
	s.Load1, s.Load5, s.Load15 = parseLoad(c.path("proc", "loadavg"))
	mem := parseMeminfo(c.path("proc", "meminfo"))
	s.MemoryTotal = mem["MemTotal"]
	meminfoTotal := s.MemoryTotal
	limit := cgroupMemoryLimit(c.root)
	if limit > 0 && (s.MemoryTotal == 0 || limit < s.MemoryTotal) {
		s.MemoryTotal = limit
	}
	// Match the usual probe口径 (Nezha/gopsutil): used = total - available.
	// cgroup memory.current includes reclaimable page cache and overstates
	// usage by roughly the cache size, so only use the cgroup working set
	// when /proc/meminfo is host-wide and larger than the cgroup limit.
	if avail := mem["MemAvailable"]; avail > 0 && avail <= s.MemoryTotal && (limit == 0 || meminfoTotal <= limit) {
		s.MemoryUsed = s.MemoryTotal - avail
	} else if used := cgroupMemoryWorkingSet(c.root); used > 0 && s.MemoryTotal > 0 {
		s.MemoryUsed = minUint64(used, s.MemoryTotal)
	}
	s.SwapTotal = mem["SwapTotal"]
	if free := mem["SwapFree"]; s.SwapTotal > free {
		s.SwapUsed = s.SwapTotal - free
	}
	s.DiskUsed, s.DiskTotal = diskUsage(c.root)
	s.NetRXBytes, s.NetTXBytes = netNow.rx, netNow.tx
	s.DiskReadBytes, s.DiskWriteBytes = diskNow.read, diskNow.write
	s.TCP4 = countLines(c.path("proc", "net", "tcp"))
	s.TCP6 = countLines(c.path("proc", "net", "tcp6"))
	s.UDP4 = countLines(c.path("proc", "net", "udp"))
	s.UDP6 = countLines(c.path("proc", "net", "udp6"))
	s.UptimeSeconds = parseUptime(c.path("proc", "uptime"))
	s.Processes = countProcesses(c.path("proc"))
	return s
}

func osRelease(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return runtime.GOOS
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
		}
	}
	return runtime.GOOS
}

func cpuModel(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "model name") {
			if _, value, ok := strings.Cut(line, ":"); ok {
				return strings.TrimSpace(value)
			}
		}
	}
	return ""
}

func parseCPUTimes(path string) cpuTimes {
	f, err := os.Open(path)
	if err != nil {
		return cpuTimes{}
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 || fields[0] != "cpu" {
			continue
		}
		var out cpuTimes
		for i, field := range fields[1:] {
			n, _ := strconv.ParseUint(field, 10, 64)
			out.total += n
			if i == 3 || i == 4 {
				out.idle += n
			}
		}
		return out
	}
	return cpuTimes{}
}

func parseMeminfo(path string) map[string]uint64 {
	out := map[string]uint64{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err == nil {
			out[strings.TrimSuffix(fields[0], ":")] = n * 1024
		}
	}
	return out
}

func parseLoad(path string) (float64, float64, float64) {
	fields := strings.Fields(readTrim(path))
	if len(fields) < 3 {
		return 0, 0, 0
	}
	a, _ := strconv.ParseFloat(fields[0], 64)
	b, _ := strconv.ParseFloat(fields[1], 64)
	c, _ := strconv.ParseFloat(fields[2], 64)
	return a, b, c
}

func parseNetDev(path string) netTotals {
	f, err := os.Open(path)
	if err != nil {
		return netTotals{}
	}
	defer f.Close()
	var out netTotals
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok || strings.TrimSpace(name) == "lo" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 16 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		out.rx += rx
		out.tx += tx
	}
	return out
}

func countLines(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	count := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		count++
	}
	if count > 0 {
		return count - 1
	}
	return 0
}

func parseUptime(path string) uint64 {
	fields := strings.Fields(readTrim(path))
	if len(fields) == 0 {
		return 0
	}
	n, _ := strconv.ParseFloat(fields[0], 64)
	if n < 0 {
		return 0
	}
	return uint64(n)
}

func countProcesses(proc string) int {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err == nil {
			count++
		}
	}
	return count
}

func diskUsage(root string) (uint64, uint64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(root, &st); err != nil {
		return 0, 0
	}
	total := st.Blocks * uint64(st.Bsize)
	free := st.Bavail * uint64(st.Bsize)
	if total < free {
		return 0, total
	}
	return total - free, total
}

func interfaceIPs() ([]string, []string) {
	var v4, v6 []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok || ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() {
				continue
			}
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				v4 = append(v4, ip4.String())
			} else {
				v6 = append(v6, ipnet.IP.String())
			}
		}
	}
	return v4, v6
}

func cgroupMemoryLimit(root string) uint64 {
	for _, rel := range []string{"sys/fs/cgroup/memory.max", "sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		value := readTrim(filepath.Join(root, rel))
		if value == "" || value == "max" {
			continue
		}
		n, err := strconv.ParseUint(value, 10, 64)
		if err == nil && n > 0 && n < 1<<60 {
			return n
		}
	}
	return 0
}

func cgroupMemoryWorkingSet(root string) uint64 {
	for _, rel := range []string{"sys/fs/cgroup/memory.current", "sys/fs/cgroup/memory/memory.usage_in_bytes"} {
		n, err := strconv.ParseUint(readTrim(filepath.Join(root, rel)), 10, 64)
		if err != nil || n == 0 {
			continue
		}
		statRel := "sys/fs/cgroup/memory.stat"
		if strings.Contains(rel, "/memory/") {
			statRel = "sys/fs/cgroup/memory/memory.stat"
		}
		if inactive := cgroupStatValue(filepath.Join(root, statRel), "inactive_file"); inactive < n {
			return n - inactive
		}
		return n
	}
	return 0
}

func cgroupStatValue(path, key string) uint64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[0] == key {
			n, _ := strconv.ParseUint(fields[1], 10, 64)
			return n
		}
	}
	return 0
}

func minUint64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func parseDiskStats(path string) diskTotals {
	f, err := os.Open(path)
	if err != nil {
		return diskTotals{}
	}
	defer f.Close()
	var out diskTotals
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 14 {
			continue
		}
		name := fields[2]
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") {
			continue
		}
		// Skip partitions when the whole-disk entry is also present is hard to
		// know portably; count only common whole-disk names.
		whole := strings.HasPrefix(name, "sd") && len(name) == 3 || strings.HasPrefix(name, "vd") && len(name) == 3 || strings.HasPrefix(name, "xvd") && len(name) == 4 || strings.HasPrefix(name, "nvme") && strings.Contains(name, "n") && !strings.Contains(name, "p") || strings.HasPrefix(name, "mmcblk") && !strings.Contains(name, "p")
		if !whole {
			continue
		}
		readSectors, _ := strconv.ParseUint(fields[5], 10, 64)
		writeSectors, _ := strconv.ParseUint(fields[9], 10, 64)
		out.read += readSectors * 512
		out.write += writeSectors * 512
	}
	return out
}

func parseBootTime(path string) int64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[0] == "btime" {
			n, _ := strconv.ParseInt(fields[1], 10, 64)
			return n
		}
	}
	return 0
}
