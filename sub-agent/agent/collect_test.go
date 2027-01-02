package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollectorParsers(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "proc/stat", "cpu  100 0 100 800 0 0 0 0 0 0\n")
	writeFixture(t, root, "proc/meminfo", "MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 100 kB\nSwapFree: 40 kB\n")
	writeFixture(t, root, "proc/loadavg", "1.00 0.50 0.25 1/100 123\n")
	writeFixture(t, root, "proc/net/dev", "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n")
	writeFixture(t, root, "proc/net/tcp", "header\none\ntwo\n")
	writeFixture(t, root, "proc/net/tcp6", "header\none\n")
	writeFixture(t, root, "proc/net/udp", "header\n")
	writeFixture(t, root, "proc/net/udp6", "header\none\ntwo\nthree\n")
	writeFixture(t, root, "proc/uptime", "123.45 100.00\n")
	writeFixture(t, root, "proc/1/status", "Name: init\n")
	writeFixture(t, root, "proc/2/status", "Name: worker\n")
	writeFixture(t, root, "sys/fs/cgroup/memory.max", "524288\n")
	writeFixture(t, root, "sys/fs/cgroup/memory.current", "262144\n")
	writeFixture(t, root, "sys/fs/cgroup/memory.stat", "anon 100000\ninactive_file 65536\n")

	col := newCollector(root)
	first := col.sample(time.Unix(100, 0))
	if first.MemoryTotal != 524288 || first.MemoryUsed != 196608 {
		t.Fatalf("cgroup memory = %d/%d", first.MemoryUsed, first.MemoryTotal)
	}
	if first.TCP4 != 2 || first.TCP6 != 1 || first.UDP4 != 0 || first.UDP6 != 3 {
		t.Fatalf("connections = %d %d %d %d", first.TCP4, first.TCP6, first.UDP4, first.UDP6)
	}
	if first.Processes != 2 || first.UptimeSeconds != 123 {
		t.Fatalf("processes/uptime = %d/%d", first.Processes, first.UptimeSeconds)
	}

	writeFixture(t, root, "proc/stat", "cpu  200 0 200 1600 0 0 0 0 0 0\n")
	writeFixture(t, root, "proc/net/dev", "header\nheader\n eth0: 4000 1 0 0 0 0 0 0 8000 1 0 0 0 0 0 0\n")
	second := col.sample(time.Unix(103, 0))
	if second.CPUPercent != 20 {
		t.Fatalf("cpu = %v", second.CPUPercent)
	}
	if second.NetRXRate != 1000 || second.NetTXRate != 2000 {
		t.Fatalf("rates = %v/%v", second.NetRXRate, second.NetTXRate)
	}
}

func TestIntervalAndBackoff(t *testing.T) {
	if clampInterval(1) != 3 || clampInterval(30) != 30 || clampInterval(999) != 300 {
		t.Fatal("interval clamp failed")
	}
	if backoff(1) < 3*time.Second || backoff(20) > 301*time.Second {
		t.Fatal("backoff bounds failed")
	}
}
