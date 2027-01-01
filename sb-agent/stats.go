package main

// 流量统计采样：读 clash_api 聚合累计（含端口属主 fail-closed 判定）。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- 流量统计采样（等价 stats-sampler.py，状态格式不变）----------

type connState struct {
	Tag  string `json:"tag"`
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
}

type protoState struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type statsState struct {
	Since      string                 `json:"since"`
	OffsetUp   int64                  `json:"offset_up"`
	OffsetDown int64                  `json:"offset_down"`
	LastUp     int64                  `json:"last_up"`
	LastDown   int64                  `json:"last_down"`
	Proto      map[string]*protoState `json:"proto"`
	Conns      map[string]*connState  `json:"conns"`
}

func newStatsState() *statsState {
	return &statsState{
		Since: time.Now().Format("2006-01-02 15:04:05"),
		Proto: map[string]*protoState{},
		Conns: map[string]*connState{},
	}
}

func statsStatePath() string { return filepath.Join(cfg.configDir, ".stats-state.json") }

// loadStatsStateEx 返回状态与 dirty（文件缺失/损坏/被清洗过，
// 调用方应落盘一次，即使本轮采样数值无变化）。
// 损坏文件不静默清零：先改名备份为 .stats-state.json.corrupt
// （已有备份则加时间戳，不覆盖旧备份）并记日志，再从零累计。
func loadStatsStateEx() (*statsState, bool) {
	data, err := os.ReadFile(statsStatePath())
	if err != nil {
		return newStatsState(), true
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return newStatsState(), true
	}
	st := newStatsState()
	if err := json.Unmarshal(data, st); err != nil {
		backup := statsStatePath() + ".corrupt"
		if _, err := os.Stat(backup); err == nil {
			backup += "-" + time.Now().Format("20060102150405")
		}
		if rerr := os.Rename(statsStatePath(), backup); rerr != nil {
			log.Printf("流量统计状态损坏（%v）且备份失败（%v），将从零累计", err, rerr)
		} else {
			log.Printf("流量统计状态损坏（%v），已备份到 %s 并从零累计", err, backup)
		}
		return newStatsState(), true
	}
	dirty := false
	if st.Proto == nil {
		st.Proto = map[string]*protoState{}
		dirty = true
	}
	if st.Conns == nil {
		st.Conns = map[string]*connState{}
		dirty = true
	}
	// null 值防御：{"proto":{"x":null}} 之类不能让采样/展示 panic
	for k, v := range st.Proto {
		if v == nil {
			st.Proto[k] = &protoState{}
			dirty = true
		} else if v.Up < 0 || v.Down < 0 {
			v.Up, v.Down = max(0, v.Up), max(0, v.Down)
			dirty = true
		}
	}
	for k, v := range st.Conns {
		if v == nil {
			st.Conns[k] = &connState{}
			dirty = true
		} else if v.Up < 0 || v.Down < 0 {
			v.Up, v.Down = max(0, v.Up), max(0, v.Down)
			dirty = true
		}
	}
	if st.LastUp < 0 || st.LastDown < 0 {
		st.LastUp, st.LastDown = max(0, st.LastUp), max(0, st.LastDown)
		dirty = true
	}
	// Offset 允许为负（reset 时记 -当前总量），不钳制
	if st.Since == "" {
		st.Since = time.Now().Format("2006-01-02 15:04:05")
		dirty = true
	}
	return st, dirty
}

func saveStatsState(st *statsState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(statsStatePath(), data, 0o600)
}

// writeFileAtomic tmp+chmod+rename（chmod 不能省：tmp 预存时 WriteFile 不改权限）
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	return writeFileAtomicSys(path, data, perm)
}

type clashConnections struct {
	UploadTotal   int64 `json:"uploadTotal"`
	DownloadTotal int64 `json:"downloadTotal"`
	Connections   []struct {
		ID       string `json:"id"`
		Upload   int64  `json:"upload"`
		Download int64  `json:"download"`
		Metadata struct {
			Type string `json:"type"`
		} `json:"metadata"`
	} `json:"connections"`
}

// statsResponseLimit clash_api 响应上限：连接再多也远小于此，
// 防 127.0.0.1:19090 被其他进程抢占后用超大响应打爆守护内存。
const statsResponseLimit = 8 << 20

// ---------- 本机端口属主精确判定（metrics/统计，fail-closed）----------
//
// 18083（cloudflared metrics）与 19090（sing-box clash_api）都是
// 回环口，但本机任意进程都能抢先绑定冒充：metrics 冒充可喂假临时
// 域名把订阅/ws 链接指向攻击者，统计冒充可骗走 Bearer secret。
// 发请求前核对监听属主：/proc/net/tcp{,6} 找该端口全部 LISTEN
// socket（inode+uid），再扫 /proc/*/fd 找属主进程，要求每个监听
// socket 的 uid=0 且属主 exe basename 与期望精确相等
// （cloudflared / sing-box，不做子串匹配，sing-box-evil 不算）。
// fail-closed：无监听、/proc 不可读、有监听但属主进程找不到/
// exe 读不到/uid 非 0/名称不符，一律报错——统计不发 secret、
// metrics 不采信域名。正常部署 sing-box/cloudflared 均以 root
// 运行且二进制名固定，不受影响；服务没起时本来也连不上，报错
// 只是把 connection refused 换成属主不明，周期重试照常。
// 残余 TOCTOU：核对与发请求之间属主退出、冒充者抢绑的窗口
// 极小（需 root 服务恰好重启且冒充者已在抢绑），无法用普通
// HTTP 客户端消除，靠响应限长/结构校验与域名形态校验兜底。

type listenSocket struct {
	inode string
	uid   int
}

// parseListenSockets 解析 /proc/net/tcp{,6} 内容，取指定端口的
// LISTEN（state 0A）socket。字段：sl local rem st tx:rx tr:tm
// retrnsmt uid timeout inode ...
func parseListenSockets(data []byte, port int) []listenSocket {
	var out []listenSocket
	for _, line := range strings.Split(string(data), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[3] != "0A" { // 0A = LISTEN
			continue
		}
		local := fields[1]
		colon := strings.LastIndex(local, ":")
		if colon < 0 {
			continue
		}
		p, err := strconv.ParseInt(local[colon+1:], 16, 32)
		if err != nil || int(p) != port {
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		if err != nil {
			uid = -1 // uid 解析不了按非 0 处理，fail-closed
		}
		out = append(out, listenSocket{inode: fields[9], uid: uid})
	}
	return out
}

// exactExeName exe 路径 basename 与期望精确相等。运行中二进制被
// 原子替换后 exe 带 " (deleted)" 后缀，剥掉再比（名称仍须精确）。
func exactExeName(exe, want string) bool {
	exe = strings.TrimSuffix(exe, " (deleted)")
	return filepath.Base(exe) == want
}

// procEffectiveUID 读 /proc/<pid>/status 的 Uid 有效 uid（第二列）。
func procEffectiveUID(pid string) (int, error) {
	data, err := os.ReadFile(filepath.Join("/proc", pid, "status"))
	if err != nil {
		return -1, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(v)
			if len(fields) >= 2 {
				return strconv.Atoi(fields[1])
			}
		}
	}
	return -1, fmt.Errorf("/proc/%s/status 无 Uid 行", pid)
}

// checkPortOwner 核对 port 全部监听属主是否为 uid=0 的 wantBase。
// 返回 (是否有监听, 错误)：无监听时 listener=false 且 err 非空
// （fail-closed 的一部分）；调用方做纯警告预检时可据 listener
// 区分"服务还没起"与"被冒充"。
func checkPortOwner(port int, wantBase string) (bool, error) {
	var socks []listenSocket
	readAny := false
	for _, procNet := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(procNet)
		if err != nil {
			continue
		}
		readAny = true
		socks = append(socks, parseListenSockets(data, port)...)
	}
	if !readAny {
		return false, fmt.Errorf("127.0.0.1:%d 属主不明（/proc/net/tcp 不可读），拒绝信任该端口", port)
	}
	if len(socks) == 0 {
		return false, fmt.Errorf("127.0.0.1:%d 无监听（%s 未运行或端口被占后已退出），拒绝信任该端口", port, wantBase)
	}
	want := map[string]bool{}
	for _, sock := range socks {
		if sock.uid != 0 {
			return true, fmt.Errorf("127.0.0.1:%d 监听 socket uid=%d 而非 0，拒绝信任该端口（可能被其他进程抢占）", port, sock.uid)
		}
		want[sock.inode] = true
	}
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return true, fmt.Errorf("127.0.0.1:%d 属主不明（/proc 不可读：%v），拒绝信任该端口", port, err)
	}
	matched := map[string]bool{}
	for _, proc := range procs {
		if len(matched) == len(want) {
			break
		}
		if !proc.IsDir() || !isAllDigits(proc.Name()) {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", proc.Name(), "fd"))
		if err != nil {
			continue // 看不到的进程若是属主，最终 unmatched 判定 fail-closed
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join("/proc", proc.Name(), "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if !want[inode] || matched[inode] {
				continue
			}
			exe, err := os.Readlink(filepath.Join("/proc", proc.Name(), "exe"))
			if err != nil {
				return true, fmt.Errorf("127.0.0.1:%d 属主进程 %s 的 exe 不可读，拒绝信任该端口", port, proc.Name())
			}
			if !exactExeName(exe, wantBase) {
				return true, fmt.Errorf("127.0.0.1:%d 监听进程是 %s 而非 %s，拒绝信任该端口（端口可能被其他进程抢占）", port, filepath.Base(strings.TrimSuffix(exe, " (deleted)")), wantBase)
			}
			if euid, err := procEffectiveUID(proc.Name()); err != nil || euid != 0 {
				return true, fmt.Errorf("127.0.0.1:%d 属主进程 %s 有效 uid 非 0（%d, %v），拒绝信任该端口", port, proc.Name(), euid, err)
			}
			matched[inode] = true
		}
	}
	if len(matched) != len(want) {
		return true, fmt.Errorf("127.0.0.1:%d 有监听但属主进程不可见（%d/%d 个 socket 找到属主），拒绝信任该端口", port, len(matched), len(want))
	}
	return true, nil
}

// verifyStatsPortOwner / verifyMetricsPortOwner 变量形式便于测试替身。
var verifyStatsPortOwner = func(port int) error {
	_, err := checkPortOwner(port, "sing-box")
	return err
}

var verifyMetricsPortOwner = func(port int) error {
	_, err := checkPortOwner(port, "cloudflared")
	return err
}

// logPortOwnerReject metrics 属主拒绝日志限频：watcher 每 10 秒
// 查一次，冒充/服务未起时不刷屏，同一端口 5 分钟最多一行。
var (
	ownerRejectMu   sync.Mutex
	ownerRejectLast = map[int]time.Time{}
)

func logPortOwnerReject(port int, err error) {
	ownerRejectMu.Lock()
	defer ownerRejectMu.Unlock()
	if time.Since(ownerRejectLast[port]) < 5*time.Minute {
		return
	}
	ownerRejectLast[port] = time.Now()
	log.Printf("临时域名未采信：%v", err)
}

func fetchConnections(port int, secret string) (*clashConnections, error) {
	if err := verifyStatsPortOwner(port); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d/connections", port), nil)
	if err != nil {
		return nil, err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := localHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clash_api status %d", resp.StatusCode)
	}
	var data clashConnections
	dec := json.NewDecoder(io.LimitReader(resp.Body, statsResponseLimit))
	if err := dec.Decode(&data); err != nil {
		return nil, fmt.Errorf("clash_api 响应解析失败（限长 %d 字节）：%w", statsResponseLimit, err)
	}
	if err := validateConnections(&data); err != nil {
		return nil, err
	}
	return &data, nil
}

// validateConnections 响应结构校验：冒充/损坏响应不进统计聚合。
func validateConnections(data *clashConnections) error {
	if data.UploadTotal < 0 || data.DownloadTotal < 0 {
		return fmt.Errorf("clash_api 总量为负（up=%d down=%d），拒绝采样", data.UploadTotal, data.DownloadTotal)
	}
	if len(data.Connections) > 100000 {
		return fmt.Errorf("clash_api 连接数异常（%d），拒绝采样", len(data.Connections))
	}
	for _, conn := range data.Connections {
		if conn.Upload < 0 || conn.Download < 0 {
			return fmt.Errorf("clash_api 连接流量为负（id=%q），拒绝采样", conn.ID)
		}
		if len(conn.ID) > 128 || len(conn.Metadata.Type) > 256 {
			return fmt.Errorf("clash_api 连接字段超长，拒绝采样")
		}
	}
	return nil
}

// connTag 取 metadata.type 的入站 tag（最后一段）；剥掉空白后缀，
// 防旧状态里 "tag\tup\tdown" 形态的键污染按协议统计。
func connTag(typ string) string {
	if i := strings.LastIndex(typ, "/"); i >= 0 {
		typ = typ[i+1:]
	}
	if fields := strings.Fields(typ); len(fields) > 0 {
		return fields[0]
	}
	return "unknown"
}

// normalizeProtoKey 修复旧状态键 "tag\tup\tdown"（值为空时取键内数字）
func normalizeProtoKey(key string, up, down int64) (string, int64, int64) {
	fields := strings.Fields(key)
	if len(fields) == 0 {
		return "unknown", up, down
	}
	if len(fields) >= 3 && up == 0 && down == 0 {
		var ku, kd int64
		if _, err := fmt.Sscan(fields[1], &ku); err == nil {
			if _, err := fmt.Sscan(fields[2], &kd); err == nil {
				up, down = ku, kd
			}
		}
	}
	return fields[0], up, down
}

func sampleStats(st *statsState, data *clashConnections) {
	curUp, curDown := data.UploadTotal, data.DownloadTotal
	// 任一总量回落 = sing-box 重启过，把上次总量并入 offset 跨重启累计
	if curUp < st.LastUp || curDown < st.LastDown {
		st.OffsetUp += st.LastUp
		st.OffsetDown += st.LastDown
	}
	st.LastUp, st.LastDown = curUp, curDown
	newConns := map[string]*connState{}
	for _, conn := range data.Connections {
		tag := connTag(conn.Metadata.Type)
		var dUp, dDown int64
		if prev, ok := st.Conns[conn.ID]; ok && prev != nil {
			dUp = max(0, conn.Upload-prev.Up)
			dDown = max(0, conn.Download-prev.Down)
		} else {
			dUp, dDown = conn.Upload, conn.Download
		}
		proto := st.Proto[tag]
		if proto == nil {
			proto = &protoState{}
			st.Proto[tag] = proto
		}
		proto.Up += dUp
		proto.Down += dDown
		newConns[conn.ID] = &connState{Tag: tag, Up: conn.Upload, Down: conn.Download}
	}
	st.Conns = newConns
}

func statsSampleOnce() error {
	data, err := fetchConnections(cfg.statsPort, readStateFile(".stats-secret"))
	if err != nil {
		return err
	}
	// 锁只包 load-改-save：与 --once/--reset 子进程互斥，防互相覆盖累计
	lock, err := acquireStateLock(cfg.configDir)
	if err != nil {
		return fmt.Errorf("统计状态锁：%w", err)
	}
	defer unlockFlock(lock)
	st, dirty := loadStatsStateEx()
	before, _ := json.Marshal(st)
	sampleStats(st, data)
	after, afterErr := json.Marshal(st)
	if !dirty && bytes.Equal(before, after) {
		return nil // 无变化跳过落盘（空闲时每 5 秒不再写盘）
	}
	if afterErr != nil {
		return afterErr
	}
	// 复用 after 落盘，省 saveStatsState 再 Marshal 一遍（同字节、
	// 同 0600 原子写，零语义变化）
	return writeFileAtomic(statsStatePath(), after, 0o600)
}

func statsReset() error {
	st := newStatsState()
	if data, err := fetchConnections(cfg.statsPort, readStateFile(".stats-secret")); err == nil {
		st.OffsetUp = -data.UploadTotal
		st.OffsetDown = -data.DownloadTotal
		st.LastUp = data.UploadTotal
		st.LastDown = data.DownloadTotal
		for _, conn := range data.Connections {
			st.Conns[conn.ID] = &connState{
				Tag: connTag(conn.Metadata.Type), Up: conn.Upload, Down: conn.Download,
			}
		}
	}
	lock, err := acquireStateLock(cfg.configDir)
	if err != nil {
		return fmt.Errorf("统计状态锁：%w", err)
	}
	defer unlockFlock(lock)
	return saveStatsState(st)
}
