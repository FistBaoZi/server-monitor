package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type Usage struct {
	Used  int64 `json:"used"`
	Total int64 `json:"total"`
}

type Disk struct {
	Mount string `json:"mount"`
	Usage
}

type NetworkRate struct {
	Upload   float64 `json:"upload"`
	Download float64 `json:"download"`
}

type Metrics struct {
	Host    string       `json:"host"`
	Time    string       `json:"time"`
	CPU     float64      `json:"cpu"`
	Memory  Usage        `json:"memory"`
	Disks   []Disk       `json:"disks"`
	Network *NetworkRate `json:"network"`
}

type HistorySection struct {
	Key    string   `json:"key"`
	Lines  []string `json:"lines"`
	Notice string   `json:"notice"`
}

type BootHistory struct {
	Host       string           `json:"host"`
	BootTime   string           `json:"bootTime"`
	ServerTime string           `json:"serverTime"`
	Timezone   string           `json:"timezone"`
	AutoBlock  bool             `json:"autoBlock"`
	Sections   []HistorySection `json:"sections"`
}

type LoginAttempt struct {
	Time   string `json:"time"`
	User   string `json:"user"`
	Source string `json:"source"`
	Method string `json:"method"`
	Result string `json:"result"`
}

type BruteForceSource struct {
	Source          string   `json:"source"`
	Failures        int      `json:"failures"`
	Peak            int      `json:"peak"`
	Successes       int      `json:"successes"`
	RecentFailures  int      `json:"recentFailures"`
	RecentSuccesses int      `json:"recentSuccesses"`
	Users           []string `json:"users"`
	LastTime        string   `json:"lastTime"`
	AutoEligible    bool     `json:"autoEligible"`
}

type LoginHistory struct {
	Host               string             `json:"host"`
	Timezone           string             `json:"timezone"`
	Source             string             `json:"source"`
	Notice             string             `json:"notice"`
	Attempts           []LoginAttempt     `json:"attempts"`
	Suspects           []BruteForceSource `json:"suspects"`
	AutoBlock          bool               `json:"autoBlock"`
	AutoBlockCheckedAt string             `json:"autoBlockCheckedAt"`
	AutoBlockMessage   string             `json:"autoBlockMessage"`
	AutoBlockError     string             `json:"autoBlockError"`
}

const maxCommandOutput = 2 << 20

type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		remaining := max(0, b.limit-b.Len())
		if remaining > 0 {
			_, _ = b.Buffer.Write(p[:remaining])
		}
		return remaining, errors.New("命令输出超出安全限制")
	}
	return b.Buffer.Write(p)
}

func runOutput(parent context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_COLORS=0")
	out := &limitedBuffer{limit: maxCommandOutput}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return cleanOutput(out.String()), errors.New("命令执行超时")
	}
	return cleanOutput(out.String()), err
}

func cleanOutput(value string) string {
	value = strings.ToValidUTF8(value, "�")
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\x00", "")
	return strings.TrimSpace(value)
}

func sampleMetrics(parent context.Context) (Metrics, error) {
	firstCPU, err := readCPUStat()
	if err != nil {
		return Metrics{}, errors.New("无法读取 /proc/stat，请在 Linux 服务器上运行此应用")
	}
	beforeNet := readNetCounters()
	select {
	case <-parent.Done():
		return Metrics{}, parent.Err()
	case <-time.After(700 * time.Millisecond):
	}
	secondCPU, err := readCPUStat()
	if err != nil {
		return Metrics{}, errors.New("无法读取 Linux CPU 状态")
	}
	usage, ok := cpuPercent(firstCPU, secondCPU)
	if !ok {
		return Metrics{}, errors.New("无法计算 CPU 使用率")
	}
	memory, ok := memoryUsage()
	if !ok {
		return Metrics{}, errors.New("无法读取 /proc/meminfo")
	}
	afterNet := readNetCounters()
	disks := diskUsage(parent)
	return Metrics{Host: hostname(), Time: time.Now().In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05"), CPU: usage, Memory: memory, Disks: disks, Network: networkRate(beforeNet, afterNet, 0.7)}, nil
}

func readCPUStat() ([]uint64, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil, err
	}
	line, _, ok := strings.Cut(string(data), "\n")
	fields := strings.Fields(line)
	if !ok || len(fields) < 5 || fields[0] != "cpu" {
		return nil, errors.New("bad cpu stat")
	}
	values := make([]uint64, 0, len(fields)-1)
	for _, field := range fields[1:] {
		n, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return nil, err
		}
		values = append(values, n)
	}
	return values, nil
}

func cpuPercent(before, after []uint64) (float64, bool) {
	if len(before) < 5 || len(before) != len(after) {
		return 0, false
	}
	var total, idle uint64
	for i := 0; i < min(8, len(before)); i++ {
		if after[i] < before[i] {
			if i == 4 {
				continue
			}
			return 0, false
		}
		delta := after[i] - before[i]
		total += delta
		if i == 3 || i == 4 {
			idle += delta
		}
	}
	if total == 0 || idle > total {
		return 0, false
	}
	return float64(total-idle) * 100 / float64(total), true
}

func memoryUsage() (Usage, bool) {
	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return Usage{}, false
	}
	defer file.Close()
	var total, available int64
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || n < 0 || n > math.MaxInt64/1024 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = n * 1024
		case "MemAvailable:":
			available = n * 1024
		}
	}
	if total <= 0 || available > total || scanner.Err() != nil {
		return Usage{}, false
	}
	return Usage{Used: total - available, Total: total}, true
}

type netCount struct{ rx, tx uint64 }

func readNetCounters() map[string]netCount {
	result := map[string]netCount{}
	file, err := os.Open("/proc/net/dev")
	if err != nil {
		return result
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		device, values, ok := strings.Cut(scanner.Text(), ":")
		if !ok {
			continue
		}
		device = strings.TrimSpace(device)
		fields := strings.Fields(values)
		if device == "lo" || len(fields) < 9 {
			continue
		}
		rx, errRX := strconv.ParseUint(fields[0], 10, 64)
		tx, errTX := strconv.ParseUint(fields[8], 10, 64)
		if errRX == nil && errTX == nil {
			result[device] = netCount{rx, tx}
		}
	}
	return result
}

func networkRate(before, after map[string]netCount, seconds float64) *NetworkRate {
	if seconds <= 0 {
		return nil
	}
	result := &NetworkRate{}
	found := false
	for name, later := range after {
		earlier, ok := before[name]
		if !ok || later.rx < earlier.rx || later.tx < earlier.tx {
			continue
		}
		result.Download += float64(later.rx-earlier.rx) / seconds
		result.Upload += float64(later.tx-earlier.tx) / seconds
		found = true
	}
	if !found {
		return nil
	}
	return result
}

func diskUsage(parent context.Context) []Disk {
	output, err := runOutput(parent, 8*time.Second, "df", "-Pk", "-l")
	if err != nil && output == "" {
		return []Disk{}
	}
	result := []Disk{}
	seen := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[0] == "Filesystem" {
			continue
		}
		total, errTotal := strconv.ParseInt(fields[1], 10, 64)
		used, errUsed := strconv.ParseInt(fields[2], 10, 64)
		mount := fields[len(fields)-1]
		device := strings.ToLower(fields[0])
		if mount != "/" && (device == "tmpfs" || device == "devtmpfs" || device == "shm" || strings.HasPrefix(device, "/dev/loop")) {
			continue
		}
		if errTotal != nil || errUsed != nil || total <= 0 || used < 0 || used > total || seen[mount] {
			continue
		}
		result = append(result, Disk{Mount: mount, Usage: Usage{Used: used * 1024, Total: total * 1024}})
		seen[mount] = true
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Mount < result[j].Mount })
	return result
}

func collectBootHistory(parent context.Context) BootHistory {
	now := time.Now()
	zone := serverTimezone()
	h := BootHistory{Host: hostname(), ServerTime: now.In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05"), Timezone: zone, Sections: []HistorySection{}}
	if output, err := runOutput(parent, 5*time.Second, "uptime", "-s"); err == nil {
		if stamp, parseErr := time.ParseInLocation("2006-01-02 15:04:05", strings.TrimSpace(output), time.Local); parseErr == nil {
			h.BootTime = stamp.In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05")
		} else {
			h.BootTime = strings.TrimSpace(output)
		}
	}
	events, eventErr := runOutput(parent, 6*time.Second, "last", "-x", "--time-format", "iso", "-n", "20", "reboot", "shutdown")
	var eventLines []string
	for _, line := range strings.Split(events, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "reboot ") || strings.HasPrefix(trimmed, "shutdown ") {
			eventLines = append(eventLines, convertLineTime(trimmed))
		}
	}
	addSection(&h, "events", "开关机记录未能读取，请检查 last 命令和 /var/log/wtmp。", eventLines, eventErr)

	boots, bootsErr := runOutput(parent, 10*time.Second, "journalctl", "--system", "--no-pager", "--utc", "--list-boots")
	var bootLines []string
	if bootsErr == nil {
		bootLines = tailLines(boots, 12)
	}
	for i := range bootLines {
		bootLines[i] = convertUTCBootLine(bootLines[i])
	}
	addSection(&h, "boots", "无法读取 systemd 启动范围，请检查 journalctl 和日志读取权限。", bootLines, bootsErr)

	previous, previousErr := runOutput(parent, 10*time.Second, "journalctl", "--system", "--no-pager", "--utc", "-b", "-1", "-n", "100", "-o", "short-iso")
	var previousLines []string
	if previousErr == nil {
		previousLines = convertLines(previous)
	}
	addSection(&h, "previous", "无法读取上次启动日志，可能未启用持久化或日志已清理。", previousLines, previousErr)

	kernel, kernelErr := runOutput(parent, 12*time.Second, "journalctl", "--system", "--no-pager", "--utc", "-k", "-b", "-1", "-n", "5000", "-o", "short-iso")
	var kernelLines []string
	if kernelErr == nil {
		for _, line := range strings.Split(kernel, "\n") {
			if kernelClue.MatchString(line) {
				kernelLines = append(kernelLines, convertLineTime(line))
			}
		}
	}
	if len(kernelLines) > 50 {
		kernelLines = kernelLines[len(kernelLines)-50:]
	}
	addSection(&h, "kernel", "未读取到上次启动内核日志。", kernelLines, kernelErr)

	apt, aptErr := runOutput(parent, 5*time.Second, "apt-config", "dump")
	var aptLines []string
	if aptErr == nil {
		for _, line := range strings.Split(apt, "\n") {
			if strings.Contains(strings.ToLower(line), "unattended-upgrade::automatic-reboot") {
				aptLines = append(aptLines, line)
			}
		}
	}
	addSection(&h, "automatic", "未读取到 APT 自动重启配置。", aptLines, aptErr)

	upgrades := readTailFile("/var/log/unattended-upgrades/unattended-upgrades.log", 2000)
	var upgradeLines []string
	for _, line := range strings.Split(upgrades, "\n") {
		if strings.Contains(strings.ToLower(line), "reboot") || strings.Contains(strings.ToLower(line), "restart") {
			upgradeLines = append(upgradeLines, convertLineTime(line))
		}
	}
	if len(upgradeLines) > 30 {
		upgradeLines = upgradeLines[len(upgradeLines)-30:]
	}
	addSection(&h, "upgrades", "未找到可读的无人值守更新日志。", upgradeLines, nil)
	return h
}

var kernelClue = regexp.MustCompile(`(?i)out of memory|oom|killed process|panic|watchdog|segfault|thermal|hardware error`)

func addSection(h *BootHistory, key, notice string, lines []string, err error) {
	section := HistorySection{Key: key, Lines: lines}
	if len(lines) == 0 {
		if err != nil {
			section.Notice = notice
		} else {
			section.Notice = "最近可读取的记录中没有相关条目。"
		}
	}
	h.Sections = append(h.Sections, section)
}

func tailLines(value string, limit int) []string {
	lines := strings.Split(strings.TrimSpace(value), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return []string{}
	}
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	for i := range lines {
		lines[i] = convertLineTime(lines[i])
	}
	return lines
}

func convertLines(value string) []string {
	if strings.TrimSpace(value) == "" {
		return []string{}
	}
	lines := strings.Split(strings.TrimSpace(value), "\n")
	for i := range lines {
		lines[i] = convertLineTime(lines[i])
	}
	return lines
}

var (
	utcBootTime = regexp.MustCompile(`\b\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\b`)
	isoLogTime  = regexp.MustCompile(`\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)\b`)
)

func convertLineTime(value string) string {
	return isoLogTime.ReplaceAllStringFunc(value, func(raw string) string {
		stamp, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			stamp, err = time.Parse("2006-01-02T15:04:05.999999999-0700", raw)
		}
		if err != nil {
			return raw
		}
		return stamp.In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05")
	})
}

func convertUTCBootLine(value string) string {
	return utcBootTime.ReplaceAllStringFunc(value, func(raw string) string {
		stamp, err := time.ParseInLocation("2006-01-02 15:04:05", raw, time.UTC)
		if err != nil {
			return raw
		}
		return stamp.In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05")
	})
}

func serverTimezone() string {
	if data, err := os.ReadFile("/etc/timezone"); err == nil {
		if value := strings.TrimSpace(string(data)); value != "" {
			return value
		}
	}
	return time.Local.String()
}

func hostname() string {
	value, err := os.Hostname()
	if err != nil || value == "" {
		return "Linux 服务器"
	}
	return value
}

func collectLoginHistory(parent context.Context) LoginHistory {
	history := LoginHistory{Host: hostname(), Timezone: serverTimezone(), Attempts: []LoginAttempt{}, Suspects: []BruteForceSource{}}
	var allAttempts []LoginAttempt
	readAt := time.Now()
	output, err := runOutput(parent, 12*time.Second, "journalctl", "--system", "--no-pager", "--utc", "-o", "short-iso-precise", "-n", "1200", "-t", "sshd", "-t", "sshd-session", "-t", "sshd-auth")
	if err == nil {
		allAttempts = parseLoginAttempts(output, readAt, 1200)
		if len(allAttempts) > 0 {
			history.Attempts = append(history.Attempts, allAttempts[:min(200, len(allAttempts))]...)
			history.Source = "systemd journal"
		}
	}
	if len(history.Attempts) == 0 {
		if authLog := readTailFile("/var/log/auth.log", 3000); authLog != "" {
			allAttempts = parseLoginAttempts(authLog, readAt, 3000)
			if len(allAttempts) > 0 {
				history.Attempts = append(history.Attempts, allAttempts[:min(200, len(allAttempts))]...)
				history.Source = "/var/log/auth.log"
				history.Notice = "systemd journal 没有可识别记录，已改查 /var/log/auth.log。"
			}
		}
	}
	if history.Source == "" {
		if err != nil {
			history.Notice = "无法读取 SSH 系统日志，请检查 journalctl、日志保留和当前账号权限。"
		} else {
			history.Notice = "在可读取的近期日志中没有找到 SSH 登录尝试。"
		}
	}
	history.Suspects = detectBruteForce(allAttempts, time.Now())
	return history
}

var (
	sshLogLine = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)|[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d)\s+(?:[^\s:]+\s+)?sshd(?:-session|-auth)?(?:\[(\d+)\])?:\s+(.+)$`)
	sshAuth    = regexp.MustCompile(`^(Accepted|Failed) ([a-z0-9/-]+) for (invalid user )?(.*?) from (\S+) port \d+(?: |$)`)
	sshInvalid = regexp.MustCompile(`^Invalid user (.*?) from (\S+) port \d+(?: |$)`)
	sshPAM     = regexp.MustCompile(`^(?:error: )?PAM: Authentication (?:failure|error) for (illegal user |invalid user )?(\S+) from (\S+)`)
)

func parseLoginAttempts(text string, now time.Time, limit int) []LoginAttempt {
	type timed struct {
		row LoginAttempt
		at  time.Time
	}
	var parsed []timed
	pending := map[string]int{}
	for _, line := range strings.Split(text, "\n") {
		if len(line) > 8192 {
			continue
		}
		match := sshLogLine.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			continue
		}
		row := LoginAttempt{Time: match[1]}
		message := match[3]
		if m := sshAuth.FindStringSubmatch(message); m != nil {
			row.Result, row.Method, row.User, row.Source = strings.ToLower(m[1]), m[2], m[4], m[5]
			if m[3] != "" {
				row.Result = "invalid"
			}
		} else if m := sshInvalid.FindStringSubmatch(message); m != nil {
			row.Result, row.User, row.Source = "invalid", m[1], m[2]
		} else if m := sshPAM.FindStringSubmatch(message); m != nil {
			row.Result, row.Method, row.User, row.Source = "failed", "pam", m[2], m[3]
			if m[1] != "" {
				row.Result = "invalid"
			}
		} else {
			continue
		}
		ip, err := netipParse(row.Source)
		if err != nil || len(row.User) > 256 || strings.IndexFunc(row.User, func(char rune) bool { return !unicode.IsPrint(char) }) >= 0 {
			continue
		}
		row.Source = ip
		stamp, ok := parseLogTime(row.Time, now)
		if !ok {
			continue
		}
		row.Time = stamp.In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05")
		pid := match[2]
		if prior, ok := pending[pid]; pid != "" && ok {
			previous := &parsed[prior].row
			if row.Result != "accepted" && previous.Source == row.Source && previous.Method != row.Method &&
				(previous.User == "" || row.User == "" || previous.User == row.User) {
				if row.User == "" {
					row.User = previous.User
				}
				if previous.Result == "invalid" {
					row.Result = "invalid"
				}
				previous.Result = ""
			}
			delete(pending, pid)
		}
		if pid != "" && (row.Method == "" || row.Method == "pam") {
			pending[pid] = len(parsed)
		}
		parsed = append(parsed, timed{row: row, at: stamp})
	}
	parsed = slices.DeleteFunc(parsed, func(item timed) bool { return item.row.Result == "" })
	sort.SliceStable(parsed, func(i, j int) bool { return parsed[i].at.After(parsed[j].at) })
	if limit <= 0 {
		return []LoginAttempt{}
	}
	if len(parsed) > limit {
		parsed = parsed[:limit]
	}
	rows := make([]LoginAttempt, len(parsed))
	for i := range parsed {
		rows[i] = parsed[i].row
	}
	return rows
}

func netipParse(value string) (string, error) {
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return "", errors.New("invalid address")
	}
	return addr.Unmap().String(), nil
}

func parseLogTime(value string, now time.Time) (time.Time, bool) {
	if stamp, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return stamp, true
	}
	if stamp, err := time.Parse("2006-01-02T15:04:05.999999999-0700", value); err == nil {
		return stamp, true
	}
	if stamp, err := time.ParseInLocation("2006-01-02 15:04:05", value, time.FixedZone("UTC+8", 8*3600)); err == nil {
		return stamp, true
	}
	for _, year := range []int{now.Year(), now.Year() - 1} {
		stamp, err := time.ParseInLocation("2006 Jan _2 15:04:05", fmt.Sprintf("%d %s", year, value), time.Local)
		if err == nil && !stamp.After(now.Add(time.Minute)) {
			return stamp, true
		}
	}
	return time.Time{}, false
}

const sshFailureThreshold = 3

func detectBruteForce(attempts []LoginAttempt, now time.Time) []BruteForceSource {
	type record struct {
		row LoginAttempt
		at  time.Time
	}
	groups := map[string][]record{}
	users := map[string]map[string]bool{}
	successes := map[string]int{}
	recentSuccesses := map[string]int{}
	for _, row := range attempts {
		if users[row.Source] == nil {
			users[row.Source] = map[string]bool{}
		}
		if row.User != "" {
			users[row.Source][row.User] = true
		}
		if row.Result == "accepted" {
			successes[row.Source]++
			if stamp, ok := parseLogTime(row.Time, now); ok && now.Sub(stamp) >= 0 && now.Sub(stamp) <= 10*time.Minute {
				recentSuccesses[row.Source]++
			}
			continue
		}
		if row.Result != "failed" && row.Result != "invalid" {
			continue
		}
		stamp, ok := parseLogTime(row.Time, now)
		if !ok {
			continue
		}
		groups[row.Source] = append(groups[row.Source], record{row: row, at: stamp})
	}
	result := []BruteForceSource{}
	for ip, rows := range groups {
		if len(rows) < sshFailureThreshold {
			continue
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].at.Before(rows[j].at) })
		peak, start := 0, 0
		recent := 0
		last := rows[len(rows)-1]
		for end, row := range rows {
			for row.at.Sub(rows[start].at) > 10*time.Minute {
				start++
			}
			peak = max(peak, end-start+1)
			if now.Sub(row.at) >= 0 && now.Sub(row.at) <= 10*time.Minute {
				recent++
			}
		}
		userList := make([]string, 0, len(users[ip]))
		for user := range users[ip] {
			userList = append(userList, user)
		}
		slices.Sort(userList)
		result = append(result, BruteForceSource{Source: ip, Failures: len(rows), Peak: peak, Successes: successes[ip],
			RecentFailures: recent, RecentSuccesses: recentSuccesses[ip], Users: userList,
			LastTime: last.row.Time, AutoEligible: len(rows) >= sshFailureThreshold})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Peak != result[j].Peak {
			return result[i].Peak > result[j].Peak
		}
		if result[i].Failures != result[j].Failures {
			return result[i].Failures > result[j].Failures
		}
		return result[i].Source < result[j].Source
	})
	return result
}

func readTailFile(path string, lines int) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	const maxTailBytes = 1 << 20
	info, err := file.Stat()
	if err != nil || info.Size() == 0 {
		return ""
	}
	if info.Size() > maxTailBytes {
		if _, err := file.Seek(info.Size()-maxTailBytes, io.SeekStart); err != nil {
			return ""
		}
	}
	data, err := io.ReadAll(io.LimitReader(file, maxTailBytes))
	if err != nil {
		return ""
	}
	all := strings.Split(string(data), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return cleanOutput(strings.Join(all, "\n"))
}
