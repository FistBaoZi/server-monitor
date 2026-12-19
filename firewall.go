package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const ufwMarker = "monitor-web-block"
const nftablesHelperPath = "/usr/local/sbin/monitor-nftables"
const firewallBootstrapMarker = "/var/lib/server-monitor/firewall-bootstrap-request"
const firewallSudoersPath = "/etc/sudoers.d/server-monitor-firewall"

var firewallSudoers = []byte(`server-monitor ALL=(root) NOPASSWD: /usr/local/sbin/monitor-nftables status, /usr/local/sbin/monitor-nftables migrate, /usr/local/sbin/monitor-nftables block *, /usr/local/sbin/monitor-nftables unblock *
server-monitor ALL=(root) NOPASSWD: /usr/local/sbin/monitor-nftables install
server-monitor ALL=(root) NOPASSWD: /usr/local/sbin/server-monitor-update --firewall-helper install-helper
`)

type FirewallRule struct {
	Source   string `json:"source"`
	Managed  bool   `json:"managed"`
	Shadowed bool   `json:"shadowed"`
}

type FirewallState struct {
	Host             string         `json:"host"`
	Backend          string         `json:"backend"`
	Active           bool           `json:"active"`
	MigrationPending bool           `json:"migrationPending"`
	MigrationKnown   bool           `json:"migrationKnown"`
	UFWActive        bool           `json:"ufwActive"`
	Notice           string         `json:"notice"`
	ClientIP         string         `json:"clientIP"`
	ServerIP         string         `json:"serverIP"`
	ProtectedIPs     []string       `json:"protectedIPs"`
	Rules            []FirewallRule `json:"rules"`
	Lines            []string       `json:"lines"`
}

func (a *app) firewallBackendStatus(w http.ResponseWriter, r *http.Request) {
	state := a.firewallStatus(r)
	helperInfo, helperErr := os.Stat(nftablesHelperPath)
	nftInfo, nftErr := os.Stat("/usr/sbin/nft")
	helperInstalled := helperErr == nil && helperInfo.Mode().IsRegular() && helperInfo.Mode().Perm()&0111 != 0
	nftInstalled := nftErr == nil && nftInfo.Mode().IsRegular() && nftInfo.Mode().Perm()&0111 != 0
	writeJSON(w, http.StatusOK, map[string]any{
		"backend":                 state.Backend,
		"backendName":             state.Backend,
		"installed":               state.Active,
		"nftablesInstalled":       nftInstalled,
		"nftablesHelperInstalled": helperInstalled,
		"state":                   state,
	})
}

func (a *app) installFirewallPackage(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Backend string `json:"backend"`
	}
	if err := decodeJSON(w, r, &body); err != nil || strings.ToLower(strings.TrimSpace(body.Backend)) != "nftables" {
		writeError(w, http.StatusBadRequest, "只支持安装 nftables。")
		return
	}
	a.firewallMu.Lock()
	defer a.firewallMu.Unlock()
	if err := a.ensureNFTablesHelper(); err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if _, err := os.Stat("/usr/sbin/nft"); err == nil {
		state := a.firewallStatus(r)
		writeJSON(w, http.StatusOK, map[string]any{"backend": state.Backend, "backendName": state.Backend, "installed": true, "nftablesInstalled": true, "nftablesHelperInstalled": true, "state": state, "message": "nftables 已安装。请继续执行规则迁移。"})
		return
	}
	_, installErr := a.runFirewallCommandWithHelper(nftablesHelperPath, "install", "")
	if installErr != nil {
		writeError(w, http.StatusServiceUnavailable, installErr.Error())
		return
	}
	state := a.firewallStatus(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"backend": state.Backend, "backendName": state.Backend,
		"installed": true, "nftablesInstalled": true, "nftablesHelperInstalled": true,
		"state": state, "message": "nftables 已安装。请核对当前管理 IP 后继续迁移规则。",
	})
}

func (a *app) migrateFirewallBackend(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Backend string `json:"backend"`
	}
	if err := decodeJSON(w, r, &body); err != nil || strings.ToLower(strings.TrimSpace(body.Backend)) != "nftables" {
		writeError(w, http.StatusBadRequest, "只支持迁移到 nftables。")
		return
	}
	a.firewallMu.Lock()
	defer a.firewallMu.Unlock()
	if err := a.ensureNFTablesHelper(); err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if _, err := os.Stat("/usr/sbin/nft"); err != nil {
		writeError(w, http.StatusConflict, "请先安装 nftables，再执行规则迁移。")
		return
	}
	if _, err := a.runFirewallCommandWithHelper(nftablesHelperPath, "migrate", ""); err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	a.cfg.firewallBackend = "nftables"
	a.cfg.firewallHelper = nftablesHelperPath
	state := a.firewallStatus(r)
	if !state.Active {
		message := state.Notice
		if message == "" {
			message = "迁移完成后未能确认 nftables 状态。"
		}
		writeError(w, http.StatusServiceUnavailable, message)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"backend": "nftables", "backendName": "nftables", "installed": true,
		"nftablesInstalled": true, "nftablesHelperInstalled": true,
		"state": state, "message": "UFW 规则已迁移，nftables 已启用，UFW 已停用。",
	})
}

func (a *app) ensureNFTablesHelper() error {
	if info, err := os.Stat(nftablesHelperPath); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
		if os.Geteuid() == 0 {
			return nil
		}
		checkCtx, checkCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, policyErr := runOutput(checkCtx, 2*time.Second, "sudo", "-n", "-l", nftablesHelperPath, "install")
		checkCancel()
		if policyErr == nil {
			return nil
		}
	}
	command := "sudo"
	args := []string{"-n", updateHelperPath, "--firewall-helper", "install-helper"}
	if os.Geteuid() == 0 {
		command = updateHelperPath
		args = []string{"--firewall-helper", "install-helper"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	output, err := runOutput(ctx, 20*time.Second, command, args...)
	if err == nil {
		return nil
	}
	if os.Geteuid() == 0 {
		return fmt.Errorf("无法准备 nftables 辅助程序：%s", strings.TrimSpace(output))
	}
	if err := os.WriteFile(firewallBootstrapMarker, []byte("install-helper\n"), 0600); err != nil {
		return errors.New("无法请求安装 nftables 辅助程序，请通过最新部署脚本更新服务器组件")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err = runOutput(ctx, 10*time.Second, "sudo", "-n", updateHelperPath, "--update-helper", "start")
	if err != nil {
		_ = os.Remove(firewallBootstrapMarker)
		return errors.New("当前 sudoers 不允许安装防火墙组件，请先通过最新部署脚本更新服务器组件")
	}
	for attempt := 0; attempt < 80; attempt++ {
		if info, statErr := os.Stat(nftablesHelperPath); statErr == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			checkCtx, checkCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, policyErr := runOutput(checkCtx, 2*time.Second, "sudo", "-n", "-l", nftablesHelperPath, "install")
			checkCancel()
			if policyErr == nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("准备 nftables 辅助程序超时，请刷新页面后重试")
		case <-time.After(250 * time.Millisecond):
		}
	}
	return errors.New("无法准备 nftables 辅助程序，请通过最新部署脚本更新服务器组件")
}

func runFirewallBootstrap(args []string) error {
	if os.Geteuid() != 0 || len(args) != 1 {
		return errors.New("防火墙辅助程序安装参数无效")
	}
	switch args[0] {
	case "install-helper":
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--wait", "--collect", "--pipe", updateHelperPath, "--firewall-helper", "write-helper")
		output, err := command.CombinedOutput()
		if err != nil {
			return fmt.Errorf("无法在主机系统中安装辅助程序：%s", strings.TrimSpace(string(output)))
		}
		return nil
	case "write-helper":
		return installBundledFirewallSupport()
	default:
		return errors.New("防火墙辅助程序安装动作无效")
	}
}

func installBundledFirewallSupport() error {
	if os.Geteuid() != 0 {
		return errors.New("安装防火墙组件需要 root 权限")
	}
	if err := writeRootFileAtomically(nftablesHelperPath, nftablesHelper, 0755); err != nil {
		return errors.New("无法安装 nftables 辅助程序")
	}
	if err := os.MkdirAll(filepath.Dir(firewallSudoersPath), 0755); err != nil {
		return errors.New("无法创建防火墙 sudoers 目录")
	}
	temporary, err := os.CreateTemp(filepath.Dir(firewallSudoersPath), ".server-monitor-firewall-*.new")
	if err != nil {
		return errors.New("无法创建防火墙 sudoers 规则")
	}
	name := temporary.Name()
	defer os.Remove(name)
	if _, err := temporary.Write(firewallSudoers); err != nil {
		_ = temporary.Close()
		return errors.New("无法写入防火墙 sudoers 规则")
	}
	if err := temporary.Chmod(0440); err != nil {
		_ = temporary.Close()
		return errors.New("无法设置防火墙 sudoers 权限")
	}
	if err := temporary.Close(); err != nil {
		return errors.New("无法关闭防火墙 sudoers 文件")
	}
	validator := exec.Command("/usr/sbin/visudo", "-cf", name)
	if output, err := validator.CombinedOutput(); err != nil {
		return fmt.Errorf("防火墙 sudoers 规则校验失败：%s", strings.TrimSpace(string(output)))
	}
	if err := os.Rename(name, firewallSudoersPath); err != nil {
		return errors.New("无法启用防火墙 sudoers 规则")
	}
	if err := os.Remove(firewallBootstrapMarker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("防火墙辅助程序已安装，但无法清理安装请求")
	}
	return nil
}

func writeRootFileAtomically(path string, content []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".server-monitor-firewall-*.new")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if _, err := temporary.Write(content); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (a *app) firewallStatus(r *http.Request) FirewallState {
	return a.firewallStatusFor(a.clientIP(r), nil)
}

func (a *app) firewallStatusFor(clientIP netip.Addr, additionalClients []netip.Addr) FirewallState {
	state := FirewallState{Host: hostname(), Backend: a.firewallBackend(), Rules: []FirewallRule{}, Lines: []string{}, ProtectedIPs: []string{}}
	if clientIP.IsValid() {
		state.ClientIP = clientIP.String()
		state.ProtectedIPs = append(state.ProtectedIPs, clientIP.String())
	}
	for _, client := range additionalClients {
		if client.IsValid() {
			state.ProtectedIPs = appendUnique(state.ProtectedIPs, client.Unmap().String())
		}
	}
	a.mu.Lock()
	for ip := range a.whitelistedIPs {
		state.ProtectedIPs = appendUnique(state.ProtectedIPs, ip.Unmap().String())
	}
	a.mu.Unlock()
	serverIPs := interfaceIPs()
	for _, ip := range serverIPs {
		state.ProtectedIPs = appendUnique(state.ProtectedIPs, ip)
	}
	if len(serverIPs) > 0 {
		state.ServerIP = serverIPs[0]
	}
	output, err := a.runFirewallCommand("status", "")
	if err != nil {
		if strings.Contains(strings.ToLower(output), "command not found") || (state.Backend == "nftables" && execErrNotFound("nft")) || (state.Backend == "ufw" && execErrNotFound("ufw")) {
			state.Notice = state.Backend + " 未安装。"
		} else if output == "" {
			state.Notice = err.Error()
		} else {
			state.Notice = output
		}
		return state
	}
	state.Lines = strings.Split(output, "\n")
	if state.Backend == "nftables" {
		state.UFWActive = slices.Contains(state.Lines, "UFW: active")
		state.MigrationKnown = state.UFWActive ||
			slices.Contains(state.Lines, "Migration: pending") ||
			slices.Contains(state.Lines, "Migration: complete")
		state.MigrationPending = state.UFWActive || slices.Contains(state.Lines, "Migration: pending")
	}
	if len(state.Lines) == 0 || !strings.HasPrefix(strings.TrimSpace(state.Lines[0]), "Status:") {
		state.Notice = "无法识别 " + state.Backend + " 状态。"
		return state
	}
	if strings.TrimSpace(state.Lines[0]) != "Status: active" {
		state.Notice = state.Backend + " 未启用，当前页面不会修改防火墙。"
		return state
	}
	state.Active = true
	state.Rules = parseUFWRules(state.Lines[1:])
	return state
}

func (a *app) blockAutomatically(source string, clients []netip.Addr) (bool, error) {
	a.firewallMu.Lock()
	defer a.firewallMu.Unlock()
	a.mu.Lock()
	enabled := a.autoBlock
	clients = appendUniqueAddrs(clients, a.activeClientIPsLocked())
	a.mu.Unlock()
	if !enabled {
		return false, errors.New("自动封禁已关闭。")
	}
	ip, err := validateBlockIP(source)
	if err != nil {
		return false, err
	}
	clientIP := netip.Addr{}
	if len(clients) > 0 {
		clientIP = clients[0]
	}
	state := a.firewallStatusFor(clientIP, clients)
	if !state.Active {
		if state.Notice != "" {
			return false, errors.New(state.Notice)
		}
		return false, errors.New("防火墙未启用，自动封禁已跳过。")
	}
	if state.ServerIP == "" {
		return false, errors.New("无法确定服务器地址，自动封禁已跳过。")
	}
	if slices.Contains(state.ProtectedIPs, ip) || ip == state.ServerIP {
		return false, nil
	}
	for _, rule := range state.Rules {
		if rule.Source == ip {
			return false, nil
		}
	}
	if err := a.runUFW("block", ip); err != nil {
		return false, err
	}
	updated := a.firewallStatusFor(clientIP, clients)
	if !updated.Active {
		return false, errors.New("无法在封禁后复核防火墙状态。")
	}
	for _, rule := range updated.Rules {
		if rule.Source == ip && rule.Managed && !rule.Shadowed {
			return true, nil
		}
	}
	return false, errors.New("防火墙未确认自动封禁规则，请检查规则顺序和权限。")
}

func execErrNotFound(name string) bool {
	_, err := exec.LookPath(name)
	return err != nil
}

func interfaceIPs() []string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var ips []string
	for _, networkInterface := range interfaces {
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				continue
			}
			ip := prefix.Addr().Unmap()
			if ip.IsValid() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				ips = appendUnique(ips, ip.String())
			}
		}
	}
	slices.Sort(ips)
	return ips
}

func appendUnique(values []string, value string) []string {
	if value == "" || slices.Contains(values, value) {
		return values
	}
	return append(values, value)
}

func parseUFWRules(lines []string) []FirewallRule {
	var rules []FirewallRule
	seen := map[string]int{}
	var allowPrefixes []netip.Prefix
	for _, line := range lines {
		body, comment, _ := strings.Cut(line, "#")
		v6 := strings.Contains(body, "(v6)")
		fields := strings.Fields(strings.ReplaceAll(body, "(v6)", ""))
		if len(fields) < 3 {
			continue
		}
		actionIndex := slices.IndexFunc(fields, func(field string) bool { return field == "ALLOW" || field == "LIMIT" })
		if actionIndex >= 0 && actionIndex+1 < len(fields) {
			source := fields[actionIndex+1]
			if source == "OUT" || source == "FWD" {
				continue
			}
			if source == "IN" && actionIndex+2 < len(fields) {
				source = fields[actionIndex+2]
			}
			if source == "Anywhere" {
				if v6 {
					source = "::/0"
				} else {
					source = "0.0.0.0/0"
				}
			}
			if prefix, err := netip.ParsePrefix(source); err == nil {
				allowPrefixes = append(allowPrefixes, prefix.Masked())
			} else if address, err := netip.ParseAddr(source); err == nil {
				allowPrefixes = append(allowPrefixes, netip.PrefixFrom(address, address.BitLen()))
			}
			continue
		}
		if fields[0] != "Anywhere" || (fields[1] != "DENY" && fields[1] != "REJECT") || !(len(fields) == 4 && fields[2] == "IN" || len(fields) == 3) {
			continue
		}
		source := fields[len(fields)-1]
		ip, err := netip.ParseAddr(source)
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() {
			continue
		}
		source = ip.Unmap().String()
		if index, ok := seen[source]; ok {
			rules[index].Managed = false
			continue
		}
		shadowed := slices.ContainsFunc(allowPrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(ip) })
		seen[source] = len(rules)
		rules = append(rules, FirewallRule{Source: source, Managed: strings.TrimSpace(comment) == ufwMarker, Shadowed: shadowed})
	}
	return rules
}

func (a *app) changeFirewall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action string `json:"action"`
		IP     string `json:"ip"`
	}
	if err := decodeJSON(w, r, &body); err != nil || (body.Action != "block" && body.Action != "unblock") {
		writeError(w, http.StatusBadRequest, "防火墙请求无效。")
		return
	}
	ip, err := validateBlockIP(body.IP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a.firewallMu.Lock()
	defer a.firewallMu.Unlock()
	state := a.firewallStatus(r)
	if !state.Active {
		message := state.Notice
		if message == "" {
			message = "防火墙当前不可用，已停止操作。"
		}
		writeError(w, http.StatusConflict, message)
		return
	}
	if body.Action == "block" {
		if slices.Contains(state.ProtectedIPs, ip) || ip == state.ClientIP || ip == state.ServerIP {
			writeError(w, http.StatusConflict, "当前访问地址、服务器地址或白名单地址受保护，不能拉黑。")
			return
		}
		for _, rule := range state.Rules {
			if rule.Source == ip {
				// The automatic check may have already blocked this IP since the page loaded.
				writeJSON(w, http.StatusOK, map[string]any{"state": state, "message": ip + " 已封禁"})
				return
			}
		}
	} else {
		managed := false
		for _, rule := range state.Rules {
			if rule.Source == ip && rule.Managed {
				managed = true
			}
		}
		if !managed {
			writeError(w, http.StatusConflict, "只能解除本工具添加的完整 IP 封禁。")
			return
		}
	}
	if err := a.runUFW(body.Action, ip); err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	updated := a.firewallStatus(r)
	found := false
	for _, rule := range updated.Rules {
		if rule.Source == ip && (body.Action == "unblock" || rule.Managed) {
			found = true
		}
	}
	if body.Action == "block" && !found {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "未能核对新增封禁。请刷新防火墙状态并检查规则顺序。", "state": updated})
		return
	}
	if body.Action == "unblock" && found {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "规则仍然存在，请刷新并检查 UFW 状态。", "state": updated})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": updated, "message": map[bool]string{true: "已拉黑 " + ip, false: "已解除 " + ip}[body.Action == "block"]})
}

func validateBlockIP(value string) (string, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || ip.Zone() != "" {
		return "", errors.New("请输入单个 IPv4 或 IPv6 地址。")
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return "", errors.New("不能拉黑回环、链路本地、组播或无效地址。")
	}
	return ip.String(), nil
}

func (a *app) runUFW(action, ip string) error {
	_, err := a.runFirewallCommand(action, ip)
	return err
}

func (a *app) firewallBackend() string {
	if a.cfg.firewallBackend != "" {
		return a.cfg.firewallBackend
	}
	return env("MONITOR_FIREWALL_BACKEND", "nftables")
}

func (a *app) firewallHelperPath() string {
	if a.cfg.firewallHelper != "" {
		return a.cfg.firewallHelper
	}
	if a.firewallBackend() == "nftables" {
		return "/usr/local/sbin/monitor-nftables"
	}
	if a.cfg.ufwHelper != "" {
		return a.cfg.ufwHelper
	}
	return "/usr/local/sbin/monitor-ufw"
}

func (a *app) runFirewallCommand(action, ip string) (string, error) {
	return a.runFirewallCommandWithHelper(a.firewallHelperPath(), action, ip)
}

func (a *app) runFirewallCommandWithHelper(helper, action, ip string) (string, error) {
	info, err := os.Stat(helper)
	if err != nil || info.IsDir() {
		log.Printf("防火墙命令失败 action=%s helper=%s ip=%s error=helper_not_installed", action, filepath.Base(helper), ip)
		return "", errors.New(a.firewallBackend() + " 辅助程序未安装。请重新运行部署脚本。")
	}
	timeout := 15 * time.Second
	if action == "install" {
		timeout = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	args := []string{action}
	if ip != "" {
		args = append(args, ip)
	}
	command := helper
	if os.Geteuid() != 0 {
		command, args = "sudo", append([]string{"-n", helper}, args...)
	}
	output, err := runOutput(ctx, timeout, command, args...)
	if err != nil {
		detail := strings.TrimSpace(output)
		if len(detail) > 8192 {
			detail = detail[len(detail)-8192:]
		}
		log.Printf("防火墙命令失败 action=%s helper=%s ip=%s error=%v output=%q", action, filepath.Base(helper), ip, err, detail)
		if strings.Contains(strings.ToLower(output), "sudo") || strings.Contains(strings.ToLower(output), "password") {
			return output, errors.New("防火墙权限不足。请检查 sudoers 中的受限辅助脚本配置。")
		}
		return output, errors.New("防火墙操作失败，请刷新状态并检查服务器日志。")
	}
	return output, nil
}
