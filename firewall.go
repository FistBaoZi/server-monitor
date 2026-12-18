package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const ufwMarker = "monitor-web-block"

type FirewallRule struct {
	Source   string `json:"source"`
	Managed  bool   `json:"managed"`
	Shadowed bool   `json:"shadowed"`
}

type FirewallState struct {
	Host         string         `json:"host"`
	Active       bool           `json:"active"`
	Notice       string         `json:"notice"`
	ClientIP     string         `json:"clientIP"`
	ServerIP     string         `json:"serverIP"`
	ProtectedIPs []string       `json:"protectedIPs"`
	Rules        []FirewallRule `json:"rules"`
	Lines        []string       `json:"lines"`
}

func (a *app) firewallStatus(r *http.Request) FirewallState {
	return a.firewallStatusFor(a.clientIP(r), nil)
}

func (a *app) firewallStatusFor(clientIP netip.Addr, additionalClients []netip.Addr) FirewallState {
	state := FirewallState{Host: hostname(), Rules: []FirewallRule{}, Lines: []string{}, ProtectedIPs: []string{}}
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
	output, err := a.runUFWCommand("status", "")
	if err != nil {
		if strings.Contains(strings.ToLower(output), "command not found") || execErrNotFound("ufw") {
			state.Notice = "服务器未安装 UFW。"
		} else if output == "" {
			state.Notice = err.Error()
		} else {
			state.Notice = output
		}
		return state
	}
	state.Lines = strings.Split(output, "\n")
	if len(state.Lines) == 0 || !strings.HasPrefix(strings.TrimSpace(state.Lines[0]), "Status:") {
		state.Notice = "无法识别 UFW 状态。"
		return state
	}
	if strings.TrimSpace(state.Lines[0]) != "Status: active" {
		state.Notice = "UFW 未启用，当前页面不会修改防火墙。"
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
		return false, errors.New("UFW 未启用，自动封禁已跳过。")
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
		return false, errors.New("无法在封禁后复核 UFW 状态。")
	}
	for _, rule := range updated.Rules {
		if rule.Source == ip && rule.Managed && !rule.Shadowed {
			return true, nil
		}
	}
	return false, errors.New("UFW 未确认自动封禁规则，请检查规则顺序和权限。")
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
			message = "UFW 当前不可用，已停止操作。"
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
		writeJSON(w, http.StatusConflict, map[string]any{"error": "未能核对新增封禁。请刷新 UFW 状态并检查规则顺序。", "state": updated})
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
	_, err := a.runUFWCommand(action, ip)
	return err
}

func (a *app) runUFWCommand(action, ip string) (string, error) {
	info, err := os.Stat(a.cfg.ufwHelper)
	if err != nil || info.IsDir() {
		return "", errors.New("UFW 辅助脚本未安装。请按部署说明安装 monitor-ufw 并配置 sudo 权限。")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	args := []string{action}
	if ip != "" {
		args = append(args, ip)
	}
	command := a.cfg.ufwHelper
	if os.Geteuid() != 0 {
		command, args = "sudo", append([]string{"-n", a.cfg.ufwHelper}, args...)
	}
	output, err := runOutput(ctx, 15*time.Second, command, args...)
	if err != nil {
		if strings.Contains(strings.ToLower(output), "sudo") || strings.Contains(strings.ToLower(output), "password") {
			return output, errors.New("UFW 权限不足。请检查 sudoers 中的受限辅助脚本配置。")
		}
		return output, errors.New("UFW 操作失败，请刷新状态并检查服务器日志。")
	}
	return output, nil
}
