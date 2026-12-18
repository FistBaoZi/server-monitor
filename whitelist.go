package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const maxTrustedIPs = 256

type trustedIPFile struct {
	Addresses []string `json:"addresses"`
}

func validateTrustedIP(value string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, errors.New("请输入单个 IPv4 或 IPv6 地址，不支持 CIDR 网段")
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return netip.Addr{}, errors.New("不能信任回环、链路本地、组播或无效地址")
	}
	return ip, nil
}

func loadTrustedIPs(directory string) map[netip.Addr]bool {
	result := map[netip.Addr]bool{}
	data, err := os.ReadFile(filepath.Join(directory, "trusted-ips.json"))
	if err != nil {
		return result
	}
	var saved trustedIPFile
	if json.Unmarshal(data, &saved) != nil {
		return result
	}
	for _, value := range saved.Addresses {
		ip, err := validateTrustedIP(value)
		if err == nil {
			result[ip] = true
		}
		if len(result) >= maxTrustedIPs {
			break
		}
	}
	return result
}

func saveTrustedIPs(directory string, addresses []string) error {
	if len(addresses) > maxTrustedIPs {
		return errors.New("白名单地址数量已达到上限")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	slices.Sort(addresses)
	data, err := json.Marshal(trustedIPFile{Addresses: addresses})
	if err != nil {
		return err
	}
	path := filepath.Join(directory, "trusted-ips.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (a *app) trustedIPListLocked() []string {
	addresses := make([]string, 0, len(a.whitelistedIPs))
	for ip := range a.whitelistedIPs {
		addresses = append(addresses, ip.String())
	}
	slices.Sort(addresses)
	return addresses
}

func (a *app) trustedIPList() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.trustedIPListLocked()
}

func (a *app) changeWhitelist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP string `json:"ip"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "白名单请求无效")
		return
	}
	ip, err := validateTrustedIP(body.IP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a.applyWhitelist(w, r, []netip.Addr{ip}, r.Method == http.MethodDelete, false)
}

// A sync is additive. Validate the entire batch before committing anything.
func (a *app) syncWhitelist(w http.ResponseWriter, r *http.Request) {
	var body trustedIPFile
	if decodeJSON(w, r, &body) != nil || body.Addresses == nil || len(body.Addresses) > maxTrustedIPs {
		writeError(w, http.StatusBadRequest, "白名单同步请求无效")
		return
	}
	ips := make([]netip.Addr, 0, len(body.Addresses))
	for _, raw := range body.Addresses {
		ip, err := validateTrustedIP(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		ips = append(ips, ip)
	}
	a.applyWhitelist(w, r, ips, false, true)
}

func (a *app) applyWhitelist(w http.ResponseWriter, r *http.Request, ips []netip.Addr, remove, syncRequest bool) {
	a.firewallMu.Lock()
	defer a.firewallMu.Unlock()
	a.mu.Lock()
	next := maps.Clone(a.whitelistedIPs)
	a.mu.Unlock()
	if next == nil {
		next = make(map[netip.Addr]bool)
	}
	previous := len(next)
	requested := make(map[string]bool, len(ips))
	for _, ip := range ips {
		if remove {
			delete(next, ip)
		} else {
			next[ip] = true
			requested[ip.String()] = true
		}
	}
	if len(next) > maxTrustedIPs {
		writeError(w, http.StatusConflict, "合并后超过 256 个地址，白名单未修改")
		return
	}
	addresses := make([]string, 0, len(next))
	for ip := range next {
		addresses = append(addresses, ip.String())
	}
	if err := saveTrustedIPs(a.cfg.dataDirectory, addresses); err != nil {
		writeError(w, http.StatusInternalServerError, "白名单未能保存到数据目录")
		return
	}
	a.mu.Lock()
	a.whitelistedIPs = next
	enabled := a.autoBlock
	a.mu.Unlock()

	added := max(0, len(next)-previous)
	var message string
	switch {
	case syncRequest:
		message = fmt.Sprintf("白名单已合并，新增 %d 个地址", added)
	case remove:
		message = "已从白名单移除 " + ips[0].String() + "，后续后台检查可能会封禁此地址。"
	default:
		message = "已信任 " + ips[0].String() + "，自动和手动封禁都会跳过此地址。"
	}
	if len(requested) > 0 {
		message += a.reconcileTrustedRules(r, requested)
	}
	if syncRequest {
		writeJSON(w, http.StatusOK, map[string]any{"added": added, "message": message})
	} else {
		writeJSON(w, http.StatusOK, map[string]any{"addresses": addresses, "message": message})
	}
	if enabled && remove {
		a.scheduleAutoCheck()
	}
}

// Only remove rules owned by this application. Preserve external denies.
func (a *app) reconcileTrustedRules(r *http.Request, requested map[string]bool) string {
	state := a.firewallStatus(r)
	if !state.Active {
		return "（UFW 不可用，未核对已有规则）"
	}
	changed, remaining := false, 0
	for _, rule := range state.Rules {
		if !requested[rule.Source] {
			continue
		}
		if !rule.Managed || r.Context().Err() != nil || a.runUFW("unblock", rule.Source) != nil {
			remaining++
			continue
		}
		changed = true
	}
	if changed {
		updated := a.firewallStatus(r)
		if !updated.Active {
			return "（未能复核 UFW 规则，请手动检查）"
		}
		remaining = 0
		for _, rule := range updated.Rules {
			if requested[rule.Source] {
				remaining++
			}
		}
	}
	if remaining > 0 {
		return fmt.Sprintf("（%d 个地址仍有拒绝规则，请检查 UFW）", remaining)
	}
	return ""
}
