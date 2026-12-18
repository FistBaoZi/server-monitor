package main

import (
	"encoding/json"
	"errors"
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
	value := ip.String()
	a.firewallMu.Lock()
	defer a.firewallMu.Unlock()

	a.mu.Lock()
	if a.whitelistedIPs == nil {
		a.whitelistedIPs = map[netip.Addr]bool{}
	}
	_, existed := a.whitelistedIPs[ip]
	if r.Method == http.MethodPost {
		if len(a.whitelistedIPs) >= maxTrustedIPs && !existed {
			a.mu.Unlock()
			writeError(w, http.StatusConflict, "白名单最多保存 256 个地址")
			return
		}
		a.whitelistedIPs[ip] = true
	} else {
		delete(a.whitelistedIPs, ip)
	}
	addresses := a.trustedIPListLocked()
	a.mu.Unlock()
	if err := saveTrustedIPs(a.cfg.dataDirectory, addresses); err != nil {
		a.mu.Lock()
		if r.Method == http.MethodPost && !existed {
			delete(a.whitelistedIPs, ip)
		} else if r.Method == http.MethodDelete && existed {
			a.whitelistedIPs[ip] = true
		}
		a.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "白名单未能保存到数据目录")
		return
	}

	message := "已从白名单移除 " + value + "，后续后台检查可能会封禁此地址。"
	if r.Method == http.MethodPost {
		message = "已信任 " + value + "，自动和手动封禁都会跳过此地址。"
		state := a.firewallStatus(r)
		for _, rule := range state.Rules {
			if rule.Source != value {
				continue
			}
			if !rule.Managed {
				message += " 该地址仍有外部 UFW 拒绝规则，请单独核查。"
				break
			}
			if err := a.runUFW("unblock", value); err != nil {
				message += " 现有应用封禁解除失败，请检查 UFW 权限。"
				break
			}
			updated := a.firewallStatus(r)
			stillBlocked := false
			for _, current := range updated.Rules {
				if current.Source == value {
					stillBlocked = true
				}
			}
			if stillBlocked {
				message += " 现有 UFW 规则仍存在，请检查防火墙状态。"
			}
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"addresses": addresses, "message": message})
	a.mu.Lock()
	enabled := a.autoBlock
	a.mu.Unlock()
	if enabled {
		go a.runAutoBlockCheck()
	}
}
