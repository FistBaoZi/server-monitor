package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
)

type nodeBlockRequest struct {
	Action string `json:"action"`
	IP     string `json:"ip"`
}

type nodeBlockResult struct {
	State   FirewallState `json:"state"`
	Message string        `json:"message"`
}

type nodeSyncResult struct {
	Added   *int   `json:"added"`
	Message string `json:"message"`
}

type nodeUpdateResult struct {
	Started      *bool  `json:"started"`
	CurrentBuild string `json:"currentBuild"`
	LatestBuild  string `json:"latestBuild"`
	Message      string `json:"message"`
}

func nodeActionAllowed(resource string) bool {
	return resource == "firewall" || resource == "firewall/block-failed" || resource == "whitelist/sync" || resource == "update/latest"
}

// The browser and the hub are different clients. Include the hub's protected
// addresses in the displayed firewall state without sending them to the node.
func (a *app) nodeProtectedIPs(r *http.Request) []string {
	clients := []netip.Addr{a.clientIP(r), remoteAddrIP(r.RemoteAddr)}
	a.mu.Lock()
	clients = append(clients, a.activeClientIPsLocked()...)
	ips := a.trustedIPListLocked()
	a.mu.Unlock()
	for _, addr := range clients {
		if addr.IsValid() {
			ips = appendUnique(ips, addr.Unmap().String())
		}
	}
	return append(ips, interfaceIPs()...)
}

func (a *app) protectNodeFirewall(r *http.Request, state *FirewallState) {
	for _, ip := range a.nodeProtectedIPs(r) {
		state.ProtectedIPs = appendUnique(state.ProtectedIPs, ip)
	}
}

func (a *app) nodeBlock(w http.ResponseWriter, r *http.Request) (nodeBlockRequest, bool) {
	var body nodeBlockRequest
	if decodeJSON(w, r, &body) != nil || body.Action != "block" {
		writeError(w, http.StatusBadRequest, "远程节点仅支持单 IP 拉黑。")
		return body, false
	}
	ip, err := validateBlockIP(body.IP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return body, false
	}
	body.IP = ip
	if slices.Contains(a.nodeProtectedIPs(r), ip) {
		writeError(w, http.StatusConflict, "管理连接、主机地址和白名单地址受保护，不能拉黑。")
		return body, false
	}
	return body, true
}

// Build an action-specific payload. Never relay a browser-supplied URL, list
// of addresses, build number, cookies, or other request headers.
func (a *app) sendNodeAction(w http.ResponseWriter, r *http.Request, node savedNode, resource string) {
	var payload, result any
	switch resource {
	case "firewall":
		request, ok := a.nodeBlock(w, r)
		if !ok {
			return
		}
		payload, result = request, &nodeBlockResult{}
	case "firewall/block-failed":
		if !emptyAction(w, r) {
			return
		}
		var history LoginHistory
		if err := a.fetchNode(r.Context(), node, "login-history", nil, &history); err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		protected := a.nodeProtectedIPs(r)
		ips := failedLoginIPs(history.Attempts)
		eligible := ips[:0]
		for _, ip := range ips {
			if !slices.Contains(protected, ip) {
				eligible = append(eligible, ip)
			}
		}
		payload, result = failedIPBlockRequest{IPs: eligible}, &failedIPBlockResult{}
	case "whitelist/sync", "update/latest":
		if !emptyAction(w, r) {
			return
		}
		if resource == "whitelist/sync" {
			payload, result = trustedIPFile{Addresses: a.trustedIPList()}, &nodeSyncResult{}
		} else {
			payload, result = struct{}{}, &nodeUpdateResult{}
		}
	default:
		writeError(w, http.StatusMethodNotAllowed, "节点不支持此操作。")
		return
	}
	if err := a.fetchNode(r.Context(), node, resource, payload, result); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	status := http.StatusOK
	if block, ok := result.(*nodeBlockResult); ok {
		a.protectNodeFirewall(r, &block.State)
	}
	if block, ok := result.(*failedIPBlockResult); ok {
		a.protectNodeFirewall(r, &block.State)
	}
	if update, ok := result.(*nodeUpdateResult); ok && *update.Started {
		status = http.StatusAccepted
	}
	writeJSON(w, status, result)
}

func emptyAction(w http.ResponseWriter, r *http.Request) bool {
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	var body struct{}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "此操作无需提供额外参数。")
		return false
	}
	return true
}

func (a *app) applyNodeAction(w http.ResponseWriter, r *http.Request, resource string) {
	switch resource {
	case "firewall":
		request, ok := a.nodeBlock(w, r)
		if !ok {
			return
		}
		// The local handler also handles unblock. Reconstruct its input with
		// only the validated block operation and the canonical IP address.
		data, err := json.Marshal(request)
		if err != nil {
			writeError(w, http.StatusBadRequest, "封禁请求无效。")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(data))
		a.changeFirewall(w, r)
	case "firewall/block-failed":
		a.blockFailedIPsFromNode(w, r)
	case "whitelist/sync":
		a.syncWhitelist(w, r)
	case "update/latest":
		if emptyAction(w, r) {
			a.updateLatest(w, r)
		}
	}
}

func nodeResponseError(status int, method, resource string) error {
	// Remote response bodies are not trusted, including error messages.
	if method == http.MethodPost {
		switch status {
		case http.StatusNotFound, http.StatusMethodNotAllowed:
			return errors.New("该节点不支持远程管理，请先在该节点本地升级服务。")
		case http.StatusForbidden:
			return errors.New("系统令牌仅有只读权限，请在被管理节点开启管理权限。")
		case http.StatusConflict:
			if resource == "firewall" || resource == "firewall/block-failed" {
				return errors.New("节点拒绝拉黑，请核对受保护地址、白名单和 UFW 状态。")
			}
			if resource == "whitelist/sync" {
				return errors.New("节点拒绝同步，请检查白名单容量和现有规则。")
			}
		case http.StatusServiceUnavailable:
			return errors.New("节点辅助程序不可用，请检查服务和 sudoers 配置。")
		case http.StatusBadGateway:
			if resource == "update/latest" {
				return errors.New("远程节点无法检查更新，请检查该节点访问 GitHub 的网络。")
			}
		}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return errors.New("节点拒绝访问，请检查系统令牌。")
	}
	return errors.New("节点访问失败，请检查服务版本和地址。")
}
