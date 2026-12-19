package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

type nodeInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Credentials are kept out of nodeInfo, which is the only remote node type
// returned by the management API.
type savedNode struct {
	nodeInfo
	Token string `json:"token"`
}

type nodeSettings struct {
	LocalName  string      `json:"localName,omitempty"`
	TokenHash  string      `json:"tokenHash,omitempty"`
	Management bool        `json:"management,omitempty"`
	Nodes      []savedNode `json:"nodes"`
}

func (a *app) readNodes() (nodeSettings, error) {
	var settings nodeSettings
	data, err := os.ReadFile(filepath.Join(a.cfg.dataDirectory, "nodes.json"))
	if errors.Is(err, os.ErrNotExist) {
		return settings, nil
	}
	if err != nil {
		return settings, err
	}
	err = json.Unmarshal(data, &settings)
	return settings, err
}

func (a *app) writeNodes(settings nodeSettings) error {
	dir := a.cfg.dataDirectory
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".nodes-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := json.NewEncoder(f).Encode(settings); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, "nodes.json"))
}

func (a *app) nodeSnapshot(w http.ResponseWriter) (nodeSettings, bool) {
	a.nodeMu.Lock()
	settings, err := a.readNodes()
	a.nodeMu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "无法读取节点配置，请检查数据目录。")
	}
	return settings, err == nil
}

// Re-read the file under the lock after a network check so concurrent
// modifications to other nodes are preserved.
func (a *app) changeNodes(w http.ResponseWriter, edit func(*nodeSettings) error) bool {
	a.nodeMu.Lock()
	defer a.nodeMu.Unlock()
	settings, err := a.readNodes()
	if err == nil {
		if err := edit(&settings); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return false
		}
		err = a.writeNodes(settings)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "无法保存节点配置，请检查数据目录。")
		return false
	}
	return true
}

func nodeDigest(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func validNodeToken(token string) bool {
	if len(token) != 64 {
		return false
	}
	_, err := hex.DecodeString(token)
	return err == nil
}

type nodeUpdateStatus struct {
	updateState
	Management          bool `json:"management"`
	ManagementSupported bool `json:"managementSupported"`
}

func (a *app) serveNodeRequest(w http.ResponseWriter, r *http.Request, resource string) {
	if resource == "service-logs" {
		writeError(w, http.StatusNotFound, "该节点接口不可用。")
		return
	}
	if r.Method != http.MethodGet && (r.Method != http.MethodPost || !nodeActionAllowed(resource)) {
		writeError(w, http.StatusMethodNotAllowed, "节点不支持此操作。")
		return
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || !validNodeToken(token) {
		writeError(w, http.StatusUnauthorized, "系统令牌无效。")
		return
	}
	settings, ok := a.nodeSnapshot(w)
	if !ok {
		return
	}
	if subtle.ConstantTimeCompare([]byte(nodeDigest(token)), []byte(settings.TokenHash)) != 1 {
		writeError(w, http.StatusUnauthorized, "系统令牌无效。")
		return
	}
	if r.Method == http.MethodPost {
		if !settings.Management {
			writeError(w, http.StatusForbidden, "系统令牌仅有只读权限，请在被管理节点开启管理权限。")
			return
		}
		a.applyNodeAction(w, r, resource)
		return
	}
	if resource == "update/status" {
		writeJSON(w, http.StatusOK, nodeUpdateStatus{
			updateState: a.getUpdateState(), Management: settings.Management, ManagementSupported: true,
		})
		return
	}
	if !a.readMonitor(w, r, resource) {
		writeError(w, http.StatusNotFound, "该节点接口不可用。")
	}
}

func (a *app) manageNodes(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/nodes")
	id, resource, proxy := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	switch {
	case path == "" && r.Method == http.MethodGet:
		settings, ok := a.nodeSnapshot(w)
		if !ok {
			return
		}
		host := hostname()
		name := settings.LocalName
		if name == "" {
			name = host
		}
		nodes := make([]nodeInfo, len(settings.Nodes))
		for i, n := range settings.Nodes {
			nodes[i] = n.nodeInfo
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"local": map[string]any{"id": "local", "name": name, "host": host, "tokenEnabled": settings.TokenHash != "", "management": settings.Management && settings.TokenHash != ""},
			"nodes": nodes,
		})
		return
	case path == "/token" && r.Method == http.MethodPut:
		var body struct {
			Management *bool `json:"management"`
		}
		if decodeJSON(w, r, &body) != nil || body.Management == nil {
			writeError(w, http.StatusBadRequest, "请明确选择是否允许管理。")
			return
		}
		if !a.changeNodes(w, func(s *nodeSettings) error {
			if s.TokenHash == "" {
				return errors.New("请先生成本机系统令牌。")
			}
			s.Management = *body.Management
			return nil
		}) {
			return
		}
	case path == "/token" && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
		var token, digest string
		if r.Method == http.MethodPost {
			var err error
			token, err = randomToken(32)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "无法生成系统令牌。")
				return
			}
			digest = nodeDigest(token)
		}
		if !a.changeNodes(w, func(s *nodeSettings) error {
			s.TokenHash = digest
			s.Management = false
			return nil
		}) {
			return
		}
		if token != "" {
			writeJSON(w, http.StatusOK, map[string]string{"token": token})
			return
		}
	case path == "" && r.Method == http.MethodPost:
		if !a.addNode(w, r) {
			return
		}
	case id != "" && id != "token":
		settings, ok := a.nodeSnapshot(w)
		if !ok {
			return
		}
		var node savedNode
		if id != "local" {
			i := slices.IndexFunc(settings.Nodes, func(n savedNode) bool { return n.ID == id })
			if i < 0 {
				writeError(w, http.StatusNotFound, "节点不存在，请刷新节点列表。")
				return
			}
			node = settings.Nodes[i]
		}
		switch {
		case proxy && r.Method == http.MethodPost && id != "local" && nodeActionAllowed(resource):
			a.sendNodeAction(w, r, node, resource)
			return
		case proxy && r.Method == http.MethodGet && id != "local":
			target := nodeResult(resource)
			if target == nil {
				writeError(w, http.StatusNotFound, "该节点接口不可用。")
				return
			}
			if err := a.fetchNode(r.Context(), node, resource, nil, target); err != nil {
				writeError(w, http.StatusBadGateway, err.Error())
				return
			}
			if state, ok := target.(*FirewallState); ok {
				a.protectNodeFirewall(r, state)
			}
			writeJSON(w, http.StatusOK, target)
			return
		case !proxy && (r.Method == http.MethodPut || r.Method == http.MethodDelete && id != "local"):
			if !a.editNode(w, r, id, node) {
				return
			}
		default:
			writeError(w, http.StatusMethodNotAllowed, "该节点不支持此操作。")
			return
		}
	default:
		writeError(w, http.StatusNotFound, "未找到节点接口。")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func validNodeName(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= 40 && strings.IndexFunc(name, unicode.IsControl) < 0
}

func (a *app) addNode(w http.ResponseWriter, r *http.Request) bool {
	var body struct{ Name, URL, Token string }
	if decodeJSON(w, r, &body) != nil || !validNodeName(strings.TrimSpace(body.Name)) {
		writeError(w, http.StatusBadRequest, "请填写 1 到 40 个字符的节点名称。")
		return false
	}
	origin, err := nodeOrigin(body.URL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	id, err := randomToken(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "无法生成节点编号。")
		return false
	}
	node := savedNode{nodeInfo: nodeInfo{ID: id, Name: strings.TrimSpace(body.Name), URL: origin}, Token: strings.TrimSpace(body.Token)}
	if !a.verifyNode(w, r, node) {
		return false
	}
	return a.changeNodes(w, func(s *nodeSettings) error {
		for _, n := range s.Nodes {
			if n.URL == origin {
				return errors.New("该节点地址已添加。")
			}
		}
		s.Nodes = append(s.Nodes, node)
		return nil
	})
}

func (a *app) editNode(w http.ResponseWriter, r *http.Request, id string, previous savedNode) bool {
	var body struct{ Name, Token string }
	if r.Method == http.MethodPut {
		if decodeJSON(w, r, &body) != nil || !validNodeName(strings.TrimSpace(body.Name)) {
			writeError(w, http.StatusBadRequest, "请填写 1 到 40 个字符的节点名称。")
			return false
		}
		body.Name = strings.TrimSpace(body.Name)
		body.Token = strings.TrimSpace(body.Token)
		if body.Token != "" {
			if id == "local" {
				writeError(w, http.StatusBadRequest, "请使用生成令牌功能更改本机系统令牌。")
				return false
			}
			if !a.verifyNode(w, r, savedNode{nodeInfo: previous.nodeInfo, Token: body.Token}) {
				return false
			}
		}
	}
	return a.changeNodes(w, func(s *nodeSettings) error {
		if id == "local" {
			s.LocalName = body.Name
			return nil
		}
		i := slices.Index(s.Nodes, previous)
		if i < 0 {
			return errors.New("节点信息已变更，请刷新后重试。")
		}
		if r.Method == http.MethodDelete {
			s.Nodes = slices.Delete(s.Nodes, i, i+1)
		} else {
			s.Nodes[i].Name = body.Name
			if body.Token != "" {
				s.Nodes[i].Token = body.Token
			}
		}
		return nil
	})
}

func (a *app) verifyNode(w http.ResponseWriter, r *http.Request, node savedNode) bool {
	if !validNodeToken(node.Token) {
		writeError(w, http.StatusBadRequest, "请填写完整的节点系统令牌。")
		return false
	}
	if err := a.fetchNode(r.Context(), node, "update/status", nil, &nodeUpdateStatus{}); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return false
	}
	return true
}

func nodeResult(resource string) any {
	switch resource {
	case "metrics":
		return &Metrics{}
	case "boot-history":
		return &BootHistory{}
	case "login-history":
		return &LoginHistory{}
	case "firewall":
		return &FirewallState{}
	case "whitelist":
		return &trustedIPFile{}
	case "update/status":
		return &nodeUpdateStatus{}
	}
	return nil
}

func nodeOrigin(value string) (string, error) {
	invalid := errors.New("请填写节点的 HTTPS 地址，可包含端口，不能包含用户名、路径、参数或片段。")
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.EscapedPath() != "" && u.EscapedPath() != "/") || u.RawQuery != "" || u.ForceQuery || strings.Contains(value, "#") || strings.HasSuffix(u.Host, ":") {
		return "", invalid
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.Contains(host, "%") {
		return "", invalid
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !nodeAddressAllowed(ip) {
			return "", errors.New("节点不能使用回环、链路本地或无效地址。")
		}
		if ip.Is6() {
			host = "[" + host + "]"
		}
	} else if strings.ContainsAny(host, "[]:") {
		return "", invalid
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", invalid
		}
		if n != 443 {
			host += ":" + strconv.Itoa(int(n))
		}
	}
	return "https://" + host, nil
}

func nodeAddressAllowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Zone() == "" && ip.IsGlobalUnicast() && (!ip.Is4() || ip.As4()[0] != 0)
}

// Check the actual dial target after DNS resolution, including every address
// attempted during a fallback. No proxy or redirects may receive the token.
func checkNodeAddress(_, address string, _ syscall.RawConn) error {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || !nodeAddressAllowed(endpoint.Addr()) {
		return errors.New("节点地址不可用")
	}
	return nil
}

var defaultNodeTransport = &http.Transport{
	DialContext:            (&net.Dialer{Timeout: 5 * time.Second, Control: checkNodeAddress}).DialContext,
	TLSHandshakeTimeout:    5 * time.Second,
	MaxResponseHeaderBytes: 32 << 10,
	MaxIdleConns:           32,
	IdleConnTimeout:        60 * time.Second,
}

func (a *app) fetchNode(ctx context.Context, node savedNode, resource string, payload, result any) error {
	origin, err := nodeOrigin(node.URL)
	if err != nil {
		return err
	}
	method := http.MethodGet
	var reader io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return errors.New("节点请求无效。")
		}
		method, reader = http.MethodPost, bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, origin+"/api/node/"+resource, reader)
	if err != nil {
		return errors.New("节点地址无效。")
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+node.Token)
	req.Header.Set("Accept", "application/json")
	client := http.Client{
		Transport:     a.nodeTransport,
		Timeout:       45 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if client.Transport == nil {
		client.Transport = defaultNodeTransport
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("连接节点失败，请检查地址、HTTPS 证书和网络。")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && !(resp.StatusCode == http.StatusAccepted && method == http.MethodPost && resource == "update/latest") {
		return nodeResponseError(resp.StatusCode, method, resource)
	}
	invalid := errors.New("节点返回的监控数据无效。")
	contentType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if contentType != "application/json" {
		return invalid
	}
	const maxBody = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(body) > maxBody || json.Unmarshal(body, result) != nil {
		return invalid
	}
	// Reject unrelated JSON, including generic success/error wrappers.
	switch v := result.(type) {
	case *nodeUpdateStatus:
		if _, err := strconv.ParseUint(v.Current, 10, 64); err != nil {
			return invalid
		}
	case *nodeBlockResult:
		request, ok := payload.(nodeBlockRequest)
		if !ok || v.State.Host == "" || !v.State.Active || v.Message == "" || !slices.ContainsFunc(v.State.Rules, func(rule FirewallRule) bool {
			return rule.Source == request.IP
		}) {
			return invalid
		}
	case *nodeSyncResult:
		request, ok := payload.(trustedIPFile)
		if !ok || v.Message == "" || v.Added == nil || *v.Added < 0 || *v.Added > len(request.Addresses) {
			return invalid
		}
	case *nodeUpdateResult:
		current, currentErr := strconv.ParseUint(v.CurrentBuild, 10, 64)
		latest, latestErr := strconv.ParseUint(v.LatestBuild, 10, 64)
		if v.Message == "" || v.Started == nil || currentErr != nil || latestErr != nil || latest == 0 ||
			*v.Started != (resp.StatusCode == http.StatusAccepted) || *v.Started != (current < latest) {
			return invalid
		}
	case *trustedIPFile:
		if v.Addresses == nil {
			return invalid
		}
	case *Metrics:
		if v.Host == "" || v.Time == "" {
			return invalid
		}
	case *BootHistory:
		if v.Host == "" {
			return invalid
		}
	case *LoginHistory:
		if v.Host == "" {
			return invalid
		}
	case *FirewallState:
		if v.Host == "" {
			return invalid
		}
	}
	return nil
}
