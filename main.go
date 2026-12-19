package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/*
var webFiles embed.FS

//go:embed deploy/monitor-nftables
var nftablesHelper []byte

const (
	sessionCookie = "server_monitor_session"
	sessionTTL    = 12 * time.Hour
)

type config struct {
	address         string
	username        string
	passwordHash    [32]byte
	secureCookie    bool
	trustedProxy    []netip.Prefix
	ufwHelper       string
	firewallBackend string
	firewallHelper  string
	dataDirectory   string
}

type webSession struct {
	csrf      string
	expiresAt time.Time
	clientIP  netip.Addr
}

type loginFailure struct {
	count     int
	blockedTo time.Time
	updatedAt time.Time
}

type app struct {
	cfg              config
	sessions         map[string]webSession
	failures         map[string]loginFailure
	protectedClients map[netip.Addr]time.Time
	whitelistedIPs   map[netip.Addr]bool
	mu               sync.Mutex
	firewallMu       sync.Mutex
	nodeMu           sync.Mutex
	nodeTransport    http.RoundTripper
	autoBlock        bool
	autoCheck        time.Time
	autoWake         chan struct{}
	autoCursor       string
	autoMessage      string
	autoError        string
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--update-helper" {
		if err := runUpdateHelper(os.Args[2:]); err != nil {
			log.Printf("服务器监控在线更新失败：%v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--firewall-helper" {
		if err := runFirewallBootstrap(os.Args[2:]); err != nil {
			log.Printf("防火墙辅助程序安装失败：%v", err)
			os.Exit(1)
		}
		return
	}
	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}
	if err := discardLegacyUpdateTokens(cfg.dataDirectory); err != nil {
		log.Printf("无法清理旧的 GitHub 更新令牌文件：%v", err)
	}
	a := &app{cfg: cfg, sessions: map[string]webSession{}, failures: map[string]loginFailure{}, protectedClients: loadProtectedClients(cfg.dataDirectory), whitelistedIPs: loadTrustedIPs(cfg.dataDirectory)}
	a.autoBlock = loadAutoBlock(cfg.dataDirectory)
	if a.autoBlock {
		a.autoMessage = "自动封禁已开启，服务启动后会立即检查，之后持续检查 SSH 日志。"
	} else {
		a.autoMessage = "自动封禁已关闭。"
	}
	a.autoWake = make(chan struct{}, 1)
	go a.autoBlockLoop()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", a.api)
	web, err := fs.Sub(webFiles, "web")
	if err != nil {
		log.Fatal(err)
	}
	ui, err := staticHandler(web, appBuild)
	if err != nil {
		log.Fatal(err)
	}
	mux.Handle("/", ui)
	server := &http.Server{
		Addr: cfg.address, Handler: securityHeaders(mux), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 240 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}
	log.Printf("服务器监控已启动，监听地址 %s", cfg.address)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func loadConfig() (config, error) {
	c := config{
		address:         env("MONITOR_ADDR", "127.0.0.1:28081"),
		username:        env("MONITOR_USER", "admin"),
		secureCookie:    envBool("MONITOR_COOKIE_SECURE", true),
		ufwHelper:       env("MONITOR_UFW_HELPER", "/usr/local/sbin/monitor-ufw"),
		firewallBackend: strings.ToLower(env("MONITOR_FIREWALL_BACKEND", "nftables")),
		firewallHelper:  env("MONITOR_FIREWALL_HELPER", ""),
		dataDirectory:   env("MONITOR_DATA_DIR", "/var/lib/server-monitor"),
	}
	if c.firewallBackend != "ufw" && c.firewallBackend != "nftables" {
		return c, errors.New("MONITOR_FIREWALL_BACKEND 只能是 ufw 或 nftables")
	}
	if c.firewallHelper == "" {
		if c.firewallBackend == "nftables" {
			c.firewallHelper = "/usr/local/sbin/monitor-nftables"
		} else {
			c.firewallHelper = c.ufwHelper
		}
	}
	password := os.Getenv("MONITOR_PASSWORD")
	if len(password) < 16 {
		return c, errors.New("MONITOR_PASSWORD 必须至少有 16 个字符。请先在服务端环境变量中设置强密码。")
	}
	c.passwordHash = sha256.Sum256([]byte(password))
	if c.username == "" || len(c.username) > 128 {
		return c, errors.New("MONITOR_USER 不能为空，长度不能超过 128 个字符。")
	}
	for _, item := range strings.Split(os.Getenv("MONITOR_TRUSTED_PROXIES"), ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return c, errors.New("MONITOR_TRUSTED_PROXIES 中存在无效 CIDR")
		}
		c.trustedProxy = append(c.trustedProxy, p.Masked())
	}
	return c, nil
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	value := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if value == "" {
		return fallback
	}
	return value == "1" || value == "true" || value == "yes" || value == "on"
}

func staticHandler(web fs.FS, build string) (http.Handler, error) {
	t, err := template.ParseFS(web, "index.html")
	if err != nil {
		return nil, err
	}
	var index bytes.Buffer
	if err := t.Execute(&index, build); err != nil {
		return nil, err
	}
	files := http.FileServer(http.FS(web))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A distinct path per release also works with proxies that ignore query strings.
		// Keep old entry pages and unversioned asset URLs usable across upgrades.
		w.Header().Set("Cache-Control", "no-store")
		path := strings.TrimPrefix(filepath.ToSlash(r.URL.Path), "/")
		if versioned, ok := strings.CutPrefix(path, "assets/"); ok {
			version, name, _ := strings.Cut(versioned, "/")
			if _, err := strconv.ParseUint(version, 10, 64); err != nil || (name != "app.js" && name != "style.css") {
				http.NotFound(w, r)
				return
			}
			http.ServeFileFS(w, r, web, name)
			return
		}
		if strings.HasPrefix(path, "api/") {
			http.NotFound(w, r)
			return
		}
		if path != "" && path != "index.html" && strings.Contains(filepath.Base(path), ".") {
			files.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(index.Bytes()))
	}), nil
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (a *app) api(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/session" && r.Method == http.MethodGet {
		s, ok := a.session(r)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"authenticated": false, "username": a.cfg.username})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "csrf": s.csrf, "username": a.cfg.username})
		return
	}
	if r.URL.Path == "/api/login" && r.Method == http.MethodPost {
		a.login(w, r)
		return
	}
	if r.URL.Path == "/api/logout" && r.Method == http.MethodPost {
		if _, ok := a.requireSession(w, r, true); !ok {
			return
		}
		a.logout(w, r)
		return
	}
	if resource, ok := strings.CutPrefix(r.URL.Path, "/api/node/"); ok {
		a.serveNodeRequest(w, r, resource)
		return
	}
	if _, ok := a.requireSession(w, r, r.Method != http.MethodGet); !ok {
		return
	}
	if r.URL.Path == "/api/nodes" || strings.HasPrefix(r.URL.Path, "/api/nodes/") {
		a.manageNodes(w, r)
		return
	}
	if r.Method == http.MethodGet && a.readMonitor(w, r, strings.TrimPrefix(r.URL.Path, "/api/")) {
		return
	}
	switch {
	case r.URL.Path == "/api/firewall" && r.Method == http.MethodPost:
		a.changeFirewall(w, r)
	case r.URL.Path == "/api/firewall/block-failed" && r.Method == http.MethodPost:
		a.blockFailedLoginIPs(w, r)
	case r.URL.Path == "/api/firewall/backend" && r.Method == http.MethodGet:
		a.firewallBackendStatus(w, r)
	case r.URL.Path == "/api/firewall/install" && r.Method == http.MethodPost:
		a.installFirewallPackage(w, r)
	case r.URL.Path == "/api/firewall/migrate" && r.Method == http.MethodPost:
		a.migrateFirewallBackend(w, r)
	case r.URL.Path == "/api/auto-block" && r.Method == http.MethodPost:
		a.changeAutoBlock(w, r)
	case r.URL.Path == "/api/whitelist" && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
		a.changeWhitelist(w, r)
	case r.URL.Path == "/api/update/check" && r.Method == http.MethodGet:
		a.checkUpdateHandler(w, r)
	case r.URL.Path == "/api/update/latest" && r.Method == http.MethodPost:
		a.updateLatest(w, r)
	case r.URL.Path == "/api/update/install" && r.Method == http.MethodPost:
		a.startUpdateHandler(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		writeError(w, http.StatusNotFound, "未找到请求的接口。")
	}
}

// Only expose local monitoring reads here. Node requests never relay to other nodes.
func (a *app) readMonitor(w http.ResponseWriter, r *http.Request, resource string) bool {
	switch resource {
	case "metrics":
		result, err := sampleMetrics(r.Context())
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return true
		}
		writeJSON(w, http.StatusOK, result)
	case "boot-history":
		result := collectBootHistory(r.Context())
		a.mu.Lock()
		result.AutoBlock = a.autoBlock
		a.mu.Unlock()
		writeJSON(w, http.StatusOK, result)
	case "login-history":
		result := collectLoginHistory(r.Context())
		a.fillAutoBlockStatus(&result)
		writeJSON(w, http.StatusOK, result)
	case "firewall":
		state := a.firewallStatus(r)
		writeJSON(w, http.StatusOK, state)
	case "service-logs":
		writeJSON(w, http.StatusOK, collectServiceLogs(r.Context()))
	case "whitelist":
		writeJSON(w, http.StatusOK, trustedIPFile{Addresses: a.trustedIPList()})
	case "update/status":
		writeJSON(w, http.StatusOK, a.getUpdateState())
	default:
		return false
	}
	return true
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		writeError(w, http.StatusForbidden, "请求来源无效。")
		return
	}
	clientIP := a.clientIP(r)
	ip := clientIP.String()
	a.mu.Lock()
	failure := a.failures[ip]
	if time.Now().Before(failure.blockedTo) {
		a.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, "登录尝试过多，请稍后再试。")
		return
	}
	a.mu.Unlock()
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "登录信息无效。")
		return
	}
	got := sha256.Sum256([]byte(body.Password))
	wantUser, gotUser := []byte(a.cfg.username), []byte(body.Username)
	usernameOK := len(wantUser) == len(gotUser) && subtle.ConstantTimeCompare(wantUser, gotUser) == 1
	passwordOK := subtle.ConstantTimeCompare(a.cfg.passwordHash[:], got[:]) == 1
	if !usernameOK || !passwordOK {
		a.recordFailure(ip)
		writeError(w, http.StatusUnauthorized, "用户名或密码不正确。")
		return
	}
	a.mu.Lock()
	delete(a.failures, ip)
	a.mu.Unlock()
	token, err := randomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "无法创建登录会话。")
		return
	}
	csrf, err := randomToken(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "无法创建安全令牌。")
		return
	}
	a.firewallMu.Lock()
	a.mu.Lock()
	for key, session := range a.sessions {
		if time.Now().After(session.expiresAt) {
			delete(a.sessions, key)
		}
	}
	if len(a.sessions) >= 4096 {
		a.mu.Unlock()
		a.firewallMu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "当前登录会话较多，请稍后再试。")
		return
	}
	a.sessions[token] = webSession{csrf: csrf, expiresAt: time.Now().Add(sessionTTL), clientIP: clientIP}
	a.mu.Unlock()
	a.rememberProtectedClientLocked(clientIP)
	a.firewallMu.Unlock()
	a.scheduleAutoCheck()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: a.cfg.secureCookie, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "csrf": csrf, "username": a.cfg.username})
}

func (a *app) recordFailure(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if len(a.failures) >= 4096 {
		for key, old := range a.failures {
			if now.Sub(old.updatedAt) > 15*time.Minute {
				delete(a.failures, key)
			}
		}
		if len(a.failures) >= 8192 {
			for key := range a.failures {
				delete(a.failures, key)
				break
			}
		}
	}
	f := a.failures[ip]
	if !f.updatedAt.IsZero() && now.Sub(f.updatedAt) > 15*time.Minute || !f.blockedTo.IsZero() && !now.Before(f.blockedTo) {
		f = loginFailure{}
	}
	f.count++
	f.updatedAt = now
	if f.count >= 8 {
		f.blockedTo = now.Add(15 * time.Minute)
	}
	a.failures[ip] = f
}

func (a *app) session(r *http.Request) (webSession, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || len(cookie.Value) < 40 {
		return webSession{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[cookie.Value]
	if !ok || time.Now().After(s.expiresAt) {
		delete(a.sessions, cookie.Value)
		return webSession{}, false
	}
	return s, true
}

func (a *app) requireSession(w http.ResponseWriter, r *http.Request, csrf bool) (webSession, bool) {
	s, ok := a.session(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "登录状态已失效，请重新登录。")
		return webSession{}, false
	}
	if csrf {
		provided := r.Header.Get("X-CSRF-Token")
		good := len(provided) == len(s.csrf) && subtle.ConstantTimeCompare([]byte(provided), []byte(s.csrf)) == 1
		if !good || !a.sameOrigin(r) {
			writeError(w, http.StatusForbidden, "安全校验失败，请刷新页面后重试。")
			return webSession{}, false
		}
	}
	return s, true
}

func (a *app) sameOrigin(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	} else if a.isTrustedProxy(remoteAddrIP(r.RemoteAddr)) && r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return strings.EqualFold(origin, scheme+"://"+r.Host)
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, cookie.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: a.cfg.secureCookie, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *app) isTrustedProxy(ip netip.Addr) bool {
	for _, p := range a.cfg.trustedProxy {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *app) clientIP(r *http.Request) netip.Addr {
	peer := remoteAddrIP(r.RemoteAddr)
	if !a.isTrustedProxy(peer) {
		return peer
	}
	chain := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(chain) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if !a.isTrustedProxy(ip) {
			return ip
		}
	}
	return peer
}

func remoteAddrIP(value string) netip.Addr {
	host, _, err := net.SplitHostPort(value)
	if err != nil {
		host = value
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return ip.Unmap()
	}
	return netip.Addr{}
}

func (a *app) changeAutoBlock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "自动封禁设置无效。")
		return
	}
	a.firewallMu.Lock()
	if err := saveAutoBlock(a.cfg.dataDirectory, body.Enabled); err != nil {
		a.firewallMu.Unlock()
		writeError(w, http.StatusInternalServerError, "设置未能保存到数据目录。")
		return
	}
	a.mu.Lock()
	a.autoBlock = body.Enabled
	if body.Enabled {
		a.autoError = ""
		a.autoMessage = "自动封禁已开启，后台检查正在运行。"
	} else {
		a.autoMessage = "自动封禁已关闭。"
	}
	a.mu.Unlock()
	a.firewallMu.Unlock()
	if body.Enabled {
		a.scheduleAutoCheck()
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": body.Enabled, "message": map[bool]string{
		true: "自动封禁已开启，后台检查正在运行。", false: "自动封禁已关闭。",
	}[body.Enabled]})
}

// Keep one pending check when many sshd lines arrive during a firewall operation.
func (a *app) scheduleAutoCheck() {
	select {
	case a.autoWake <- struct{}{}:
	default:
	}
}

func (a *app) followSSHFailures() {
	cmd := exec.Command("journalctl", "--system", "--follow", "--lines=0", "--no-pager",
		"-o", "cat", "-t", "sshd", "-t", "sshd-session", "-t", "sshd-auth")
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return
	}
	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "Failed ") || sshInvalid.MatchString(line) || sshPAM.MatchString(line) {
			a.scheduleAutoCheck()
		}
	}
	_ = out.Close()
	_ = cmd.Wait()
}

func (a *app) autoBlockLoop() {
	go func() {
		for {
			a.followSSHFailures()
			// The periodic check also covers hosts without a usable journal.
			time.Sleep(30 * time.Second)
		}
	}()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	a.runAutoBlockCheck()
	for {
		select {
		case <-ticker.C:
		case <-a.autoWake:
			// Coalesce messages from one authentication attempt before parsing the journal.
			time.Sleep(750 * time.Millisecond)
		}
		a.runAutoBlockCheck()
	}
}

func (a *app) runAutoBlockCheck() {
	a.mu.Lock()
	if !a.autoBlock {
		a.autoMessage = "自动封禁已关闭。"
		a.mu.Unlock()
		return
	}
	clients := a.activeClientIPsLocked()
	a.autoCheck = time.Now()
	a.autoMessage = "后台正在检查 SSH 登录记录和防火墙状态。"
	a.autoError = ""
	a.mu.Unlock()
	finish := func(message, failure string) {
		a.mu.Lock()
		a.autoMessage = message
		a.autoError = failure
		a.autoCheck = time.Now()
		a.mu.Unlock()
		if failure != "" {
			log.Printf("自动封禁检查失败：%s", failure)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	history := collectLoginHistory(ctx)
	if strings.HasPrefix(history.Notice, "无法读取 SSH 系统日志") {
		finish("无法读取 SSH 登录记录。", history.Notice)
		return
	}
	if len(history.Suspects) == 0 {
		finish("日志样本中暂无累计失败 3 次的来源。", "")
		return
	}
	var clientIP netip.Addr
	if len(clients) > 0 {
		clientIP = clients[0]
	}
	state := a.firewallStatusFor(clientIP, clients)
	if !state.Active {
		message := state.Notice
		if message == "" {
			message = "防火墙当前不可用。"
		}
		finish("防火墙未就绪，尚未执行自动封禁。", message)
		return
	}
	if state.ServerIP == "" {
		finish("无法确认服务器地址，已跳过自动封禁。", "服务器当前没有可用的非回环 IP 地址。")
		return
	}
	// Avoid querying the firewall again for each address that already has a rule.
	skip := make(map[string]bool, len(state.ProtectedIPs)+len(state.Rules))
	for _, ip := range state.ProtectedIPs {
		skip[ip] = true
	}
	for _, rule := range state.Rules {
		skip[rule.Source] = true
	}
	var eligible []BruteForceSource
	for _, item := range history.Suspects {
		if item.AutoEligible && !skip[item.Source] {
			eligible = append(eligible, item)
		}
	}
	if len(eligible) == 0 {
		finish("暂无需要新增封禁的来源。已跳过受保护和已封禁地址。", "")
		return
	}
	a.mu.Lock()
	cursor := a.autoCursor
	a.mu.Unlock()
	start := 0
	for i, item := range eligible {
		if item.Source == cursor {
			start = (i + 1) % len(eligible)
			break
		}
	}
	eligible = append(append([]BruteForceSource(nil), eligible[start:]...), eligible[:start]...)
	blocked, skipped := 0, 0
	for i, item := range eligible {
		a.mu.Lock()
		enabled := a.autoBlock
		a.mu.Unlock()
		if !enabled {
			finish("自动封禁已关闭。", "")
			return
		}
		if i >= 64 || blocked >= 16 {
			skipped += len(eligible) - i
			if blocked > 0 {
				a.scheduleAutoCheck()
			}
			break
		}
		a.mu.Lock()
		a.autoCursor = item.Source
		a.mu.Unlock()
		changed, err := a.blockAutomatically(item.Source, clients)
		if err != nil {
			finish("本轮自动封禁中断，部分 IP 可能已经处理。", err.Error())
			return
		}
		if changed {
			blocked++
		} else {
			skipped++
		}
	}
	if skipped > 0 {
		finish("本轮新增封禁 "+strconv.Itoa(blocked)+" 个，跳过 "+strconv.Itoa(skipped)+" 个。其余符合条件来源会在后续轮次检查。", "")
		return
	}
	finish("本轮已自动封禁 "+strconv.Itoa(blocked)+" 个 IP。", "")
}

func (a *app) activeClientIPsLocked() []netip.Addr {
	now := time.Now()
	var clients []netip.Addr
	seen := map[netip.Addr]bool{}
	for ip, lastSeen := range a.protectedClients {
		if now.Sub(lastSeen) > 90*24*time.Hour {
			delete(a.protectedClients, ip)
			continue
		}
		ip = ip.Unmap()
		if ip.IsValid() && !seen[ip] {
			clients = append(clients, ip)
			seen[ip] = true
		}
	}
	for token, session := range a.sessions {
		if now.After(session.expiresAt) {
			delete(a.sessions, token)
			continue
		}
		ip := session.clientIP.Unmap()
		if ip.IsValid() && !seen[ip] {
			clients = append(clients, ip)
			seen[ip] = true
		}
	}
	return clients
}

func (a *app) rememberProtectedClient(ip netip.Addr) {
	a.firewallMu.Lock()
	defer a.firewallMu.Unlock()
	a.rememberProtectedClientLocked(ip)
}

// rememberProtectedClientLocked must be called while firewallMu is held so a
// concurrent automatic block cannot use a snapshot from before this login.
func (a *app) rememberProtectedClientLocked(ip netip.Addr) {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return
	}
	a.mu.Lock()
	if a.protectedClients == nil {
		a.protectedClients = map[netip.Addr]time.Time{}
	}
	a.protectedClients[ip] = time.Now()
	if len(a.protectedClients) > 32 {
		var oldest netip.Addr
		var oldestAt time.Time
		for address, seenAt := range a.protectedClients {
			if oldestAt.IsZero() || seenAt.Before(oldestAt) {
				oldest, oldestAt = address, seenAt
			}
		}
		delete(a.protectedClients, oldest)
	}
	values := make(map[string]time.Time, len(a.protectedClients))
	for address, seenAt := range a.protectedClients {
		values[address.String()] = seenAt
	}
	a.mu.Unlock()
	if err := saveProtectedClients(a.cfg.dataDirectory, values); err != nil {
		log.Printf("无法保存受保护的管理地址：%v", err)
	}
}

func appendUniqueAddrs(values []netip.Addr, more []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]bool, len(values)+len(more))
	result := make([]netip.Addr, 0, len(values)+len(more))
	for _, ip := range append(values, more...) {
		ip = ip.Unmap()
		if ip.IsValid() && !seen[ip] {
			seen[ip] = true
			result = append(result, ip)
		}
	}
	return result
}

func loadProtectedClients(directory string) map[netip.Addr]time.Time {
	result := map[netip.Addr]time.Time{}
	data, err := os.ReadFile(filepath.Join(directory, "protected-clients.json"))
	if err != nil {
		return result
	}
	var values map[string]time.Time
	if json.Unmarshal(data, &values) != nil {
		return result
	}
	now := time.Now()
	for value, seenAt := range values {
		ip, err := netip.ParseAddr(value)
		if err == nil && ip.Zone() == "" && !seenAt.After(now.Add(5*time.Minute)) && now.Sub(seenAt) <= 90*24*time.Hour {
			result[ip.Unmap()] = seenAt
		}
	}
	return result
}

func saveProtectedClients(directory string, values map[string]time.Time) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(values)
	if err != nil {
		return err
	}
	path := filepath.Join(directory, "protected-clients.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (a *app) fillAutoBlockStatus(history *LoginHistory) {
	a.mu.Lock()
	defer a.mu.Unlock()
	history.AutoBlock = a.autoBlock
	history.AutoBlockCheckedAt = ""
	if !a.autoCheck.IsZero() {
		history.AutoBlockCheckedAt = a.autoCheck.In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05")
	}
	history.AutoBlockMessage = a.autoMessage
	history.AutoBlockError = a.autoError
}

func randomToken(size int) (string, error) {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func loadAutoBlock(directory string) bool {
	data, err := os.ReadFile(filepath.Join(directory, "auto-block.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true
		}
		return false
	}
	var value struct {
		Enabled bool `json:"enabled"`
	}
	if json.Unmarshal(data, &value) != nil {
		return false
	}
	return value.Enabled
}

func saveAutoBlock(directory string, enabled bool) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(struct {
		Enabled bool `json:"enabled"`
	}{enabled})
	if err != nil {
		return err
	}
	path := filepath.Join(directory, "auto-block.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
