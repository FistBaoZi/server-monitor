package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type nodeTestTransport func(*http.Request) (*http.Response, error)

func (rt nodeTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return rt(r)
}

const nodeAdminID = "local-browser-session-which-is-longer-than-40-characters"

func nodeTestApp(dir string) *app {
	return &app{
		cfg:      config{dataDirectory: dir},
		sessions: map[string]webSession{nodeAdminID: {csrf: "csrf", expiresAt: time.Now().Add(time.Hour)}},
	}
}

func nodeAdminCall(a *app, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://hub.example/api/nodes"+path, strings.NewReader(body))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: nodeAdminID})
	req.Header.Set("X-CSRF-Token", "csrf")
	req.Header.Set("Origin", "https://hub.example")
	w := httptest.NewRecorder()
	a.api(w, req)
	return w
}

func issueNodeToken(t *testing.T, a *app) string {
	t.Helper()
	w := nodeAdminCall(a, "POST", "/token", "{}")
	var result struct{ Token string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || !validNodeToken(result.Token) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("failed to issue node token, status %d", w.Code)
	}
	return result.Token
}

func TestNodeTokenIsReadOnlyAndRevocable(t *testing.T) {
	dir := t.TempDir()
	remote := nodeTestApp(dir)
	for _, method := range []string{"POST", "DELETE"} {
		r := httptest.NewRequest(method, "/api/nodes/token", nil)
		w := httptest.NewRecorder()
		remote.api(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatal("unauthenticated token administration allowed")
		}
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: nodeAdminID})
		w = httptest.NewRecorder()
		remote.api(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatal("missing CSRF credentials accepted")
		}
	}
	token := issueNodeToken(t, remote)
	file := filepath.Join(dir, "nodes.json")
	contents, err := os.ReadFile(file)
	if err != nil || strings.Contains(string(contents), token) {
		t.Fatal("local token stored in plaintext or config missing")
	}
	if info, err := os.Stat(file); err != nil || runtime.GOOS == "linux" && info.Mode().Perm() != 0600 {
		t.Fatal("unexpected node config permissions")
	}
	remote = nodeTestApp(dir)
	call := func(method, path, credential string, expected int) {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		remote.api(w, r)
		if w.Code != expected {
			t.Fatalf("%s %s returned %d, want %d", method, path, w.Code, expected)
		}
	}
	call("GET", "/api/node/whitelist", "", 401)
	call("GET", "/api/node/whitelist", token, 200)
	call("GET", "/api/nodes", token, 401)
	call("GET", "/api/node/nodes", token, 404)
	call("GET", "/api/node/update/check", token, 404)
	call("POST", "/api/node/firewall", token, 405)
	call("POST", "/api/node/update/install", token, 405)
	call("POST", "/api/firewall", token, 401)
	rotated := issueNodeToken(t, remote)
	call("GET", "/api/node/whitelist", token, 401)
	call("GET", "/api/node/whitelist", rotated, 200)
	if w := nodeAdminCall(remote, "DELETE", "/token", ""); w.Code != 200 {
		t.Fatalf("token revocation returned %d", w.Code)
	}
	call("GET", "/api/node/whitelist", rotated, 401)
}

func TestNodeLinkUsesOnlyStoredCredentials(t *testing.T) {
	remote := nodeTestApp(t.TempDir())
	remote.whitelistedIPs = map[netip.Addr]bool{netip.MustParseAddr("192.0.2.57"): true}
	token := issueNodeToken(t, remote)
	hubDir := t.TempDir()
	hub := nodeTestApp(hubDir)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.TLS == nil || r.Host != "remote.example.com:8443" || r.URL.RawQuery != "" || r.Method != "GET" || r.Header.Get("Cookie") != "" || r.Header.Get("X-CSRF-Token") != "" {
			t.Error("unexpected node request or forwarded browser credentials")
		}
		w.Header().Set("Set-Cookie", "untrusted=1")
		remote.api(w, r)
	}))
	defer server.Close()
	// Connect the test DNS name to the local TLS fixture. Keep certificate verification enabled.
	link := server.Client().Transport.(*http.Transport).Clone()
	defer link.CloseIdleConnections()
	link.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "remote.example.com:8443" {
			return nil, fmt.Errorf("unexpected node address %q", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	hub.nodeTransport = link
	call := func(method, path, body string, want int) string {
		t.Helper()
		w := nodeAdminCall(hub, method, path, body)
		if w.Code != want || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), token) {
			t.Fatalf("unexpected status or credentials in response to %s %s, status %d, want %d", method, path, w.Code, want)
		}
		return w.Body.String()
	}
	body := func(credential string) string {
		return fmt.Sprintf(`{"name":"异地","url":"https://REMOTE.example.com:8443/","token":"%s"}`, credential)
	}
	call("POST", "", body(strings.Repeat("f", 64)), 502)
	call("POST", "", body(token), 200)
	call("POST", "", body(token), 409)
	call("PUT", "/local", `{"name":"主节点"}`, 200)
	hub = nodeTestApp(hubDir)
	hub.nodeTransport = link
	var list struct {
		Local nodeInfo
		Nodes []nodeInfo
	}
	if err := json.Unmarshal([]byte(call("GET", "", "", 200)), &list); err != nil || list.Local.Name != "主节点" || len(list.Nodes) != 1 || list.Nodes[0].Name != "异地" || list.Nodes[0].URL != "https://remote.example.com:8443" || list.Nodes[0].ID == "" {
		t.Fatal("node settings not retained across restart")
	}
	path := "/" + list.Nodes[0].ID
	if !strings.Contains(call("GET", path+"/whitelist?ignored=value", "", 200), "192.0.2.57") {
		t.Fatal("wrong node data")
	}
	before := calls.Load()
	call("GET", path+"/nodes/token", "", 404)
	call("POST", path+"/firewall", "{}", 405)
	call("PUT", path, `{"name":"已改名"}`, 200)
	call("PUT", path, `{"name":"另一个","url":"https://other.example"}`, 400)
	if calls.Load() != before {
		t.Fatal("unexpected outbound request")
	}
	token = issueNodeToken(t, remote)
	call("GET", path+"/whitelist", "", 502)
	call("PUT", path, fmt.Sprintf(`{"name":"分站","token":"%s"}`, token), 200)
	call("GET", path+"/whitelist", "", 200)
	if !strings.Contains(call("GET", "", "", 200), "分站") {
		t.Fatal("missing new label")
	}
	call("DELETE", path, "", 200)
	call("GET", path+"/whitelist", "", 404)
	call("DELETE", "/local", "", 405)
}

func TestNodeOriginAndDialChecks(t *testing.T) {
	for _, value := range []string{"http://node.example", "https://user@node.example", "https://node.example/path", "https://node.example?key=123", "https://node.example#frag", "https://127.0.0.1", "https://[::1]", "https://169.254.169.254", "https://[fe80::1]", "https://localhost", "https://node.example:65536"} {
		if _, err := nodeOrigin(value); err == nil {
			t.Errorf("accepted %s", value)
		}
	}
	for _, addr := range []string{"[::1]:443", "[::ffff:127.0.0.1]:443", "169.254.169.254:80", "0.0.0.0:443", "[ff02::1]:80"} {
		if checkNodeAddress("tcp", addr, nil) == nil {
			t.Errorf("allowed dial to %s", addr)
		}
	}
	if url, err := nodeOrigin("https://192.168.100.8:443/"); err != nil || url != "https://192.168.100.8" {
		t.Fatal("private HTTPS endpoint rejected")
	}
}

func TestNodeRejectsRedirectsAndInvalidResponses(t *testing.T) {
	hub := nodeTestApp(t.TempDir())
	for _, tc := range []struct {
		status            int
		contentType, body string
	}{
		{302, "application/json", "{}"},
		{200, "text/html", `{"currentBuild":"12"}`},
		{200, "application/json", `{"error":"denied"}`},
		{200, "application/json", `{"currentBuild":"12"}[]`},
	} {
		requests := 0
		hub.nodeTransport = nodeTestTransport(func(r *http.Request) (*http.Response, error) {
			requests++
			w := httptest.NewRecorder()
			w.Header().Set("Location", "https://example.org/redirect")
			w.Header().Set("Content-Type", tc.contentType)
			w.WriteHeader(tc.status)
			w.WriteString(tc.body)
			return w.Result(), nil
		})
		w := nodeAdminCall(hub, "POST", "", fmt.Sprintf(`{"name":"未连接","url":"https://node.example","token":"%s"}`, strings.Repeat("a", 64)))
		if w.Code != 502 || requests != 1 || strings.Contains(w.Body.String(), "denied") {
			t.Fatalf("unsafe relay with status %d, calls %d", w.Code, requests)
		}
	}
	if strings.Contains(nodeAdminCall(hub, "GET", "", "").Body.String(), "未连接") {
		t.Fatal("failed connection persisted")
	}
}

func TestConcurrentNodeChangesPersist(t *testing.T) {
	hub := nodeTestApp(t.TempDir())
	hub.nodeTransport = nodeTestTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		writeJSON(w, 200, updateState{Current: "1"})
		return w.Result(), nil
	})
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			body := fmt.Sprintf(`{"name":"节点%d","url":"https://node%d.example","token":"%s"}`, i, i, strings.Repeat("a", 64))
			if w := nodeAdminCall(hub, "POST", "", body); w.Code != 200 {
				t.Errorf("add node %d returned %d", i, w.Code)
			}
		})
	}
	wg.Wait()
	settings, err := hub.readNodes()
	if err != nil || len(settings.Nodes) != 6 {
		t.Fatalf("missing concurrent edits, count %d error %v", len(settings.Nodes), err)
	}
}
