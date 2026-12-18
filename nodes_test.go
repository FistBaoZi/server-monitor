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
	for _, method := range []string{"POST", "PUT", "DELETE"} {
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
	call("POST", "/api/node/firewall", token, 403)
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
		if r.TLS == nil || r.Host != "remote.example.com:8443" || r.URL.RawQuery != "" || (r.Method != "GET" && r.Method != "POST") || r.Header.Get("Cookie") != "" || r.Header.Get("X-CSRF-Token") != "" {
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
	call("POST", path+"/firewall", "{}", 400)
	call("POST", path+"/firewall", `{"action":"unblock","ip":"192.0.2.12"}`, 400)
	call("POST", path+"/firewall", `{"action":"block","ip":"192.0.2.1"}`, 409)
	call("POST", path+"/whitelist/sync", `{"addresses":["192.0.2.55"]}`, 400)
	call("POST", path+"/update/latest", `{"build":"3"}`, 400)
	call("POST", path+"/nodes/token", "{}", 405)
	call("PUT", path, `{"name":"已改名"}`, 200)
	call("PUT", path, `{"name":"另一个","url":"https://other.example"}`, 400)
	if calls.Load() != before {
		t.Fatal("unexpected outbound request")
	}
	manage := func(enabled bool) {
		t.Helper()
		if w := nodeAdminCall(remote, "PUT", "/token", fmt.Sprintf(`{"management":%t}`, enabled)); w.Code != 200 {
			t.Fatalf("could not change node permission: %d", w.Code)
		}
	}
	checkStatus := func(enabled bool) {
		t.Helper()
		expected := fmt.Sprintf(`"management":%t`, enabled)
		status := call("GET", path+"/update/status", "", 200)
		if !strings.Contains(nodeAdminCall(remote, "GET", "", "").Body.String(), expected) || !strings.Contains(status, expected) || !strings.Contains(status, `"managementSupported":true`) {
			t.Fatal("management status differs between node and hub")
		}
	}
	checkStatus(false)
	hub.whitelistedIPs = map[netip.Addr]bool{netip.MustParseAddr("192.0.2.58"): true}
	call("POST", path+"/whitelist/sync", "{}", 502)
	if len(remote.trustedIPList()) != 1 {
		t.Fatal("read-only token changed remote whitelist")
	}
	manage(true)
	checkStatus(true)
	call("POST", path+"/firewall", `{"action":"block","ip":"192.0.2.57"}`, 502)
	before = calls.Load()
	call("POST", path+"/firewall", `{"action":"block","ip":"192.0.2.58"}`, 409)
	if calls.Load() != before {
		t.Fatal("hub forwarded a block of a trusted address")
	}
	for _, tc := range []struct {
		resource, body string
		want           int
	}{
		{"firewall", `{"action":"unblock","ip":"192.0.2.35"}`, 400},
		{"firewall", `{"action":"block","ip":"::ffff:192.0.2.1"}`, 409},
		{"whitelist/sync", `{"addresses":["::1"]}`, 400},
		{"update/latest", `{"build":"2"}`, 400},
		{"update/install", `{"build":"2"}`, 405},
		{"nodes/token", `{"management":true}`, 405},
	} {
		r := httptest.NewRequest("POST", "/api/node/"+tc.resource, strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		remote.api(w, r)
		if w.Code != tc.want {
			t.Errorf("direct remote %s returned %d, want %d", tc.resource, w.Code, tc.want)
		}
	}
	for i := 1; i >= 0; i-- {
		response := call("POST", path+"/whitelist/sync", "{}", 200)
		if !strings.Contains(response, fmt.Sprintf(`"added":%d`, i)) || strings.Join(remote.trustedIPList(), ",") != "192.0.2.57,192.0.2.58" {
			t.Fatal("whitelist merge should retain remote entries and skip duplicates")
		}
	}
	manage(false)
	checkStatus(false)
	call("POST", path+"/update/latest", "{}", 502)
	manage(true)
	token = issueNodeToken(t, remote)
	call("GET", path+"/whitelist", "", 502)
	call("PUT", path, fmt.Sprintf(`{"name":"分站","token":"%s"}`, token), 200)
	call("GET", path+"/whitelist", "", 200)
	checkStatus(false)
	if !strings.Contains(call("GET", "", "", 200), "分站") {
		t.Fatal("missing new label")
	}
	call("DELETE", path, "", 200)
	call("GET", path+"/whitelist", "", 404)
	call("DELETE", "/local", "", 405)
}

func TestNodeActionResults(t *testing.T) {
	hub := nodeTestApp(t.TempDir())
	hub.protectedClients = map[netip.Addr]time.Time{netip.MustParseAddr("192.0.2.31"): time.Now()}
	node := savedNode{nodeInfo: nodeInfo{ID: "remote", URL: "https://node.example"}, Token: strings.Repeat("a", 64)}
	if err := hub.writeNodes(nodeSettings{Nodes: []savedNode{node}}); err != nil {
		t.Fatal(err)
	}
	const block = `{"action":"block","ip":"192.0.2.14"}`
	const state = `{"host":"remote","active":true,"rules":[{"source":"192.0.2.14"}]}`
	const started = `{"started":true,"currentBuild":"1","latestBuild":"2","message":"更新中"}`
	for _, tc := range []struct {
		method, resource, body string
		status                 int
		response               string
		want                   int
	}{
		{"GET", "update/status", "", 200, `{"currentBuild":"12"}`, 200},
		{"GET", "firewall", "", 200, state, 200},
		{"POST", "firewall", block, 200, `{"state":` + state + `,"message":"已封禁"}`, 200},
		{"POST", "firewall", block, 200, `{"state":{"host":"remote","active":true,"rules":[{"source":"192.0.2.15"}]},"message":"已封禁"}`, 502},
		{"POST", "whitelist/sync", "{}", 200, `{"added":1,"message":"已同步"}`, 502},
		{"POST", "update/latest", "{}", 202, started, 202},
		{"POST", "update/latest", "{}", 200, started, 502},
		{"POST", "update/latest", "{}", 200, `{"started":false,"currentBuild":"2","latestBuild":"2","message":"已是最新"}`, 200},
		{"POST", "update/latest", "{}", 202, `{"started":true,"currentBuild":"2","latestBuild":"1","message":"更新中"}`, 502},
		{"POST", "update/latest", "{}", 405, `{}`, 502},
	} {
		hub.nodeTransport = nodeTestTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method != tc.method || r.URL.Path != "/api/node/"+tc.resource {
				t.Fatalf("unexpected node request %s %s", r.Method, r.URL.Path)
			}
			w := httptest.NewRecorder()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.status)
			w.WriteString(tc.response)
			return w.Result(), nil
		})
		w := nodeAdminCall(hub, tc.method, "/remote/"+tc.resource, tc.body)
		if w.Code != tc.want {
			t.Errorf("%s %s returned %d, want %d for %s", tc.method, tc.resource, w.Code, tc.want, tc.response)
		}
		if tc.resource == "firewall" && tc.want == 200 && !strings.Contains(w.Body.String(), `"192.0.2.31"`) {
			t.Error("missing protected hub client in firewall state")
		}
		if tc.resource == "update/status" && !strings.Contains(w.Body.String(), `"managementSupported":false`) {
			t.Error("legacy node mistakenly marked as capable of remote management")
		}
	}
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
