package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUIAfterUpgrade(t *testing.T) {
	web, err := fs.Sub(webFiles, "web")
	if err != nil {
		t.Fatal(err)
	}
	var previous string
	for _, build := range []string{"11", "12"} {
		ui, err := staticHandler(web, build)
		if err != nil {
			t.Fatal(err)
		}
		get := func(path string, want int) string {
			t.Helper()
			w := httptest.NewRecorder()
			ui.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if w.Code != want || want == 200 && w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("GET %s: status %d, cache policy %q", path, w.Code, w.Header().Get("Cache-Control"))
			}
			return w.Body.String()
		}
		index := get("/", 200)
		if index == previous || get("/index.html", 200) != index || get("/console", 200) != index {
			t.Fatal("entry pages do not reference the current release")
		}
		previous = index
		for _, name := range []string{"app.js", "style.css"} {
			path := "/assets/" + build + "/" + name
			asset, err := fs.ReadFile(web, name)
			if err != nil || !strings.Contains(index, `"`+path+`"`) || get(path, 200) != string(asset) || get("/"+name, 200) != string(asset) {
				t.Fatalf("entry page must load the embedded %s from its versioned URL and keep old links usable", name)
			}
		}
		get("/assets/"+build+"/missing.js", 404)
		get("/api/unknown", 404)
	}
}

func TestParseLoginAttemptsDeduplicatesInvalidUserPrefix(t *testing.T) {
	input := strings.Join([]string{
		"2026-12-18T08:51:00Z host sshd[91]: Invalid user admin from 192.0.2.10 port 5001",
		"2026-12-18T08:51:01Z host sshd[91]: Failed password for invalid user admin from 192.0.2.10 port 5001 ssh2",
	}, "\n")
	rows := parseLoginAttempts(input, time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), 200)
	if len(rows) != 1 || rows[0].Result != "invalid" || rows[0].Source != "192.0.2.10" {
		t.Fatalf("unexpected merged login rows: %#v", rows)
	}
}

func TestFailedLoginIPsAreUniqueAndExcludeSuccessfulOrInvalidSources(t *testing.T) {
	attempts := []LoginAttempt{
		{Source: "198.51.100.10", Result: "failed"},
		{Source: "198.51.100.10", Result: "invalid"},
		{Source: "198.51.100.11", Result: "accepted"},
		{Source: "127.0.0.1", Result: "failed"},
		{Source: "not-an-ip", Result: "failed"},
		{Source: "2001:db8::10", Result: "invalid"},
	}
	want := []string{"198.51.100.10", "2001:db8::10"}
	if got := failedLoginIPs(attempts); !slices.Equal(got, want) {
		t.Fatalf("unexpected failed login sources: got %v, want %v", got, want)
	}
}

func TestFailedLoginBlockIsAnAllowedManagedNodeAction(t *testing.T) {
	if !nodeActionAllowed("firewall/block-failed") {
		t.Fatal("managed remote nodes must allow the failed-login batch block action")
	}
}

func TestThirdSSHFailureQualifiesPerIP(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	lines := []string{
		"2026-12-18T08:10:00Z host sshd[31]: Failed password for root from 192.0.2.20 port 5001 ssh2",
		"2026-12-18T08:20:00Z host sshd[32]: Accepted publickey for admin from 192.0.2.20 port 5002 ssh2",
		"2026-12-18T08:30:00Z host sshd[33]: Invalid user user from 192.0.2.20 port 5003",
		"2026-12-18T08:30:01Z host sshd[33]: Failed password for invalid user user from 192.0.2.20 port 5003 ssh2",
		"2026-12-18T08:40:00Z host sshd[34]: Failed password for admin from 192.0.2.21 port 5004 ssh2",
	}
	check := func() []BruteForceSource {
		return detectBruteForce(parseLoginAttempts(strings.Join(lines, "\n"), now, 200), now)
	}
	if groups := check(); len(groups) != 0 {
		t.Fatalf("two failures, duplicate invalid log or another IP caused a block: %#v", groups)
	}
	lines = append(lines, "2026-12-18T08:59:59Z host sshd[35]: Failed password for admin from 192.0.2.20 port 5005 ssh2")
	groups := check()
	if len(groups) != 1 || groups[0].Source != "192.0.2.20" || !groups[0].AutoEligible || groups[0].Failures != 3 || groups[0].Successes != 1 || groups[0].Peak != 1 {
		t.Fatalf("third failure must qualify even with a success and spread-out attempts: %#v", groups)
	}
}

func TestWhitelistSyncIsAdditiveAndAtomic(t *testing.T) {
	dir := t.TempDir()
	a := &app{cfg: config{dataDirectory: dir}, whitelistedIPs: map[netip.Addr]bool{netip.MustParseAddr("192.0.2.45"): true}}
	syncList := func(ips []string, status, added int) {
		t.Helper()
		body, err := json.Marshal(trustedIPFile{Addresses: ips})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		a.syncWhitelist(w, httptest.NewRequest("POST", "/api/node/whitelist/sync", bytes.NewReader(body)))
		var result struct{ Added int }
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Added != added {
			t.Fatalf("unexpected merge response %d: %s", w.Code, w.Body.String())
		}
	}
	values := []string{"192.0.2.46", "::ffff:192.0.2.46", "2001:db8::1"}
	syncList(values, 200, 2)
	syncList(values, 200, 0)
	syncList([]string{"192.0.2.12", "invalid"}, 400, 0)
	full := make([]string, maxTrustedIPs)
	for i := range full {
		full[i] = fmt.Sprintf("2001:db8:1::%x", i+1)
	}
	syncList(full, 409, 0)
	reloaded := &app{whitelistedIPs: loadTrustedIPs(dir)}
	want := []string{"192.0.2.45", "192.0.2.46", "2001:db8::1"}
	if !slices.Equal(reloaded.trustedIPList(), want) || !slices.Equal(a.trustedIPList(), want) {
		t.Fatalf("partial merge or local addresses lost: %v", a.trustedIPList())
	}
}

func TestHistoricalBruteForceFailuresRemainAutoEligibleAtStartup(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	var logs []string
	for i := range 5 {
		stamp := now.Add(-24*time.Hour - time.Duration(5-i)*time.Minute).Format(time.RFC3339)
		logs = append(logs, stamp+" host sshd["+string(rune('1'+i))+"]: Failed password for root from 192.0.2.21 port 5001 ssh2")
	}
	rows := parseLoginAttempts(strings.Join(logs, "\n"), now, 200)
	groups := detectBruteForce(rows, now)
	if len(groups) != 1 || groups[0].RecentFailures != 0 || !groups[0].AutoEligible {
		t.Fatalf("historical brute-force bursts should be blocked on startup, got %#v", groups)
	}
}

func TestInvalidAccountFailuresAreEligibleForAutomaticBlocking(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	var logs []string
	for i := range 5 {
		stamp := now.Add(-time.Duration(5-i) * time.Minute).Format(time.RFC3339)
		logs = append(logs, stamp+" host sshd["+string(rune('1'+i))+"]: Failed password for invalid user root from 192.0.2.30 port 5001 ssh2")
	}
	rows := parseLoginAttempts(strings.Join(logs, "\n"), now, 200)
	if len(rows) != 5 {
		t.Fatalf("expected five invalid-account failures, got %#v", rows)
	}
	for _, row := range rows {
		if row.Result != "invalid" {
			t.Fatalf("invalid account was parsed as %q", row.Result)
		}
	}
	groups := detectBruteForce(rows, now)
	if len(groups) != 1 || groups[0].RecentFailures != 5 || !groups[0].AutoEligible {
		t.Fatalf("invalid-account attempts should qualify for auto-block, got %#v", groups)
	}
}

func TestAutoBlockDefaultsOnButHonorsSavedOffSetting(t *testing.T) {
	directory := t.TempDir()
	if !loadAutoBlock(directory) {
		t.Fatal("missing preference should default auto-block to enabled")
	}
	if err := saveAutoBlock(directory, false); err != nil {
		t.Fatal(err)
	}
	if loadAutoBlock(directory) {
		t.Fatal("an explicit disabled preference should survive restart")
	}
}

func TestUpdateStatusIsAvailableWithoutTokenConfiguration(t *testing.T) {
	state := (&app{}).getUpdateState()
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if state.Current != appBuild || strings.Contains(string(encoded), "configured") {
		t.Fatalf("update status should only report the current build: %s", encoded)
	}

	csrf := "csrf-test-token"
	sessionID := strings.Repeat("a", 64)
	app := &app{
		cfg:      config{username: "admin"},
		sessions: map[string]webSession{sessionID: {csrf: csrf, expiresAt: time.Now().Add(time.Hour)}},
		failures: map[string]loginFailure{},
	}
	request := httptest.NewRequest(http.MethodPost, "/api/update/token", strings.NewReader(`{"token":"unused"}`))
	request.Host = "example.test"
	request.Header.Set("Origin", "http://example.test")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionID})
	response := httptest.NewRecorder()
	app.api(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("removed token API should not be available, got %d", response.Code)
	}
}

func TestDiscardLegacyUpdateTokens(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{"github-token", "github-token.tmp"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("obsolete credential"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := discardLegacyUpdateTokens(directory); err != nil {
		t.Fatalf("legacy credential cleanup failed: %v", err)
	}
	for _, name := range []string{"github-token", "github-token.tmp"} {
		if _, err := os.Stat(filepath.Join(directory, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("legacy credential file %s remains, stat error: %v", name, err)
		}
	}
}

func TestLatestPublicReleaseRequestDoesNotUseAuthorization(t *testing.T) {
	archName, err := updateAssetName(runtime.GOARCH)
	if err != nil {
		t.Skip(err.Error())
	}
	var gotAuthorization string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthorization = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"tag_name":"latest","body":"Release notes\n<!-- server-monitor updater\nbuild=2\n-->","assets":[{"id":1234,"name":%q,"size":1,"url":"https://api.github.com/repos/FistBaoZi/server-monitor/releases/assets/1234","digest":"sha256:%s"}]}`, archName, strings.Repeat("a", 64))
	}))
	defer server.Close()

	state, _, err := latestReleaseAt(context.Background(), "1", server.URL)
	if err != nil {
		t.Fatalf("public Release check failed: %v", err)
	}
	if gotAuthorization != "" {
		t.Fatalf("public Release request unexpectedly sent Authorization: %q", gotAuthorization)
	}
	if !state.Available || state.Latest != "2" {
		t.Fatalf("expected newer public Release, got %#v", state)
	}
}

func TestUpdateAssetMetadataIsStrict(t *testing.T) {
	validDigest := "sha256:" + strings.Repeat("a", 64)
	validURL := "https://api.github.com/repos/FistBaoZi/server-monitor/releases/assets/1234"
	if !validGitHubAssetURL(validURL, 1234) || !validGitHubDigest(validDigest) {
		t.Fatal("valid release asset metadata was rejected")
	}
	for _, value := range []string{
		"http://api.github.com/repos/FistBaoZi/server-monitor/releases/assets/1234",
		"https://attacker.example/repos/FistBaoZi/server-monitor/releases/assets/1234",
		"https://api.github.com/repos/other/repo/releases/assets/1234",
	} {
		if validGitHubAssetURL(value, 1234) {
			t.Errorf("unsafe asset URL accepted: %s", value)
		}
	}
	if validGitHubDigest("sha256:bad") {
		t.Fatal("invalid digest should be rejected")
	}
	badRedirect, _ := url.Parse("https://attacker.example/file")
	goodRedirect, _ := url.Parse("https://release-assets.githubusercontent.com/file")
	if validAssetRedirect(badRedirect) || !validAssetRedirect(goodRedirect) {
		t.Fatal("asset redirect host validation failed")
	}
}

func TestUpdateArchiveExtractionRejectsBadELFAndTraversal(t *testing.T) {
	makeArchive := func(name string) []byte {
		var buffer bytes.Buffer
		compressed := gzip.NewWriter(&buffer)
		archive := tar.NewWriter(compressed)
		payload := []byte("not an ELF executable")
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(payload)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		if err := compressed.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.Bytes()
	}
	_, err := extractLinuxBinary(makeArchive("server-monitor/dist/server-monitor-linux-amd64"), "amd64")
	if err == nil || !strings.Contains(err.Error(), "ELF") {
		t.Fatalf("invalid executable should fail ELF validation, got %v", err)
	}
	_, err = extractLinuxBinary(makeArchive("../server-monitor-linux-amd64"), "amd64")
	if err == nil || !strings.Contains(err.Error(), "路径") {
		t.Fatalf("path traversal should be rejected, got %v", err)
	}
}

func TestTrustedIPValidationAndPersistence(t *testing.T) {
	if _, err := validateTrustedIP("198.51.100.44"); err != nil {
		t.Fatalf("valid single IP rejected: %v", err)
	}
	for _, value := range []string{"198.51.100.0/24", "127.0.0.1", "::1", "224.0.0.1", "bad-ip"} {
		if _, err := validateTrustedIP(value); err == nil {
			t.Errorf("invalid trusted IP %q accepted", value)
		}
	}
	directory := t.TempDir()
	addresses := []string{"198.51.100.44", "2001:db8::44"}
	if err := saveTrustedIPs(directory, addresses); err != nil {
		t.Fatal(err)
	}
	loaded := loadTrustedIPs(directory)
	if len(loaded) != 2 || !loaded[netip.MustParseAddr("198.51.100.44")] || !loaded[netip.MustParseAddr("2001:db8::44")] {
		t.Fatalf("trusted addresses did not survive restart: %#v", loaded)
	}
}

func TestWhitelistAddAndRemovePersistsAndProtectsAddress(t *testing.T) {
	directory := t.TempDir()
	app := &app{cfg: config{dataDirectory: directory}, whitelistedIPs: map[netip.Addr]bool{}}
	ip := "198.51.100.45"
	add := httptest.NewRequest(http.MethodPost, "/api/whitelist", strings.NewReader(`{"ip":"`+ip+`"}`))
	add.RemoteAddr = "192.0.2.80:1234"
	response := httptest.NewRecorder()
	app.changeWhitelist(response, add)
	if response.Code != http.StatusOK {
		t.Fatalf("adding trusted IP failed: %d %s", response.Code, response.Body.String())
	}
	if _, ok := loadTrustedIPs(directory)[netip.MustParseAddr(ip)]; !ok {
		t.Fatal("trusted IP was not persisted")
	}
	state := app.firewallStatusFor(netip.Addr{}, nil)
	if !slices.Contains(state.ProtectedIPs, ip) {
		t.Fatalf("trusted IP is absent from protected firewall addresses: %#v", state.ProtectedIPs)
	}
	remove := httptest.NewRequest(http.MethodDelete, "/api/whitelist", strings.NewReader(`{"ip":"`+ip+`"}`))
	remove.RemoteAddr = add.RemoteAddr
	removed := httptest.NewRecorder()
	app.changeWhitelist(removed, remove)
	if removed.Code != http.StatusOK || len(loadTrustedIPs(directory)) != 0 {
		t.Fatalf("removing trusted IP failed: status=%d body=%s", removed.Code, removed.Body.String())
	}
}

func TestProtectedAdminIPSurvivesAppRestart(t *testing.T) {
	directory := t.TempDir()
	app := &app{cfg: config{dataDirectory: directory}}
	app.rememberProtectedClient(netip.MustParseAddr("198.51.100.27"))
	reloaded := loadProtectedClients(directory)
	if _, ok := reloaded[netip.MustParseAddr("198.51.100.27")]; !ok {
		t.Fatalf("protected management address was not saved: %#v", reloaded)
	}
}

func TestConcurrentProtectedAdminIPsArePersisted(t *testing.T) {
	directory := t.TempDir()
	app := &app{cfg: config{dataDirectory: directory}}
	var group sync.WaitGroup
	for i := 0; i < 12; i++ {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			address := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", index+1))
			app.rememberProtectedClient(address)
		}(i)
	}
	group.Wait()
	if got := len(loadProtectedClients(directory)); got != 12 {
		t.Fatalf("concurrent saves lost protected addresses, loaded %d of 12", got)
	}
}

func TestBlockIPValidation(t *testing.T) {
	for _, invalid := range []string{"127.0.0.1", "::1", "169.254.1.2", "224.0.0.1", "192.0.2.1/24", "bad address"} {
		if _, err := validateBlockIP(invalid); err == nil {
			t.Errorf("expected %q to be rejected", invalid)
		}
	}
	if got, err := validateBlockIP("2001:db8::1"); err != nil || got != "2001:db8::1" {
		t.Errorf("valid unicast IPv6 address rejected, got %q %v", got, err)
	}
	if got, err := validateBlockIP("10.20.30.40"); err != nil || got != "10.20.30.40" {
		t.Errorf("private unicast addresses can be targets, got %q %v", got, err)
	}
}

func TestLoginCreatesCSRFProtectedSession(t *testing.T) {
	password := "a-long-test-password-123"
	app := &app{cfg: config{username: "admin", passwordHash: sha256.Sum256([]byte(password)), secureCookie: false}, sessions: map[string]webSession{}, failures: map[string]loginFailure{}}
	request := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"username":"admin","password":"a-long-test-password-123"}`))
	request.RemoteAddr = "192.0.2.45:12000"
	request.Header.Set("Origin", "http://example.test")
	request.Host = "example.test"
	response := httptest.NewRecorder()
	app.api(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("login failed: status %d, body %s", response.Code, response.Body.String())
	}
	var result struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.CSRF == "" {
		t.Fatalf("missing CSRF token: %s", response.Body.String())
	}
	cookie := response.Result().Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected session cookie settings: %#v", cookie)
	}
	check := httptest.NewRequest(http.MethodPost, "/api/logout", strings.NewReader(`{}`))
	check.RemoteAddr = request.RemoteAddr
	check.Host = request.Host
	check.AddCookie(cookie)
	check.Header.Set("Origin", "http://example.test")
	check.Header.Set("X-CSRF-Token", "wrong")
	blocked := httptest.NewRecorder()
	app.api(blocked, check)
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("invalid CSRF token should be rejected, got %d", blocked.Code)
	}
	check.Header.Set("X-CSRF-Token", result.CSRF)
	allowed := httptest.NewRecorder()
	app.api(allowed, check)
	if allowed.Code != http.StatusOK {
		t.Fatalf("valid logout request failed, got %d", allowed.Code)
	}
}

func TestFailedLoginsAreRateLimitedByClientIP(t *testing.T) {
	app := &app{cfg: config{username: "admin", passwordHash: sha256.Sum256([]byte("real-password-long-enough"))}, sessions: map[string]webSession{}, failures: map[string]loginFailure{}}
	for i := 0; i < 8; i++ {
		request := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
		request.RemoteAddr = "192.0.2.88:10000"
		request.Host = "example.test"
		request.Header.Set("Origin", "http://example.test")
		response := httptest.NewRecorder()
		app.api(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, response.Code)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
	request.RemoteAddr = "192.0.2.88:10000"
	request.Host = "example.test"
	request.Header.Set("Origin", "http://example.test")
	response := httptest.NewRecorder()
	app.api(response, request)
	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("ninth attempt should be rate limited, got %d", response.Code)
	}
}

func TestTrustedProxyUsesFirstUntrustedHopFromRight(t *testing.T) {
	app := &app{cfg: config{trustedProxy: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	request := httptest.NewRequest(http.MethodGet, "http://example.test/api", nil)
	request.RemoteAddr = "10.0.0.5:8080"
	request.Header.Set("X-Forwarded-For", "203.0.113.8, 10.0.0.4")
	if got := app.clientIP(request); got.String() != "203.0.113.8" {
		t.Fatalf("unexpected client IP %q", got)
	}
}

func TestConvertUTCBootLineUsesBeijingTime(t *testing.T) {
	got := convertUTCBootLine("-1 2026-12-18 01:00:00 2026-12-18 01:30:00")
	want := "-1 2026-12-18 09:00:00 2026-12-18 09:30:00"
	if got != want {
		t.Fatalf("UTC boot time conversion got %q, want %q", got, want)
	}
}

func TestConvertLineTimeConvertsTimestampAnywhereInEvent(t *testing.T) {
	got := convertLineTime("reboot system boot 6.8.0 2026-12-18T01:00:00+0000 still running")
	want := "reboot system boot 6.8.0 2026-12-18 09:00:00 still running"
	if got != want {
		t.Fatalf("event timestamp conversion got %q, want %q", got, want)
	}
}

func TestFirewallRuleParserOnlyMarksOwnedCompleteIPRules(t *testing.T) {
	rules := parseUFWRules([]string{
		"Anywhere                   ALLOW IN   192.0.2.0/24",
		"Anywhere                   DENY IN     192.0.2.22              # monitor-web-block",
		"Anywhere                   DENY IN     192.0.2.22              # outside",
		"22/tcp                     DENY IN     192.0.2.23",
		"Anywhere                   DENY IN     192.0.2.24",
	})
	if len(rules) != 2 || rules[0].Managed || !rules[0].Shadowed || rules[1].Managed {
		t.Fatalf("unexpected parsed UFW rules: %#v", rules)
	}
}
