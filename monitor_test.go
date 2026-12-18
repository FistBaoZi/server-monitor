package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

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

func TestDetectBruteForceRequiresFiveFailuresInTenMinutesAndNoSuccessInSample(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	var logs []string
	for i := range 5 {
		stamp := now.Add(-time.Duration(5-i) * time.Minute).Format(time.RFC3339)
		logs = append(logs, stamp+" host sshd["+string(rune('1'+i))+"]: Failed password for root from 192.0.2.20 port 5001 ssh2")
	}
	rows := parseLoginAttempts(strings.Join(logs, "\n"), now, 200)
	group := detectBruteForce(rows, now)
	if len(group) != 1 || group[0].Peak != 5 || !group[0].AutoEligible {
		t.Fatalf("expected eligible source, got %#v", group)
	}
	rows = append(rows, LoginAttempt{Time: now.Add(-time.Minute).In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05"), User: "root", Source: "192.0.2.20", Result: "accepted"})
	group = detectBruteForce(rows, now)
	if len(group) != 1 || group[0].AutoEligible || group[0].Successes != 1 {
		t.Fatalf("successful source must not be auto-eligible, got %#v", group)
	}
	rows[len(rows)-1].Time = now.Add(-20 * time.Minute).In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02 15:04:05")
	group = detectBruteForce(rows, now)
	if len(group) != 1 || group[0].AutoEligible {
		t.Fatalf("a successful login in the sampled log should protect the source, got %#v", group)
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

func TestGitHubTokenIsStoredServerSideAndNeverReturned(t *testing.T) {
	directory := t.TempDir()
	token := "github_pat_" + strings.Repeat("A", 50)
	if !validGitHubToken(token) {
		t.Fatal("test token should be valid")
	}
	if err := saveGitHubToken(directory, token); err != nil {
		t.Fatal(err)
	}
	replacement := "github_pat_" + strings.Repeat("B", 50)
	if err := saveGitHubToken(directory, replacement); err != nil {
		t.Fatalf("token rotation failed: %v", err)
	}
	loaded, err := readGitHubToken(directory)
	if err != nil || loaded != replacement {
		t.Fatalf("saved token could not be read: %v", err)
	}
	state := (&app{cfg: config{dataDirectory: directory}}).getUpdateState()
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Configured || strings.Contains(string(encoded), token) || strings.Contains(string(encoded), replacement) {
		t.Fatalf("update state must report configuration without revealing token: %s", encoded)
	}
	if validGitHubToken("github_pat_bad token") || validGitHubToken("short") {
		t.Fatal("malformed GitHub token should be rejected")
	}
}

func TestUpdateTokenAPIRequiresAuthenticatedCSRFAndDoesNotEchoSecret(t *testing.T) {
	directory := t.TempDir()
	csrf := "csrf-test-token"
	sessionID := strings.Repeat("a", 64)
	app := &app{
		cfg:      config{username: "admin", dataDirectory: directory},
		sessions: map[string]webSession{sessionID: {csrf: csrf, expiresAt: time.Now().Add(time.Hour)}},
		failures: map[string]loginFailure{},
	}
	token := "github_pat_" + strings.Repeat("C", 48)
	request := httptest.NewRequest(http.MethodPost, "/api/update/token", strings.NewReader(`{"token":"`+token+`"}`))
	request.Host = "example.test"
	request.Header.Set("Origin", "http://example.test")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionID})
	response := httptest.NewRecorder()
	app.api(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), token) {
		t.Fatalf("token endpoint failed or revealed the secret: status=%d body=%s", response.Code, response.Body.String())
	}
	statusRequest := httptest.NewRequest(http.MethodGet, "/api/update/status", nil)
	statusRequest.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionID})
	statusRequest.Host = "example.test"
	statusResponse := httptest.NewRecorder()
	app.api(statusResponse, statusRequest)
	if statusResponse.Code != http.StatusOK || strings.Contains(statusResponse.Body.String(), token) || !strings.Contains(statusResponse.Body.String(), `"configured":true`) {
		t.Fatalf("update status did not safely report token configuration: %s", statusResponse.Body.String())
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

func TestPrivateGitHubLatestReleaseIntegration(t *testing.T) {
	token := os.Getenv("SERVER_MONITOR_TEST_GITHUB_TOKEN")
	if token == "" {
		t.Skip("set SERVER_MONITOR_TEST_GITHUB_TOKEN to run the private Release integration test")
	}
	if !validGitHubToken(token) {
		t.Fatal("integration test token has an invalid format")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	state, asset, err := latestPrivateRelease(ctx, token, "0")
	if err != nil {
		t.Fatalf("private latest Release check failed: %v", err)
	}
	if !state.Available || state.Latest == "" {
		t.Fatalf("expected a newer private Release, got %#v", state)
	}
	archive, err := downloadPrivateReleaseAsset(ctx, token, asset)
	if err != nil {
		t.Fatalf("private Release asset download failed: %v", err)
	}
	if _, err := extractLinuxBinary(archive, runtime.GOARCH); err != nil {
		t.Fatalf("private Release package validation failed: %v", err)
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
