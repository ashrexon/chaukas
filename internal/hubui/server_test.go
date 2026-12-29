package hubui

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ashrexon/chaukas/internal/audit"
)

type testRetention struct {
	schedules int
	cancels   int
	path      string
	deadline  time.Time
	err       error
}

func (m *testRetention) Schedule(path string, deadline time.Time) error {
	m.schedules++
	m.path, m.deadline = path, deadline
	return m.err
}
func (m *testRetention) Cancel(string) error { m.cancels++; return m.err }

func TestLoopbackHostOriginAndCSRF(t *testing.T) {
	server, address, err := Start(Config{DataPath: t.TempDir() + "/audit.enc", Passphrase: "fake-training-passphrase", Open: false, Retention: &testRetention{}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	response, err := http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET status %d", response.StatusCode)
	}
	if !strings.Contains(response.Header.Get("Content-Security-Policy"), "default-src 'none'") || response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("local hub browser security headers missing")
	}
	body, _ := io.ReadAll(response.Body)
	match := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindSubmatch(body)
	if len(match) != 2 {
		t.Fatal("CSRF token missing from local page")
	}
	csrf := string(match[1])
	cookie := response.Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("hub session cookie lacks HttpOnly/SameSite protections")
	}
	parsed, _ := url.Parse(address)
	post := func(origin, token string) int {
		form := url.Values{"csrf": {token}}
		request, _ := http.NewRequest(http.MethodPost, parsed.String()+"delete", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", origin)
		request.AddCookie(cookie)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		io.Copy(io.Discard, response.Body)
		return response.StatusCode
	}
	if got := post("https://evil.invalid", csrf); got != http.StatusForbidden {
		t.Fatalf("foreign Origin got %d", got)
	}
	if got := post(server.origin, "bad-token"); got != http.StatusForbidden {
		t.Fatalf("bad CSRF got %d", got)
	}
	if got := post(server.origin, csrf); got != http.StatusOK {
		t.Fatalf("valid local form got %d", got)
	}
	request, _ := http.NewRequest(http.MethodGet, address, nil)
	request.Host = strings.Replace(parsed.Host, "127.0.0.1", "localhost", 1)
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("rebinding Host got %d", response.StatusCode)
	}
}

func TestHostileResultTextIsEscaped(t *testing.T) {
	v := view{Token: "token", HasAudit: true, Details: audit.AuditDetails{Office: "Sample"}, Results: []audit.Pending{{ID: "0123456789abcdef", Result: audit.Result{Version: 1, Hostname: `<script>alert("x")</script>`, OS: "Linux", Privilege: "normal", Checks: []audit.Check{{ID: "os_release", Status: "observed", Detail: `<img src=x onerror=alert(1)>`, Source: `<script>fake source</script>`, ReadAt: time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)}}}}}}
	var out strings.Builder
	if err := page.Execute(&out, v); err != nil {
		t.Fatal(err)
	}
	html := out.String()
	if strings.Contains(html, `<script>alert`) || strings.Contains(html, `<img src=x`) {
		t.Fatal("hostile result was emitted as markup")
	}
	if !strings.Contains(html, "&lt;script&gt;") || !strings.Contains(html, "&lt;img") {
		t.Fatal("hostile result was not visibly escaped")
	}
	if !strings.Contains(html, "Read from:") || !strings.Contains(html, "device-reported read at 2026-12-29 00:00:00 UTC") || !strings.Contains(html, "Administrator required: no") || !strings.Contains(html, "&lt;script&gt;fake source") {
		t.Fatal("per-check provenance was not shown as escaped source, device-reported time, and admin requirement")
	}
	if !strings.Contains(html, "deletion waits until that user signs in") || !strings.Contains(html, "chaukas cleanup") {
		t.Fatal("Windows delayed cleanup and immediate cleanup command were not shown")
	}
}

func TestAuditPDFRequiresLocalSessionAndIsEncrypted(t *testing.T) {
	server, address, err := Start(Config{DataPath: filepath.Join(t.TempDir(), "audit.enc"), Passphrase: "fake-training-password", Open: false, Retention: &testRetention{}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	request, _ := http.NewRequest(http.MethodGet, address+"audit.pdf", nil)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthed PDF status %d", response.StatusCode)
	}
	store, err := audit.OpenStore(server.dataPath, server.passphrase, audit.AuditDetails{Office: "Sample", Scope: "Fake training", Created: time.Now(), RetainUntil: time.Now().Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	result := audit.Result{Version: audit.ProtocolVersion, Hostname: `<script>alert(1)</script>`, OS: "Linux", Privilege: "normal", Checks: make([]audit.Check, 0, audit.FixedCheckCount)}
	for _, id := range []string{"os_release", "update_metadata", "support_status", "automatic_updates", "admin_accounts", "unused_accounts", "ssh_settings", "listening_ports", "disk_encryption", "firewall", "screen_lock", "shares", "selected_services"} {
		result.Checks = append(result.Checks, audit.Check{ID: id, Status: "could_not_check", Detail: "not checked", Source: "fake test source", ReadAt: time.Now().UTC()})
	}
	if err := store.Append(audit.Pending{ID: "0123456789abcdef", Result: result, Received: time.Now()}); err != nil {
		t.Fatal(err)
	}
	server.mu.Lock()
	server.store = store
	server.mu.Unlock()
	response, err = http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	cookie := response.Cookies()[0]
	response.Body.Close()
	request, _ = http.NewRequest(http.MethodGet, address+"audit.pdf", nil)
	request.AddCookie(cookie)
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/pdf" {
		t.Fatalf("PDF response: %d %q", response.StatusCode, response.Header.Get("Content-Type"))
	}
	if !bytes.Contains(body, []byte("/Encrypt")) || bytes.Contains(body, []byte("<script>")) {
		t.Fatal("PDF was unencrypted or contained raw hostile text")
	}
}

func TestPermissionFormOpensOnlySelectedInterface(t *testing.T) {
	list := interfaces()
	if len(list) == 0 {
		t.Skip("no up non-loopback address for hub integration test")
	}
	retention := &testRetention{}
	server, address, err := Start(Config{DataPath: filepath.Join(t.TempDir(), "audit.enc"), Passphrase: "fake-training-password", Open: false, Retention: retention})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	response, err := http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	cookie := response.Cookies()[0]
	response.Body.Close()
	match := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindSubmatch(body)
	if len(match) != 2 {
		t.Fatal("start form lacks CSRF token")
	}
	post := func(ownerConfirm string) *http.Response {
		form := url.Values{"csrf": {string(match[1])}, "office": {"Sample Test Office"}, "auditor": {"Test Auditor"}, "scope": {"Fake Linux test container only"}, "permission": {"FAKE-PERMISSION-2026-01"}, "interface": {list[0].Address}}
		if ownerConfirm != "" {
			form.Set("owner_confirm", ownerConfirm)
		}
		request, _ := http.NewRequest(http.MethodPost, address+"start", strings.NewReader(form.Encode()))
		request.Header.Set("Origin", server.origin)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(cookie)
		result, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	postAction := func(path, value string) *http.Response {
		form := url.Values{"csrf": {string(match[1])}}
		if value != "" {
			form.Set("value", value)
		}
		request, _ := http.NewRequest(http.MethodPost, address+path, strings.NewReader(form.Encode()))
		request.Header.Set("Origin", server.origin)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(cookie)
		result, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	response = post("")
	response.Body.Close()
	if server.listener != nil {
		t.Fatal("listener opened without owner confirmation")
	}
	if retention.schedules != 0 {
		t.Fatal("automatic deletion was scheduled before owner confirmation")
	}
	response = post("yes")
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || server.listener == nil {
		t.Fatalf("approved start did not create an audit listener: %d", response.StatusCode)
	}
	if !strings.Contains(string(body), "listener is open only on the selected address") {
		t.Fatal("hub did not confirm exact-scope listener startup")
	}
	if retention.schedules != 1 || retention.path != server.dataPath || retention.deadline.Before(time.Now().Add(29*24*time.Hour)) {
		t.Fatalf("default cleanup was not scheduled for the encrypted audit: %+v", retention)
	}
	bound, _, err := net.SplitHostPort(server.listener.Address)
	if err != nil || bound != list[0].Address {
		t.Fatalf("TLS listener bound to %q, want %s", server.listener.Address, list[0].Address)
	}
	response = postAction("end", "")
	response.Body.Close()
	if server.listener != nil {
		t.Fatal("End audit left its selected-interface listener open")
	}
	response = postAction("keep", "keep")
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if !strings.Contains(string(body), "Automatic 30-day deletion was cancelled") {
		t.Fatal("owner cancel choice did not clearly say automatic deletion was cancelled")
	}
	if retention.cancels != 1 || !server.store.Details().KeepForever {
		t.Fatal("keep choice did not cancel expiry and persist")
	}
	response = postAction("keep", "expire")
	response.Body.Close()
	if retention.schedules != 2 || server.store.Details().KeepForever || server.store.Details().RetainUntil.Before(time.Now().Add(29*24*time.Hour)) {
		t.Fatal("returning to expiry did not schedule a fresh 30-day window")
	}
	response = postAction("delete", "")
	response.Body.Close()
	if server.store != nil || server.listener != nil || retention.cancels != 2 {
		t.Fatal("Delete now left audit state, listener, or retention task")
	}
}

func TestSelectableInterfaceIPRejectsLinkLocalAndNonUnicastAddresses(t *testing.T) {
	cases := []struct {
		address string
		want    bool
	}{
		{"192.0.2.10", true},
		{"169.254.1.2", false},
		{"fe80::1", false},
		{"127.0.0.1", false},
		{"0.0.0.0", false},
		{"224.0.0.1", false},
	}
	for _, test := range cases {
		if got := selectableInterfaceIP(net.ParseIP(test.address)); got != test.want {
			t.Errorf("selectableInterfaceIP(%s) = %v, want %v", test.address, got, test.want)
		}
	}
}
