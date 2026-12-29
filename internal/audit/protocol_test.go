package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func validResult() Result {
	checks := make([]Check, 0, len(fixedCheckIDs))
	for _, id := range fixedCheckIDs {
		checks = append(checks, fixtureCheck(id, "could_not_check", "Test fixture: not assessed."))
	}
	checks[0] = fixtureCheck("os_release", "observed", "Debian 12")
	return Result{Version: ProtocolVersion, Hostname: "<script>alert(1)</script>", OS: "Debian GNU/Linux", Privilege: "normal", Checks: checks}
}

func fixtureCheck(id, status, detail string) Check {
	return Check{ID: id, Status: status, Detail: detail, Source: "fake test source", ReadAt: time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)}
}

func TestInviteExpiresAndCanBeConsumedOnce(t *testing.T) {
	b := NewBroker()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b.now = func() time.Time { return now }
	secret, expires, err := b.NewInvite()
	if err != nil || !expires.Equal(now.Add(InviteLifetime)) {
		t.Fatalf("NewInvite() = %v, %v", expires, err)
	}
	if _, err := b.consume(secret); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	if _, err := b.consume(secret); err == nil {
		t.Fatal("reused invite was accepted")
	}
	secret, _, err = b.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(InviteLifetime)
	if _, err := b.consume(secret); err == nil {
		t.Fatal("expired invite was accepted")
	}
}

func TestTwoAgentsRacingConsumeOnlyOneInvite(t *testing.T) {
	b := NewBroker()
	secret, _, err := b.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := b.consume(secret); err == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := accepted.Load(); got != 1 {
		t.Fatalf("accepted %d racing agents, want exactly one", got)
	}
}

func TestSessionTokenExpiresAndCannotReplay(t *testing.T) {
	b := NewBroker()
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	b.now = func() time.Time { return now }
	secret, _, err := b.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	token, err := b.consume(secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Submit(token, validResult()); err != nil {
		t.Fatalf("first bounded result: %v", err)
	}
	if _, err := b.Submit(token, validResult()); err == nil {
		t.Fatal("result token replay accepted")
	}
	secret, _, err = b.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	token, err = b.consume(secret)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(TokenLifetime)
	if _, err := b.Submit(token, validResult()); err == nil {
		t.Fatal("expired result token accepted")
	}
}

func TestResultWriteFailureDoesNotBecomePending(t *testing.T) {
	b := NewBroker()
	b.SetResultSink(func(Pending) error { return errors.New("simulated encrypted write failure") }, nil, nil)
	secret, _, err := b.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	token, err := b.consume(secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Submit(token, validResult()); err == nil {
		t.Fatal("write failure accepted")
	}
	if len(b.Results()) != 0 {
		t.Fatal("write failure left a pending in-memory result")
	}
}

func TestHubCrashDuringResultUploadLeavesNoPendingResult(t *testing.T) {
	b := NewBroker()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/result" {
			connection, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = connection.Close()
			}
			return
		}
		b.Handler().ServeHTTP(w, r)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	certificate := server.Certificate().Raw
	sum := sha256.Sum256(certificate)
	secret, _, err := b.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	parsed := ParsedInvite{Endpoint: server.URL, Fingerprint: hex.EncodeToString(sum[:]), Secret: secret}
	if err := EnrollForTest(context.Background(), parsed, validResult()); err == nil {
		t.Fatal("agent reported successful upload after hub disconnected mid-result")
	}
	if len(b.Results()) != 0 {
		t.Fatal("partially uploaded result became pending")
	}
}

func TestResultStrictValidationAndLimits(t *testing.T) {
	data, _ := json.Marshal(validResult())
	if _, err := DecodeResult(strings.NewReader(string(data))); err != nil {
		t.Fatalf("valid result: %v", err)
	}
	if _, err := DecodeResult(strings.NewReader(strings.TrimSuffix(string(data), "}") + `,"tampered":true}`)); err == nil {
		t.Fatal("unknown tampered field accepted")
	}
	duplicate := strings.Replace(string(data), `"version":1`, `"version":1,"Version":1`, 1)
	if _, err := DecodeResult(strings.NewReader(duplicate)); err == nil {
		t.Fatal("duplicate case-insensitive field accepted")
	}
	if _, err := DecodeResult(strings.NewReader(strings.Repeat("x", MaxResultBytes+1))); err == nil {
		t.Fatal("oversized result accepted")
	}
	r := validResult()
	r.Checks[0].Status = "execute-command"
	if err := ValidateResult(r); err == nil {
		t.Fatal("unexpected status accepted")
	}
	r = validResult()
	r.Checks = append(r.Checks, r.Checks[0])
	if err := ValidateResult(r); err == nil {
		t.Fatal("duplicate check ID accepted")
	}
}

func TestWindowsResultUsesItsFixedCatalog(t *testing.T) {
	checks := make([]Check, 0, len(fixedWindowsCheckIDs))
	for _, id := range fixedWindowsCheckIDs {
		item := fixtureCheck(id, "could_not_check", "Administrator access is required.")
		item.AdminRequired = CheckRequiresAdmin("Windows", id)
		checks = append(checks, item)
	}
	result := Result{Version: ProtocolVersion, Hostname: "OFFICE-PC", OS: "Windows 11", Privilege: "normal", Checks: checks}
	if err := ValidateResult(result); err != nil {
		t.Fatalf("Windows fixed catalog rejected: %v", err)
	}
	result.Checks = append(result.Checks, fixtureCheck("selected_services", "could_not_check", "not checked"))
	if err := ValidateResult(result); err == nil {
		t.Fatal("mixed Windows/Linux catalogs accepted")
	}
}

func TestResultRejectsBidirectionalHostnameControls(t *testing.T) {
	result := validResult()
	result.Hostname = "OFFICE-\u202ePC"
	if err := ValidateResult(result); err == nil {
		t.Fatal("bidirectional override in hostname accepted")
	}
}

func TestResultRequiresPerCheckSourceAndReadTime(t *testing.T) {
	for _, mutate := range []func(*Check){
		func(check *Check) { check.Source = "" },
		func(check *Check) { check.ReadAt = time.Time{} },
		func(check *Check) { check.Source = strings.Repeat("x", 257) },
	} {
		result := validResult()
		mutate(&result.Checks[0])
		if err := ValidateResult(result); err == nil {
			t.Fatal("result without bounded per-check provenance was accepted")
		}
	}
}

func TestPinnedClientDoesNotSendSecretToFakeHub(t *testing.T) {
	var joins atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/join" {
			joins.Add(1)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	server.StartTLS()
	defer server.Close()
	parsed := ParsedInvite{Endpoint: server.URL, Fingerprint: strings.Repeat("0", 64), Secret: strings.Repeat("a", 43)}
	client, err := PinnedClient(parsed, time.Second*5)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	body, _ := json.Marshal(struct {
		Secret string `json:"secret"`
	}{parsed.Secret})
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, parsed.Endpoint+"/v1/join", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	_, err = client.Do(request)
	if err == nil {
		t.Fatal("fake hub unexpectedly accepted an unpinned connection")
	}
	if got := joins.Load(); got != 0 {
		t.Fatalf("fake hub received %d secret-bearing requests", got)
	}
}

func TestPinnedTransportTLS13AndOneResult(t *testing.T) {
	b := NewBroker()
	server := httptest.NewUnstartedServer(b.Handler())
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	certificate := server.Certificate().Raw
	sum := sha256.Sum256(certificate)
	parsed := ParsedInvite{Endpoint: server.URL, Fingerprint: hex.EncodeToString(sum[:])}
	parsed.Secret, _, _ = b.NewInvite()
	if err := VerifyPinnedForTest(context.Background(), parsed); err != nil {
		t.Fatalf("pinned verify: %v", err)
	}
	if err := EnrollForTest(context.Background(), parsed, validResult()); err != nil {
		t.Fatalf("pinned upload: %v", err)
	}
	if got := len(b.Results()); got != 1 {
		t.Fatalf("stored %d results, want 1", got)
	}
	if err := EnrollForTest(context.Background(), parsed, validResult()); err == nil {
		t.Fatal("reused join code accepted")
	}
}

func TestNumericInviteEndpointOnly(t *testing.T) {
	secret := strings.Repeat("a", 43)
	valid := "https://127.0.0.1:12345#" + strings.Repeat("a", 64) + "." + secret
	if _, err := ParseInvite(valid); err != nil {
		t.Fatalf("numeric invite rejected: %v", err)
	}
	if _, err := ParseInvite("https://localhost:12345#" + strings.Repeat("a", 64) + "." + secret); err == nil {
		t.Fatal("hostname invite accepted")
	}
}
