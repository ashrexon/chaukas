package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ashrexon/chaukas/internal/securestore"
)

func TestEncryptedStoreDeleteAndRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.enc")
	now := time.Now().UTC()
	details := AuditDetails{Office: "Sample Office", Auditor: "Training Owner", Scope: "Fake test device only", PermissionRef: "FAKE-REF-01", Created: now, RetainUntil: now.Add(30 * 24 * time.Hour)}
	s, err := OpenStore(path, "sample-passphrase-123", details)
	if err != nil {
		t.Fatal(err)
	}
	p := Pending{ID: "0123456789abcdef", Result: validResult(), Received: now}
	if err := s.Append(p); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "<script>") || strings.Contains(string(data), "Sample Office") {
		t.Fatal("result plaintext found in encrypted store")
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("store mode: %v %v", info, err)
		}
	}
	if err := s.SetKeepForever(true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Expire(now.Add(365 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(s.Results()) != 1 {
		t.Fatal("keep choice did not retain the result")
	}
	if err := s.SetKeepForever(false); err != nil {
		t.Fatal(err)
	}
	if expired, err := s.Expire(now.Add(31 * 24 * time.Hour)); err != nil || !expired {
		t.Fatalf("expiry = %v, %v", expired, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expired encrypted result remains: %v", err)
	}
	if err := s.DeleteNow(); err != nil {
		t.Fatal(err)
	}
}

func TestStoreRejectsTamperedCiphertextAndDeletesNow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.enc")
	now := time.Now().UTC()
	s, err := OpenStore(path, "sample-passphrase-123", AuditDetails{Office: "Fake", Created: now, RetainUntil: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(Pending{ID: "0123456789abcdef", Result: validResult(), Received: now}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(data), `"ciphertext":"`)
	if start < 0 {
		t.Fatal("encrypted ciphertext field missing")
	}
	start += len(`"ciphertext":"`)
	if data[start] == 'A' {
		data[start] = 'B'
	} else {
		data[start] = 'A'
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(path, "sample-passphrase-123", AuditDetails{}); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	if err := s.DeleteNow(); err != nil {
		t.Fatal(err)
	}
}

func TestOwnerConfirmationAndRejectionAreDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.enc")
	now := time.Now().UTC()
	s, err := OpenStore(path, "sample-passphrase-123", AuditDetails{Office: "Fake", Created: now, RetainUntil: now.Add(30 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBroker()
	b.SetResultSink(s.Append, s.Decide, nil)
	secret, _, err := b.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	token, err := b.consume(secret)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := b.Submit(token, validResult())
	if err != nil {
		t.Fatal(err)
	}
	if !b.Confirm(pending.ID, true) {
		t.Fatal("owner confirmation failed")
	}
	reopened, err := OpenStore(path, "sample-passphrase-123", AuditDetails{})
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.Results()) != 1 || !reopened.Results()[0].Confirmed {
		t.Fatal("confirmed state was not encrypted and persisted")
	}
	if !b.Confirm(pending.ID, false) {
		t.Fatal("pending result rejection failed")
	}
	reopened, err = OpenStore(path, "sample-passphrase-123", AuditDetails{})
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.Results()) != 0 {
		t.Fatal("rejected result remained in encrypted state")
	}
}

func TestOpeningHubAfterDeadlineRemovesExpiredEncryptedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.enc")
	now := time.Now().UTC()
	details := AuditDetails{Office: "Fake", Created: now.Add(-31 * 24 * time.Hour), RetainUntil: now.Add(-time.Hour)}
	data, err := json.Marshal(savedAudit{Version: 1, Details: details, Results: []Pending{{ID: "0123456789abcdef", Result: validResult(), Received: now.Add(-31 * 24 * time.Hour)}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := securestore.Save(path, "sample-passphrase-123", data); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(path, "sample-passphrase-123", AuditDetails{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("startup expiry left encrypted result file: %v", err)
	}
}

func TestReturningFromKeepForeverStartsNewThirtyDayWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.enc")
	created := time.Now().UTC().Add(-100 * 24 * time.Hour)
	store, err := OpenStore(path, "sample-passphrase-123", AuditDetails{Office: "Fake", Created: created, KeepForever: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetKeepForever(false); err != nil {
		t.Fatal(err)
	}
	deadline := store.Details().RetainUntil
	if !deadline.After(time.Now()) || deadline.After(time.Now().Add(DefaultRetention+time.Minute)) {
		t.Fatalf("turning off keep did not start a fresh 30-day window: %s", deadline)
	}
}
