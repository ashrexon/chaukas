package securestore

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

const testPassphrase = "mango-river-office-2026"

func TestEncryptDecryptAndRejectWrongKeyOrTampering(t *testing.T) {
	plaintext := []byte(`{"office":"private sample","answer":"yes"}`)
	encrypted, err := Encrypt(testPassphrase, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted, plaintext) || bytes.Contains(encrypted, []byte("private sample")) {
		t.Fatal("encrypted file contains plaintext")
	}
	got, err := Decrypt(testPassphrase, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round trip = %q, want %q", got, plaintext)
	}
	if _, err := Decrypt("wrong-mango-river-office", encrypted); err == nil {
		t.Fatal("wrong passphrase was accepted")
	}
	var saved envelope
	if err := json.Unmarshal(encrypted, &saved); err != nil {
		t.Fatal(err)
	}
	sealed, err := base64.RawStdEncoding.DecodeString(saved.Ciphertext)
	if err != nil || len(sealed) == 0 {
		t.Fatalf("could not decode encrypted test payload: %v", err)
	}
	sealed[0] ^= 1
	saved.Ciphertext = base64.RawStdEncoding.EncodeToString(sealed)
	tampered, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(testPassphrase, tampered); err == nil {
		t.Fatal("tampered encrypted file was accepted")
	}
}

func TestSaveUsesPrivateFileAndCanReplaceAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "checkup.enc")
	if err := Save(path, testPassphrase, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, testPassphrase, []byte("second")); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "second" {
		t.Fatalf("loaded %q", got)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("mode = %04o, want 0600", got)
		}
	}
}

func TestValidatePassphraseBounds(t *testing.T) {
	for _, value := range []string{"short", string(bytes.Repeat([]byte("x"), 128))} {
		if err := ValidatePassphrase(value); err == nil {
			t.Errorf("accepted passphrase with %d bytes", len(value))
		}
	}
	if err := ValidatePassphrase(testPassphrase); err != nil {
		t.Fatal(err)
	}
}
