package securestore

import (
	"bytes"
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
	tampered := append([]byte(nil), encrypted...)
	for i := len(tampered) - 2; i >= 0; i-- {
		if tampered[i] >= 'A' && tampered[i] <= 'Z' {
			tampered[i] = 'B'
			break
		}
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
