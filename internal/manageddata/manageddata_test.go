package manageddata

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegisterDeduplicatesTrackedRegularFiles(t *testing.T) {
	configDir := t.TempDir()
	file := filepath.Join(t.TempDir(), "fake-data.enc")
	if err := os.WriteFile(file, []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Register(configDir, file); err != nil {
		t.Fatal(err)
	}
	if err := Register(configDir, file); err != nil {
		t.Fatal(err)
	}
	saved, err := readIndex(AppDir(configDir))
	if err != nil || len(saved.Files) != 1 || !samePath(saved.Files[0], file) {
		t.Fatalf("managed file list=%+v err=%v", saved, err)
	}
}

func TestRegisterSkipsFilesInsidePrivateAppDirectory(t *testing.T) {
	configDir := t.TempDir()
	root := AppDir(configDir)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "default.enc")
	if err := Register(configDir, file); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, indexName)); !os.IsNotExist(err) {
		t.Fatalf("private app-directory file was redundantly indexed: %v", err)
	}
}

func TestRegisterRefusesDirectories(t *testing.T) {
	configDir := t.TempDir()
	directory := t.TempDir()
	if err := Register(configDir, directory); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("directory was registered as removable file: %v", err)
	}
}

func TestCleanupLeavesReplacedNonRegularFileAndRegistryForRetry(t *testing.T) {
	configDir := t.TempDir()
	file := filepath.Join(t.TempDir(), "fake-report.pdf")
	if err := os.WriteFile(file, []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Register(configDir, file); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Cleanup(configDir, nil); err == nil || !strings.Contains(err.Error(), "no longer a regular file") {
		t.Fatalf("replacement directory did not block cleanup: %v", err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("cleanup removed the replacement directory: %v", err)
	}
	if _, err := os.Stat(AppDir(configDir)); err != nil {
		t.Fatalf("cleanup removed the registry needed for retry: %v", err)
	}
}

func TestCleanupRejectsCorruptRegistryWithoutDeletingUnknownPaths(t *testing.T) {
	configDir := t.TempDir()
	root := AppDir(configDir)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(t.TempDir(), "owner-file.txt")
	if err := os.WriteFile(external, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, indexName), []byte(`{"version":1,"files":[`+external+`]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Cleanup(configDir, nil); err == nil {
		t.Fatal("corrupt file list was treated as successful cleanup")
	}
	if data, err := os.ReadFile(external); err != nil || string(data) != "keep" {
		t.Fatalf("corrupt index deleted an unverified file: %q, %v", data, err)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("corrupt index was discarded rather than kept for review: %v", err)
	}
}

func TestCleanupRemovesRegisteredFileAndPrivateAppDirectory(t *testing.T) {
	configDir := t.TempDir()
	file := filepath.Join(t.TempDir(), "fake-report.pdf")
	if err := os.WriteFile(file, []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Register(configDir, file); err != nil {
		t.Fatal(err)
	}
	if err := Cleanup(configDir, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatalf("registered fake file remains: %v", err)
	}
	if _, err := os.Lstat(AppDir(configDir)); !os.IsNotExist(err) {
		t.Fatalf("private app directory remains: %v", err)
	}
}
