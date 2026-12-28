//go:build linux

package linuxagent

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ashrexon/chaukas/internal/audit"
)

func TestFixedResultIsBoundedAndContainsNoAccountNames(t *testing.T) {
	result := Collect(time.Now())
	if len(result.Checks) < 12 || len(result.Checks) > 32 {
		t.Fatalf("check count %d", len(result.Checks))
	}
	if result.Hostname == "" || len(result.Hostname) > 255 {
		t.Fatalf("invalid hostname length %d", len(result.Hostname))
	}
	for _, check := range result.Checks {
		if len(check.ID) > 48 || len(check.Detail) > 512 {
			t.Fatalf("unbounded check output: %s", check.ID)
		}
	}
	if err := audit.ValidateResult(result); err != nil {
		t.Fatalf("fixed result invalid: %v", err)
	}
}

func TestRootPathSafetyRejectsOtherWritableFilesAndDirectories(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to model an elevated run")
	}
	root := t.TempDir()
	path := filepath.Join(root, "chaukas-agent")
	if err := os.WriteFile(path, []byte("training binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := rootExecutableSafe(path); err != nil {
		t.Fatalf("root-owned protected path rejected: %v", err)
	}
	if err := os.Chmod(path, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := rootExecutableSafe(path); err == nil {
		t.Fatal("group/other-writable executable accepted")
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := rootExecutableSafe(path); err == nil {
		t.Fatal("group/other-writable parent accepted")
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 65534, 65534); err == nil {
		if err := rootExecutableSafe(path); err == nil {
			t.Fatal("other-owned executable accepted")
		}
	}
}

func TestElevatedStartupClearsEnvironmentAndUsesRootDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to exercise elevated startup")
	}
	command := exec.Command(os.Args[0], "-test.run=^TestRootSafetySubprocessHelper$")
	command.Env = []string{"CHAUKAS_ROOT_SAFETY_TEST=1", "PATH=/usr/bin:/bin"}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("elevated startup subprocess failed: %v: %s", err, output)
	}
}

func TestRootSafetySubprocessHelper(t *testing.T) {
	if os.Getenv("CHAUKAS_ROOT_SAFETY_TEST") != "1" {
		return
	}
	if err := CheckRootSafety(); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("CHAUKAS_ROOT_SAFETY_TEST") != "" {
		t.Fatal("inherited environment survived root startup")
	}
	if cwd, err := os.Getwd(); err != nil || cwd != "/" {
		t.Fatalf("root working directory=%q err=%v", cwd, err)
	}
}
