//go:build linux

package retention

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSystemdScheduleWritesPrivateOneShotAndCancelRemovesIt(t *testing.T) {
	unitDir := filepath.Join(t.TempDir(), "private systemd user")
	dataDir := filepath.Join(t.TempDir(), "sample $office")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dataPath := filepath.Join(dataDir, `audit "fake".enc`)
	var calls [][]string
	manager := &systemdManager{
		unitDir:   unitDir,
		systemctl: "/usr/bin/systemctl",
		rm:        "/usr/bin/rm",
		run: func(command string, args ...string) error {
			calls = append(calls, append([]string{command}, args...))
			return nil
		},
	}
	deadline := time.Date(2030, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := manager.Schedule(dataPath, deadline); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(unitDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unit files: %v, %v", entries, err)
	}
	var service, timer string
	for _, entry := range entries {
		path := filepath.Join(unitDir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(entry.Name(), ".service") {
			service = string(data)
		} else if strings.HasSuffix(entry.Name(), ".timer") {
			timer = string(data)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("unit file permissions: %v %v", info, err)
		}
	}
	if !strings.Contains(service, `ExecStart="/usr/bin/rm" -f -- "/tmp/`) || !strings.Contains(service, `sample $$office`) || !strings.Contains(service, `\"fake\"`) {
		t.Fatalf("expiry service did not quote the hostile path safely: %s", service)
	}
	if !strings.Contains(timer, "OnCalendar=2030-02-03 04:05:06 UTC") || !strings.Contains(timer, "Persistent=true") {
		t.Fatalf("expiry timer is not persistent at the requested deadline: %s", timer)
	}
	if len(calls) != 2 || strings.Join(calls[1], " ") == "" || !strings.Contains(strings.Join(calls[1], " "), "enable --now") {
		t.Fatalf("systemd was not asked to enable the timer: %#v", calls)
	}
	if err := manager.Cancel(dataPath); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if _, err := os.Stat(filepath.Join(unitDir, entry.Name())); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cleanup unit remains after cancel: %s (%v)", entry.Name(), err)
		}
	}
	if len(calls) != 4 || !strings.Contains(strings.Join(calls[2], " "), "disable --now") {
		t.Fatalf("systemd cleanup calls: %#v", calls)
	}
}

func TestSystemdScheduleFailureRemovesOnlyItsUnitFiles(t *testing.T) {
	unitDir := t.TempDir()
	manager := &systemdManager{
		unitDir:   unitDir,
		systemctl: "/usr/bin/systemctl",
		rm:        "/usr/bin/rm",
		run: func(_ string, args ...string) error {
			if strings.Contains(strings.Join(args, " "), "enable --now") {
				return errors.New("fake schedule failure")
			}
			return nil
		},
	}
	if err := manager.Schedule(filepath.Join(t.TempDir(), "audit.enc"), time.Now().Add(time.Hour)); err == nil {
		t.Fatal("failed timer registration was reported as success")
	}
	entries, err := os.ReadDir(unitDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed scheduling left unit files: %v, %v", entries, err)
	}
}

func TestCancelAllRemovesOnlyExactChaukasExpiryUnits(t *testing.T) {
	unitDir := t.TempDir()
	name := "chaukas-expire-0123456789abcdef"
	for _, file := range []string{name + ".timer", name + ".service", "chaukas-expire-ABCDEF0123456789.timer", "other-app.timer"} {
		if err := os.WriteFile(filepath.Join(unitDir, file), []byte("fake unit"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var calls [][]string
	manager := &systemdManager{
		unitDir:   unitDir,
		systemctl: "/usr/bin/systemctl",
		run: func(_ string, args ...string) error {
			calls = append(calls, append([]string(nil), args...))
			return nil
		},
	}
	if err := manager.CancelAll(); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{name + ".timer", name + ".service"} {
		if _, err := os.Lstat(filepath.Join(unitDir, file)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("exact Chaukas unit remains: %s (%v)", file, err)
		}
	}
	for _, file := range []string{"chaukas-expire-ABCDEF0123456789.timer", "other-app.timer"} {
		if _, err := os.Stat(filepath.Join(unitDir, file)); err != nil {
			t.Errorf("unrelated unit was removed: %s (%v)", file, err)
		}
	}
	joined := make([]string, len(calls))
	for i, call := range calls {
		joined[i] = strings.Join(call, " ")
	}
	if len(calls) != 3 || !strings.Contains(joined[0], "disable --now "+name+".timer") || !strings.Contains(joined[1], "stop "+name+".service") || !strings.Contains(joined[2], "daemon-reload") {
		t.Fatalf("bulk cleanup did not stop exact tasks and reload systemd: %#v", calls)
	}
}

func TestCancelAllRefusesMalformedAndSymlinkUnits(t *testing.T) {
	if !validExpiryUnit("chaukas-expire-0123456789abcdef") || validExpiryUnit("chaukas-expire-0123456789ABCDEF") || validExpiryUnit("chaukas-expire-0123456789abcdeg") || validExpiryUnit("chaukas-expire-0123456789abcde") {
		t.Fatal("expiry unit matcher accepted a noncanonical task name")
	}
	unitDir := t.TempDir()
	target := filepath.Join(t.TempDir(), "unrelated.service")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(unitDir, "chaukas-expire-0123456789abcdef.service")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	called := false
	manager := &systemdManager{unitDir: unitDir, systemctl: "/usr/bin/systemctl", run: func(_ string, _ ...string) error { called = true; return nil }}
	if err := manager.CancelAll(); err == nil {
		t.Fatal("symlinked Chaukas unit was accepted")
	}
	if called {
		t.Fatal("systemctl was run for a symlinked unit")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("target of the unit symlink was touched: %v", err)
	}
}

func TestSystemdUserTimerDeletesFakeDataWhenEnabled(t *testing.T) {
	if os.Getenv("CHAUKAS_TEST_SYSTEMD") != "1" {
		t.Skip("set CHAUKAS_TEST_SYSTEMD=1 to exercise the current user systemd manager")
	}
	if err := exec.Command("systemctl", "--user", "show-environment").Run(); err != nil {
		t.Fatalf("requested user systemd integration test but manager is unavailable: %v", err)
	}
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "fake-encrypted-audit.enc")
	if err := os.WriteFile(dataPath, []byte("fake encrypted sample"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := New()
	if err := manager.Schedule(dataPath, time.Now().Add(12*time.Second)); err != nil {
		t.Fatal(err)
	}
	defer manager.Cancel(dataPath)
	deadline := time.Now().Add(35 * time.Second)
	for time.Now().Before(deadline) {
		_, dataErr := os.Stat(dataPath)
		systemd := manager.(*systemdManager)
		_, unitDir, name, err := systemd.paths(dataPath)
		if err != nil {
			t.Fatal(err)
		}
		unitsClean := true
		for _, suffix := range []string{".service", ".timer"} {
			if _, err := os.Lstat(filepath.Join(unitDir, name+suffix)); !errors.Is(err, os.ErrNotExist) {
				unitsClean = false
			}
		}
		if errors.Is(dataErr, os.ErrNotExist) && unitsClean {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("persistent systemd user timer did not delete the fake result")
}
