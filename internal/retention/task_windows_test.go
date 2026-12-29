//go:build windows

package retention

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ashrexon/chaukas/internal/audit"
)

func TestWindowsThirtyDayTaskDeletesWhenTriggered(t *testing.T) {
	manager := New()
	path := filepath.Join(t.TempDir(), "fake %COMSPEC% encrypted result.enc")
	if err := os.WriteFile(path, []byte("fake encrypted data"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().UTC().Add(audit.DefaultRetention).Truncate(time.Second)
	if err := manager.Schedule(path, deadline); err != nil {
		t.Fatalf("register 30-day cleanup task: %v", err)
	}
	defer manager.Cancel(path)
	name := windowsTaskNameForTest(t, path)
	_, _, _, schtasks, err := systemTools()
	if err != nil {
		t.Fatal(err)
	}
	query := exec.Command(schtasks, "/Query", "/TN", name, "/XML")
	query.Dir = filepath.Dir(schtasks)
	query.Env = safeSystemEnvironment(filepath.Dir(filepath.Dir(schtasks)), filepath.Dir(schtasks))
	data, err := query.CombinedOutput()
	if err != nil || !strings.Contains(string(data), "StartWhenAvailable>true") || !strings.Contains(string(data), "Interval>P1D") || !strings.Contains(string(data), deadline.Format(time.RFC3339)) {
		t.Fatalf("registered task did not preserve its 30-day deadline, indefinite missed-run schedule, and missed-run setting: %v", err)
	}
	trigger := exec.Command(schtasks, "/Run", "/TN", name)
	trigger.Dir = filepath.Dir(schtasks)
	trigger.Env = safeSystemEnvironment(filepath.Dir(filepath.Dir(schtasks)), filepath.Dir(schtasks))
	if output, err := trigger.CombinedOutput(); err != nil {
		t.Fatalf("run the registered one-shot cleanup task: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	waitForWindowsDelete(t, path)
	assertTaskAbsent(t, name, schtasks)
	assertNoWindowsRetentionMarker(t, path)
}

func TestWindowsMissedDeadlineDeletesWhenSchedulerResumes(t *testing.T) {
	manager := New()
	path := filepath.Join(t.TempDir(), "fake missed-deadline result.enc")
	if err := os.WriteFile(path, []byte("fake encrypted data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Schedule(path, time.Now().UTC().Add(-5*time.Minute)); err != nil {
		t.Fatalf("register already missed cleanup task: %v", err)
	}
	t.Cleanup(func() { _ = manager.Cancel(path) })
	name := windowsTaskNameForTest(t, path)
	waitForWindowsDelete(t, path)
	_, _, _, schtasks, err := systemTools()
	if err != nil {
		t.Fatal(err)
	}
	assertTaskAbsent(t, name, schtasks)
	assertNoWindowsRetentionMarker(t, path)
}

func assertTaskAbsent(t *testing.T, name, schtasks string) {
	t.Helper()
	query := exec.Command(schtasks, "/Query", "/TN", name)
	query.Dir = filepath.Dir(schtasks)
	query.Env = safeSystemEnvironment(filepath.Dir(filepath.Dir(schtasks)), filepath.Dir(schtasks))
	if output, err := query.CombinedOutput(); err == nil {
		t.Fatalf("one-shot cleanup task remained after deleting its file: %s", strings.TrimSpace(string(output)))
	}
}

func assertNoWindowsRetentionMarker(t *testing.T, dataPath string) {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(configDir, "Chaukas", "retention", scheduledTaskName(current.Uid, dataPath)+".scheduled")
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retention marker remained after one-shot deletion: %v", err)
	}
}

func TestWindowsCancelDeletesTaskEvenWhenMarkerIsMissing(t *testing.T) {
	manager := New()
	path := filepath.Join(t.TempDir(), "fake markerless result.enc")
	if err := os.WriteFile(path, []byte("fake encrypted data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Schedule(path, time.Now().Add(24*time.Hour)); err != nil {
		t.Fatalf("register cleanup task: %v", err)
	}
	t.Cleanup(func() { _ = manager.Cancel(path) })
	name := windowsTaskNameForTest(t, path)
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(configDir, "Chaukas", "retention", scheduledTaskName(current.Uid, path)+".scheduled")
	if err := os.Remove(marker); err != nil {
		t.Fatalf("remove marker to simulate state loss: %v", err)
	}
	if err := manager.Cancel(path); err != nil {
		t.Fatalf("cancel task without marker: %v", err)
	}
	_, _, _, schtasks, err := systemTools()
	if err != nil {
		t.Fatal(err)
	}
	query := exec.Command(schtasks, "/Query", "/TN", name)
	query.Dir = filepath.Dir(schtasks)
	query.Env = safeSystemEnvironment(filepath.Dir(filepath.Dir(schtasks)), filepath.Dir(schtasks))
	if output, err := query.CombinedOutput(); err == nil {
		t.Fatalf("scheduled task remained after cancellation with missing marker: %s", output)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("cancellation deleted the result file: %v", err)
	}
}

func windowsTaskNameForTest(t *testing.T, path string) string {
	t.Helper()
	current, err := user.Current()
	if err != nil || current.Uid == "" {
		t.Fatalf("current Windows SID unavailable: %v", err)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return scheduledTaskName(current.Uid, absolute)
}

func waitForWindowsDelete(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("registered cleanup task did not delete the fake result")
}
