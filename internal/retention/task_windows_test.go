//go:build windows

package retention

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ashrexon/chaukas/internal/audit"
)

func TestWindowsThirtyDayTaskDeletesWhenTriggered(t *testing.T) {
	if os.Getenv("CHAUKAS_REQUIRE_INTERACTIVE_TASK_RUN") != "1" {
		t.Skip("this CI process has no interactive Windows session; the administrator job verifies task execution")
	}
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
	text := decodeTaskXML(data)
	if err != nil || !strings.Contains(text, "StartWhenAvailable>true") || !strings.Contains(text, "Interval>P1D") || !strings.Contains(text, deadline.Format("2006-01-02T15:04:05")) {
		t.Fatalf("registered task did not preserve its 30-day deadline, indefinite missed-run schedule, and missed-run setting: %v (decoded XML: %q)", err, text)
	}
	trigger := exec.Command(schtasks, "/Run", "/TN", name)
	trigger.Dir = filepath.Dir(schtasks)
	trigger.Env = safeSystemEnvironment(filepath.Dir(filepath.Dir(schtasks)), filepath.Dir(schtasks))
	if output, err := trigger.CombinedOutput(); err != nil {
		t.Fatalf("run the registered one-shot cleanup task: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	waitForWindowsDelete(t, path)
	waitForTaskGone(t, name, schtasks)
	assertNoWindowsRetentionMarker(t, path)
}

func TestWindowsPastDeadlineTaskDeletesWhenTriggered(t *testing.T) {
	if os.Getenv("CHAUKAS_REQUIRE_INTERACTIVE_TASK_RUN") != "1" {
		t.Skip("this CI process has no interactive Windows session; the administrator job verifies missed-run execution")
	}
	manager := New()
	path := filepath.Join(t.TempDir(), "fake missed-deadline result.enc")
	if err := os.WriteFile(path, []byte("fake encrypted data"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Second)
	if err := manager.Schedule(path, deadline); err != nil {
		t.Fatalf("register already missed cleanup task: %v", err)
	}
	t.Cleanup(func() { _ = manager.Cancel(path) })
	name := windowsTaskNameForTest(t, path)
	_, _, _, schtasks, err := systemTools()
	if err != nil {
		t.Fatal(err)
	}
	query := exec.Command(schtasks, "/Query", "/TN", name, "/XML")
	query.Dir = filepath.Dir(schtasks)
	query.Env = safeSystemEnvironment(filepath.Dir(filepath.Dir(schtasks)), filepath.Dir(schtasks))
	data, err := query.CombinedOutput()
	text := decodeTaskXML(data)
	if err != nil || !strings.Contains(text, "StartWhenAvailable>true") || !strings.Contains(text, "Interval>P1D") || !strings.Contains(text, deadline.Format("2006-01-02T15:04:05")) {
		t.Fatalf("registered past-deadline task did not retain its missed-run schedule: %v (decoded XML: %q)", err, text)
	}
	// The task was registered with a past deadline after the scheduler was
	// already running. Invoke its action directly to verify overdue cleanup;
	// this does not simulate a task that was registered before a power-off.
	trigger := exec.Command(schtasks, "/Run", "/TN", name)
	trigger.Dir = filepath.Dir(schtasks)
	trigger.Env = safeSystemEnvironment(filepath.Dir(filepath.Dir(schtasks)), filepath.Dir(schtasks))
	if output, err := trigger.CombinedOutput(); err != nil {
		t.Fatalf("run the registered past-deadline cleanup task: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	waitForWindowsDelete(t, path)
	waitForTaskGone(t, name, schtasks)
	assertNoWindowsRetentionMarker(t, path)
}

func decodeTaskXML(data []byte) string {
	if len(data) >= 2 && data[0] == 0xff && data[1] == 0xfe && len(data)%2 == 0 {
		units := make([]uint16, (len(data)-2)/2)
		for index := range units {
			units[index] = binary.LittleEndian.Uint16(data[2+index*2:])
		}
		return string(utf16.Decode(units))
	}
	return string(data)
}

func waitForTaskGone(t *testing.T, name, schtasks string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		query := exec.Command(schtasks, "/Query", "/TN", name)
		query.Dir = filepath.Dir(schtasks)
		query.Env = safeSystemEnvironment(filepath.Dir(filepath.Dir(schtasks)), filepath.Dir(schtasks))
		if _, err := query.CombinedOutput(); err != nil {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("one-shot cleanup task %q remained after deleting its file", name)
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
	waitForTaskGone(t, name, schtasks)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("cancellation deleted the result file: %v", err)
	}
}

func TestWindowsCancelAllTasksRemovesOnlyExactCurrentUserTasks(t *testing.T) {
	manager := New()
	first := filepath.Join(t.TempDir(), "fake bulk cleanup one.enc")
	second := filepath.Join(t.TempDir(), "fake bulk cleanup two.enc")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("fake encrypted data"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := manager.Schedule(path, time.Now().Add(24*time.Hour)); err != nil {
			t.Fatalf("register fake cleanup task: %v", err)
		}
		t.Cleanup(func() { _ = manager.Cancel(path) })
	}
	unrelatedName := "ChaukasExpire_not-a-generated-name"
	createWindowsTaskForTest(t, unrelatedName)
	t.Cleanup(func() { deleteWindowsTaskForTest(unrelatedName) })
	if err := (taskManager{}).CancelAll(); err != nil {
		t.Fatalf("cancel all current-user Chaukas tasks: %v", err)
	}
	_, _, _, schtasks, err := systemTools()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{first, second} {
		waitForTaskGone(t, windowsTaskNameForTest(t, path), schtasks)
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("CancelAll removed result data instead of only its task: %v", err)
		}
	}
	query := exec.Command(schtasks, "/Query", "/TN", unrelatedName)
	query.Dir = filepath.Dir(schtasks)
	query.Env = safeSystemEnvironment(filepath.Dir(filepath.Dir(schtasks)), filepath.Dir(schtasks))
	if output, err := query.CombinedOutput(); err != nil {
		t.Fatalf("bulk cleanup removed a non-generated task: %v (%s)", err, strings.TrimSpace(string(output)))
	}
}

func TestWindowsTaskListingUsesExactNamesAcrossLocalesAndEncodings(t *testing.T) {
	first := "ChaukasExpire_0123456789abcdef0123456789abcdef"
	second := "ChaukasExpire_fedcba9876543210fedcba9876543210"
	output := "\"Nom de tâche\",\"Prochaine exécution\",\"État\"\r\n" +
		"\"\\" + first + "\",\"N/A\",\"Prêt\"\r\n" +
		"\"\\Microsoft\\Windows\\Example\",\"N/A\",\"Prêt\"\r\n" +
		"\"\\" + second + "\",\"N/A\",\"Prêt\"\r\n" +
		"\"\\ChaukasExpire_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaZ\",\"N/A\",\"Prêt\"\r\n"
	want := []string{first, second}
	for _, encoded := range [][]byte{[]byte(output), encodeTaskTextUTF16LE(output)} {
		got, err := parseWindowsTaskNames(encoded)
		if err != nil || len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("Task Scheduler CSV names=%v, err=%v; want %v", got, err, want)
		}
	}
}

func TestWindowsTaskOwnerParsingRequiresOneNonEmptyPrincipal(t *testing.T) {
	sid := "S-1-5-21-1-2-3-1001"
	data := []byte(`<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal id="CurrentUser"><UserId>` + sid + `</UserId></Principal></Principals></Task>`)
	if got, err := scheduledTaskOwner(data); err != nil || got != sid {
		t.Fatalf("task owner=%q err=%v, want %q", got, err, sid)
	}
	for _, malformed := range []string{
		`<Task><Principals></Principals></Task>`,
		`<Task><Principals><Principal><UserId>` + sid + `</UserId></Principal><Principal><UserId>` + sid + `</UserId></Principal></Principals></Task>`,
	} {
		if _, err := scheduledTaskOwner([]byte(malformed)); err == nil {
			t.Fatalf("ambiguous task owner was accepted: %s", malformed)
		}
	}
}

func encodeTaskTextUTF16LE(value string) []byte {
	units := utf16.Encode([]rune(value))
	output := make([]byte, 2+len(units)*2)
	output[0], output[1] = 0xff, 0xfe
	for index, unit := range units {
		binary.LittleEndian.PutUint16(output[2+index*2:], unit)
	}
	return output
}

func TestWindowsTaskNotFoundRecognition(t *testing.T) {
	if !taskNotFound([]byte("ERROR: The system cannot find the file specified.")) {
		t.Fatal("missing Task Scheduler entry was not recognized")
	}
	if taskNotFound([]byte("ERROR: Access is denied.")) {
		t.Fatal("access denial was incorrectly treated as an absent task")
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

func createWindowsTaskForTest(t *testing.T, name string) {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	_, systemDir, _, schtasks, err := systemTools()
	if err != nil {
		t.Fatal(err)
	}
	xmlData, err := scheduledTaskXML(current.Uid, filepath.Join(systemDir, "cmd.exe"), "/c exit 0", systemDir, time.Now().Add(365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "unrelated-task.xml")
	if err := os.WriteFile(path, xmlData, 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(schtasks, "/Create", "/TN", name, "/XML", path, "/F")
	command.Dir = systemDir
	command.Env = safeSystemEnvironment(filepath.Dir(systemDir), systemDir)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("create unrelated fake task: %v (%s)", err, strings.TrimSpace(string(output)))
	}
}

func deleteWindowsTaskForTest(name string) {
	_, _, _, schtasks, err := systemTools()
	if err != nil {
		return
	}
	command := exec.Command(schtasks, "/Delete", "/TN", name, "/F")
	command.Dir = filepath.Dir(schtasks)
	command.Env = safeSystemEnvironment(filepath.Dir(filepath.Dir(schtasks)), filepath.Dir(schtasks))
	_, _ = command.CombinedOutput()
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
