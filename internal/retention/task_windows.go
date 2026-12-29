//go:build windows

package retention

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/ashrexon/chaukas/internal/securestore"
	"golang.org/x/sys/windows"
)

type taskManager struct{}

func newPlatformManager() Manager { return taskManager{} }

func (taskManager) Schedule(dataPath string, deadline time.Time) error {
	if deadline.IsZero() || strings.ContainsAny(dataPath, "\x00\r\n") {
		return errors.New("invalid audit expiry path or deadline")
	}
	absolute, err := filepath.Abs(dataPath)
	if err != nil {
		return err
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	jobDir := filepath.Join(configDir, "Chaukas", "retention")
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		return err
	}
	windowsDir, systemDir, powershell, schtasks, err := systemTools()
	if err != nil {
		return err
	}
	current, err := user.Current()
	if err != nil || current.Uid == "" {
		return errors.New("could not identify the current Windows user for retention")
	}
	name := scheduledTaskName(current.Uid, absolute)
	taskFile := filepath.Join(jobDir, name+".xml")
	markerFile := filepath.Join(jobDir, name+".scheduled")
	command := powershell
	arguments := "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -Command " + windowsQuoteArg(expiryPowerShell(absolute, name, markerFile, schtasks))
	data, err := scheduledTaskXML(current.Uid, command, arguments, systemDir, deadline)
	if err != nil {
		return err
	}
	if err := securestore.WriteAtomic(taskFile, data, 0o600); err != nil {
		return err
	}
	defer os.Remove(taskFile)
	_, markerErr := os.Lstat(markerFile)
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return markerErr
	}
	hadMarker := markerErr == nil
	if err := securestore.WriteAtomic(markerFile, []byte(name), 0o600); err != nil {
		return err
	}
	create := exec.Command(schtasks, "/Create", "/TN", name, "/XML", taskFile, "/F")
	create.Dir = systemDir
	create.Env = safeSystemEnvironment(windowsDir, systemDir)
	output, err := create.CombinedOutput()
	if err != nil {
		if !hadMarker {
			_ = os.Remove(markerFile)
		}
		return fmt.Errorf("could not schedule automatic result deletion: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (taskManager) Cancel(dataPath string) error {
	absolute, err := filepath.Abs(dataPath)
	if err != nil {
		return err
	}
	current, err := user.Current()
	if err != nil || current.Uid == "" {
		return errors.New("could not identify the current Windows user for retention")
	}
	name := scheduledTaskName(current.Uid, absolute)
	configDir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	jobDir := filepath.Join(configDir, "Chaukas", "retention")
	markerFile := filepath.Join(jobDir, name+".scheduled")
	windowsDir, systemDir, _, schtasks, err := systemTools()
	if err != nil {
		return err
	}
	query := exec.Command(schtasks, "/Query", "/TN", name)
	query.Dir = systemDir
	query.Env = safeSystemEnvironment(windowsDir, systemDir)
	output, err := query.CombinedOutput()
	if err != nil {
		if taskNotFound(output) {
			if removeErr := os.Remove(markerFile); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				return fmt.Errorf("could not remove the automatic deletion marker: %w", removeErr)
			}
			return nil
		}
		return fmt.Errorf("could not check automatic result deletion task: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	remove := exec.Command(schtasks, "/Delete", "/TN", name, "/F")
	remove.Dir = systemDir
	remove.Env = safeSystemEnvironment(windowsDir, systemDir)
	output, err = remove.CombinedOutput()
	if err != nil {
		return fmt.Errorf("could not cancel automatic result deletion: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		query := exec.Command(schtasks, "/Query", "/TN", name)
		query.Dir = systemDir
		query.Env = safeSystemEnvironment(windowsDir, systemDir)
		output, err = query.CombinedOutput()
		if err != nil {
			if taskNotFound(output) {
				if removeErr := os.Remove(markerFile); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
					return fmt.Errorf("could not remove the automatic deletion marker: %w", removeErr)
				}
				return nil
			}
			return fmt.Errorf("could not verify automatic result deletion cancellation: %w (%s)", err, strings.TrimSpace(string(output)))
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("Task Scheduler still lists the automatic result deletion task after cancellation")
}

func (taskManager) CancelAll() error {
	current, err := user.Current()
	if err != nil || current.Uid == "" {
		return errors.New("could not identify the current Windows user for retention cleanup")
	}
	windowsDir, systemDir, _, schtasks, err := systemTools()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	names, err := queryWindowsTaskNames(ctx, schtasks, windowsDir, systemDir)
	if err != nil {
		return fmt.Errorf("could not list Windows cleanup tasks: %w", err)
	}
	deleted := make([]string, 0, len(names))
	for _, name := range names {
		if !validWindowsExpiryTaskName(name) {
			continue
		}
		query := exec.CommandContext(ctx, schtasks, "/Query", "/TN", name, "/XML")
		query.Dir = systemDir
		query.Env = safeSystemEnvironment(windowsDir, systemDir)
		data, err := query.CombinedOutput()
		if err != nil {
			return fmt.Errorf("could not inspect ownership of a Chaukas expiry task: %w", err)
		}
		owner, err := scheduledTaskOwner(data)
		if err != nil {
			return fmt.Errorf("could not verify ownership of a Chaukas expiry task: %w", err)
		}
		if owner != current.Uid {
			continue
		}
		remove := exec.CommandContext(ctx, schtasks, "/Delete", "/TN", name, "/F")
		remove.Dir = systemDir
		remove.Env = safeSystemEnvironment(windowsDir, systemDir)
		if output, err := remove.CombinedOutput(); err != nil {
			return fmt.Errorf("could not remove a current-user Chaukas expiry task: %w (%s)", err, strings.TrimSpace(decodeSchedulerOutput(output)))
		}
		deleted = append(deleted, name)
	}
	remaining, err := queryWindowsTaskNames(ctx, schtasks, windowsDir, systemDir)
	if err != nil {
		return fmt.Errorf("could not verify current-user Chaukas expiry-task cleanup: %w", err)
	}
	for _, name := range deleted {
		if containsTaskName(remaining, name) {
			return errors.New("current-user Chaukas expiry tasks remain after cleanup")
		}
	}
	if ctx.Err() != nil {
		return errors.New("timed out while removing current-user Chaukas expiry tasks")
	}
	return nil
}

func queryWindowsTaskNames(ctx context.Context, schtasks, windowsDir, systemDir string) ([]string, error) {
	query := exec.CommandContext(ctx, schtasks, "/Query", "/FO", "CSV")
	query.Dir = systemDir
	query.Env = safeSystemEnvironment(windowsDir, systemDir)
	output, err := query.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("Task Scheduler query failed: %w (%s)", err, strings.TrimSpace(decodeSchedulerOutput(output)))
	}
	return parseWindowsTaskNames(output)
}

func parseWindowsTaskNames(output []byte) ([]string, error) {
	records, err := csv.NewReader(strings.NewReader(decodeSchedulerOutput(output))).ReadAll()
	if err != nil || len(records) == 0 {
		return nil, errors.New("Task Scheduler returned an invalid task-name list")
	}
	seen := make(map[string]bool)
	names := make([]string, 0)
	for _, record := range records[1:] { // Column labels are localized; task name is always the first CSV field.
		if len(record) == 0 {
			continue
		}
		name := strings.TrimPrefix(strings.TrimSpace(record[0]), `\`)
		if validWindowsExpiryTaskName(name) && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

func scheduledTaskOwner(data []byte) (string, error) {
	text := decodeSchedulerOutput(data)
	if declarationEnd := strings.Index(text, "?>"); declarationEnd >= 0 {
		text = text[declarationEnd+2:]
	}
	var document struct {
		Principals struct {
			Principal []struct {
				UserID string `xml:"UserId"`
			} `xml:"Principal"`
		} `xml:"Principals"`
	}
	if err := xml.Unmarshal([]byte(text), &document); err != nil {
		return "", errors.New("Task Scheduler returned invalid task XML")
	}
	if len(document.Principals.Principal) != 1 || strings.TrimSpace(document.Principals.Principal[0].UserID) == "" {
		return "", errors.New("Task Scheduler task owner was missing or ambiguous")
	}
	return strings.TrimSpace(document.Principals.Principal[0].UserID), nil
}

func decodeSchedulerOutput(data []byte) string {
	if len(data) >= 2 && data[0] == 0xff && data[1] == 0xfe && len(data)%2 == 0 {
		units := make([]uint16, (len(data)-2)/2)
		for index := range units {
			units[index] = binary.LittleEndian.Uint16(data[2+index*2:])
		}
		return string(utf16.Decode(units))
	}
	if len(data) >= 2 && data[0] == 0xfe && data[1] == 0xff && len(data)%2 == 0 {
		units := make([]uint16, (len(data)-2)/2)
		for index := range units {
			units[index] = binary.BigEndian.Uint16(data[2+index*2:])
		}
		return string(utf16.Decode(units))
	}
	return string(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
}

func containsTaskName(names []string, name string) bool {
	for _, candidate := range names {
		if strings.EqualFold(candidate, name) {
			return true
		}
	}
	return false
}

func validWindowsExpiryTaskName(name string) bool {
	const prefix = "ChaukasExpire_"
	if len(name) != len(prefix)+32 || !strings.HasPrefix(name, prefix) {
		return false
	}
	for _, char := range name[len(prefix):] {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

func taskNotFound(output []byte) bool {
	message := strings.ToLower(string(output))
	return strings.Contains(message, "cannot find") || strings.Contains(message, "does not exist") || strings.Contains(message, "not found")
}

func systemTools() (windowsDir, systemDir, powershell, schtasks string, err error) {
	windowsDir, err = windows.GetSystemWindowsDirectory()
	if err != nil {
		return "", "", "", "", errors.New("could not locate the trusted Windows directory")
	}
	systemDir, err = windows.GetSystemDirectory()
	if err != nil || !filepath.IsAbs(systemDir) || !filepath.IsAbs(windowsDir) {
		return "", "", "", "", errors.New("Windows system directory is unavailable")
	}
	powershell = filepath.Join(systemDir, "WindowsPowerShell", "v1.0", "powershell.exe")
	schtasks = filepath.Join(systemDir, "schtasks.exe")
	for _, path := range []string{powershell, schtasks} {
		info, statErr := os.Lstat(path)
		if statErr != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return "", "", "", "", errors.New("trusted Windows Task Scheduler tools are unavailable")
		}
	}
	return windowsDir, systemDir, powershell, schtasks, nil
}

func safeSystemEnvironment(windowsDir, systemDir string) []string {
	return []string{"SystemRoot=" + windowsDir, "windir=" + windowsDir, "PATH=" + systemDir}
}
