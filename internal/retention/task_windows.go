//go:build windows

package retention

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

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
	windowsDir, systemDir, powershell, _, err := systemTools()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-STA", "-WindowStyle", "Hidden", "-Command", cancelAllTasksScript(current.Uid))
	command.Dir = systemDir
	command.Env = safeSystemEnvironment(windowsDir, systemDir)
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		return fmt.Errorf("timed out while removing current-user Chaukas expiry tasks (%s)", strings.TrimSpace(string(output)))
	}
	if err != nil {
		return fmt.Errorf("could not verify current-user Chaukas expiry-task cleanup: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	if !strings.HasSuffix(strings.TrimSpace(string(output)), "CHAUKAS_TASK_CLEANUP_OK") {
		return fmt.Errorf("current-user Chaukas expiry-task cleanup returned unexpected output: %s", strings.TrimSpace(string(output)))
	}
	return nil
}

func cancelAllTasksScript(userID string) string {
	return "$ErrorActionPreference='Stop'; $sid=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(" + psEncodedLiteral(userID) + ")); $svc=New-Object -ComObject Schedule.Service; $svc.Connect(); $root=$svc.GetFolder('\\'); [Console]::Out.Write('CHAUKAS_CONNECTED;'); [Console]::Out.Flush(); function Get-ChaukasTasks { foreach($task in $root.GetTasks(1)) { if($task.Name -cmatch '^ChaukasExpire_[0-9a-f]{32}$') { $xml=[xml]$task.Xml; $owners=@($xml.Task.Principals.Principal | ForEach-Object { [string]$_.UserId }); if($owners.Count -ne 1 -or [string]::IsNullOrWhiteSpace($owners[0])) { throw 'Could not verify task owner.' }; if($owners[0] -ceq $sid) { $task } } } }; $chaukasTasks=@(Get-ChaukasTasks); [Console]::Out.Write('CHAUKAS_ENUMERATED;'); [Console]::Out.Flush(); foreach($task in $chaukasTasks) { $root.DeleteTask($task.Name,0) }; [Console]::Out.Write('CHAUKAS_DELETED;'); [Console]::Out.Flush(); $remaining=@(Get-ChaukasTasks); if($remaining.Count -ne 0) { throw 'Current-user Chaukas tasks remain after cleanup.' }; [Console]::Out.Write('CHAUKAS_TASK_CLEANUP_OK')"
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
