//go:build windows

package retention

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/ashrexon/chaukas/internal/securestore"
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
	sum := sha256.Sum256([]byte(absolute))
	name := "ChaukasExpire_" + hex.EncodeToString(sum[:8])
	taskFile := filepath.Join(jobDir, name+".xml")
	markerFile := filepath.Join(jobDir, name+".scheduled")
	powershell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	schtasks := filepath.Join(os.Getenv("SystemRoot"), "System32", "schtasks.exe")
	if !filepath.IsAbs(powershell) || !filepath.IsAbs(schtasks) {
		return errors.New("Windows Task Scheduler tools are unavailable")
	}
	for _, path := range []string{powershell, schtasks} {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			return errors.New("Windows Task Scheduler tools are unavailable")
		}
	}
	current, err := user.Current()
	if err != nil || current.Uid == "" {
		return errors.New("could not identify the current Windows user for retention")
	}
	command := powershell
	arguments := "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -Command " + windowsQuoteArg(expiryPowerShell(absolute, name, markerFile))
	data, err := scheduledTaskXML(current.Uid, command, arguments, jobDir, deadline)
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
	output, err := exec.Command(schtasks, "/Create", "/TN", name, "/XML", taskFile, "/F").CombinedOutput()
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
	sum := sha256.Sum256([]byte(absolute))
	name := "ChaukasExpire_" + hex.EncodeToString(sum[:8])
	configDir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	jobDir := filepath.Join(configDir, "Chaukas", "retention")
	markerFile := filepath.Join(jobDir, name+".scheduled")
	if _, err := os.Lstat(markerFile); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	schtasks := filepath.Join(os.Getenv("SystemRoot"), "System32", "schtasks.exe")
	if !filepath.IsAbs(schtasks) {
		return errors.New("Windows Task Scheduler tools are unavailable")
	}
	output, err := exec.Command(schtasks, "/Delete", "/TN", name, "/F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("could not cancel automatic result deletion: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	if err := os.Remove(markerFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
