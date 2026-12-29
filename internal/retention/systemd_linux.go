//go:build linux

package retention

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ashrexon/chaukas/internal/securestore"
)

type systemdManager struct {
	unitDir   string
	systemctl string
	rm        string
	run       func(string, ...string) error
}

func newPlatformManager() Manager {
	return &systemdManager{run: runSystemCommand}
}

func runSystemCommand(command string, args ...string) error {
	output, err := exec.Command(command, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("system cleanup command failed: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (m *systemdManager) paths(dataPath string) (string, string, string, error) {
	absolute, err := filepath.Abs(dataPath)
	if err != nil {
		return "", "", "", err
	}
	sum := sha256.Sum256([]byte(absolute))
	name := "chaukas-expire-" + hex.EncodeToString(sum[:8])
	dir := m.unitDir
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", "", "", err
		}
		dir = filepath.Join(base, "systemd", "user")
	}
	return absolute, dir, name, nil
}

func (m *systemdManager) tools() (string, string, error) {
	systemctl := m.systemctl
	rm := m.rm
	if systemctl == "" {
		systemctl = trustedSystemBinary("/usr/bin/systemctl", "/bin/systemctl")
	}
	if rm == "" {
		rm = trustedSystemBinary("/usr/bin/rm", "/bin/rm")
	}
	if systemctl == "" || rm == "" {
		return "", "", errors.New("systemd and a trusted system file remover are required for automatic result expiry")
	}
	return systemctl, rm, nil
}

func trustedSystemBinary(candidates ...string) string {
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
			continue
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
			continue
		}
		return candidate
	}
	return ""
}

func (m *systemdManager) Schedule(dataPath string, deadline time.Time) error {
	if deadline.IsZero() || strings.ContainsAny(dataPath, "\x00\r\n") {
		return errors.New("invalid audit expiry path or deadline")
	}
	absolute, dir, name, err := m.paths(dataPath)
	if err != nil {
		return err
	}
	systemctl, rm, err := m.tools()
	if err != nil {
		return err
	}
	if err := ensureUnitDirectory(dir); err != nil {
		return err
	}
	servicePath := filepath.Join(dir, name+".service")
	timerPath := filepath.Join(dir, name+".timer")
	quotedData, err := systemdQuote(absolute)
	if err != nil {
		return err
	}
	quotedService, err := systemdQuote(servicePath)
	if err != nil {
		return err
	}
	quotedTimer, err := systemdQuote(timerPath)
	if err != nil {
		return err
	}
	quotedRM, err := systemdQuote(rm)
	if err != nil {
		return err
	}
	service := fmt.Sprintf(`[Unit]
Description=Delete expired Chaukas encrypted audit data
StartLimitIntervalSec=1d
StartLimitBurst=3

[Service]
Type=oneshot
Restart=on-failure
RestartSec=5m
ExecStart=%s -f -- %s
ExecStartPost=-%s --user disable --now %s.timer
ExecStartPost=-%s -f -- %s %s
ExecStartPost=-%s --user daemon-reload
`, quotedRM, quotedData, systemctl, name, quotedRM, quotedService, quotedTimer, systemctl)
	timer := fmt.Sprintf(`[Unit]
Description=Expire Chaukas encrypted audit data

[Timer]
OnCalendar=%s
Persistent=true
AccuracySec=1s
Unit=%s.service

[Install]
WantedBy=timers.target
`, deadline.UTC().Format("2006-01-02 15:04:05 UTC"), name)
	if err := securestore.WriteAtomic(servicePath, []byte(service), 0o600); err != nil {
		return err
	}
	if err := securestore.WriteAtomic(timerPath, []byte(timer), 0o600); err != nil {
		_ = os.Remove(servicePath)
		return err
	}
	if err := m.runner()(systemctl, "--user", "daemon-reload"); err != nil {
		m.removeUnitFiles(servicePath, timerPath)
		_ = m.runner()(systemctl, "--user", "daemon-reload")
		return err
	}
	if err := m.runner()(systemctl, "--user", "enable", "--now", name+".timer"); err != nil {
		_ = m.runner()(systemctl, "--user", "disable", "--now", name+".timer")
		m.removeUnitFiles(servicePath, timerPath)
		_ = m.runner()(systemctl, "--user", "daemon-reload")
		return err
	}
	return nil
}

func (m *systemdManager) Cancel(dataPath string) error {
	_, dir, name, err := m.paths(dataPath)
	if err != nil {
		return err
	}
	servicePath := filepath.Join(dir, name+".service")
	timerPath := filepath.Join(dir, name+".timer")
	_, serviceErr := os.Lstat(servicePath)
	_, timerErr := os.Lstat(timerPath)
	if errors.Is(serviceErr, os.ErrNotExist) && errors.Is(timerErr, os.ErrNotExist) {
		return nil
	}
	if serviceErr != nil && !errors.Is(serviceErr, os.ErrNotExist) {
		return serviceErr
	}
	if timerErr != nil && !errors.Is(timerErr, os.ErrNotExist) {
		return timerErr
	}
	if !errors.Is(timerErr, os.ErrNotExist) {
		systemctl, _, err := m.tools()
		if err != nil {
			return err
		}
		if err := m.runner()(systemctl, "--user", "disable", "--now", name+".timer"); err != nil {
			return err
		}
	}
	if err := m.removeUnitFiles(servicePath, timerPath); err != nil {
		return err
	}
	systemctl, _, err := m.tools()
	if err != nil {
		return err
	}
	return m.runner()(systemctl, "--user", "daemon-reload")
}

func (m *systemdManager) CancelAll() error {
	dir := m.unitDir
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		dir = filepath.Join(base, "systemd", "user")
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("systemd user unit directory is not a real directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	timers, services := map[string]bool{}, map[string]bool{}
	var failures []error
	invalid := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		var base, ext string
		switch {
		case strings.HasSuffix(name, ".timer") && validExpiryUnit(strings.TrimSuffix(name, ".timer")):
			base, ext = strings.TrimSuffix(name, ".timer"), ".timer"
		case strings.HasSuffix(name, ".service") && validExpiryUnit(strings.TrimSuffix(name, ".service")):
			base, ext = strings.TrimSuffix(name, ".service"), ".service"
		default:
			continue
		}
		info, statErr := os.Lstat(filepath.Join(dir, name))
		if statErr != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			invalid[base] = true
			failures = append(failures, fmt.Errorf("refuse non-regular or unavailable unit file %s", name))
			continue
		}
		switch ext {
		case ".timer":
			timers[base] = true
		case ".service":
			services[base] = true
		}
	}
	seen := map[string]bool{}
	for name := range timers {
		seen[name] = true
	}
	for name := range services {
		seen[name] = true
	}
	for name := range invalid {
		delete(seen, name)
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return errors.Join(failures...)
	}
	systemctl := m.systemctl
	if systemctl == "" {
		systemctl = trustedSystemBinary("/usr/bin/systemctl", "/bin/systemctl")
		if systemctl == "" {
			return errors.New("a trusted systemctl is required to cancel Chaukas expiry tasks")
		}
	}
	changed := false
	for _, name := range names {
		canRemove := true
		if timers[name] {
			if err := m.runner()(systemctl, "--user", "disable", "--now", name+".timer"); err != nil {
				failures = append(failures, fmt.Errorf("disable %s.timer: %w", name, err))
				canRemove = false
			}
		}
		if services[name] {
			if err := m.runner()(systemctl, "--user", "stop", name+".service"); err != nil {
				failures = append(failures, fmt.Errorf("stop %s.service: %w", name, err))
				canRemove = false
			}
		}
		if !canRemove {
			continue
		}
		for _, ext := range []string{".timer", ".service"} {
			path := filepath.Join(dir, name+ext)
			info, statErr := os.Lstat(path)
			if statErr == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
				failures = append(failures, fmt.Errorf("refuse to remove non-regular unit file %s", filepath.Base(path)))
				continue
			}
			if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
				failures = append(failures, fmt.Errorf("inspect %s: %w", filepath.Base(path), statErr))
				continue
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				failures = append(failures, fmt.Errorf("remove %s: %w", filepath.Base(path), err))
			} else if err == nil {
				changed = true
			}
		}
	}
	if changed {
		if err := m.runner()(systemctl, "--user", "daemon-reload"); err != nil {
			failures = append(failures, fmt.Errorf("reload systemd user units: %w", err))
		}
	}
	return errors.Join(failures...)
}

func validExpiryUnit(name string) bool {
	const prefix = "chaukas-expire-"
	if !strings.HasPrefix(name, prefix) || len(name) != len(prefix)+16 {
		return false
	}
	suffix := strings.TrimPrefix(name, prefix)
	decoded, err := hex.DecodeString(suffix)
	return err == nil && hex.EncodeToString(decoded) == suffix
}

func (m *systemdManager) runner() func(string, ...string) error {
	if m.run != nil {
		return m.run
	}
	return runSystemCommand
}

func (m *systemdManager) removeUnitFiles(paths ...string) error {
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func ensureUnitDirectory(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("systemd user unit directory is not protected")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	for current := resolved; ; current = filepath.Dir(current) {
		info, err := os.Stat(current)
		if err != nil || !info.IsDir() {
			return errors.New("systemd user unit path contains an invalid directory")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) {
			return errors.New("systemd user unit path contains a directory owned by another user")
		}
		stickyRootTmp := current == "/tmp" && st.Uid == 0 && info.Mode()&os.ModeSticky != 0 && info.Mode().Perm()&0o002 != 0
		if info.Mode().Perm()&0o022 != 0 && !stickyRootTmp {
			return errors.New("systemd user unit path contains a group- or other-writable directory")
		}
		if current == "/" {
			break
		}
	}
	return nil
}

func systemdQuote(value string) (string, error) {
	if strings.ContainsAny(value, "\x00\r\n") {
		return "", errors.New("unsupported control character in systemd path")
	}
	value = strings.ReplaceAll(value, "%", "%%")
	value = strings.ReplaceAll(value, "$", "$$")
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return `"` + value + `"`, nil
}
