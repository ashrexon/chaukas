//go:build linux

// Package linuxagent contains fixed, read-only Linux checks. It never invokes a shell.
package linuxagent

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ashrexon/chaukas/internal/audit"
)

var ReadPlan = []string{
	"/etc/os-release: distribution and release label",
	"/var/lib/apt/periodic/update-success-stamp and /var/cache/dnf: local update metadata dates",
	"/etc/apt/apt.conf.d/20auto-upgrades and /etc/dnf/automatic.conf: automatic update settings",
	"/etc/group and /etc/passwd: administrator group and human-account counts only; names are not sent",
	"/etc/ssh/sshd_config: two fixed SSH security settings",
	"/proc/net/tcp, tcp6, udp, udp6: local TCP/UDP socket counts only",
	"/proc/mounts: root filesystem source label only",
	"/etc/exports and /etc/samba/smb.conf: configured share counts only",
	"/etc/systemd/system/multi-user.target.wants/{telnet.socket,vsftpd.service,proftpd.service,smb.service,nfs-server.service}: fixed service links",
	"Account last-use/unused status: no last-use data is read; reported as not checked.",
	"No supported local source is defined for firewall, desktop screen-lock, or end-of-support status; those are reported as not checked.",
}

func Collect(now time.Time) audit.Result {
	host, _ := os.Hostname()
	host = boundedText(host, audit.MaxHostnameBytes)
	if host == "" {
		host = "unknown"
	}
	privilege := "normal"
	if os.Geteuid() == 0 {
		privilege = "root"
	}
	osName, osCheck := readOS()
	checks := []audit.Check{
		osCheck,
		localUpdateCheck(now),
		check("support_status", "could_not_check", "No reliable offline support-status source is available."),
		autoUpdateCheck(),
		adminCheck(),
		check("unused_accounts", "could_not_check", "Account last-use metadata is not read, so unused accounts cannot be identified by this check."),
		sshCheck(),
		listenCheck(),
		rootFilesystemCheck(),
		check("firewall", "could_not_check", "Active firewall rules need a trusted platform API."),
		check("screen_lock", "could_not_check", "A desktop session is not reliably available to this one-run agent."),
		shareCheck(),
		riskyServiceCheck(),
	}
	for i := range checks {
		checks[i].Source = linuxCheckSource(checks[i].ID)
		checks[i].ReadAt = now.UTC()
		checks[i].AdminRequired = false
	}
	return audit.Result{Version: audit.ProtocolVersion, Hostname: host, OS: osName, Privilege: privilege, Checks: checks}
}

func linuxCheckSource(id string) string {
	switch id {
	case "os_release":
		return "/etc/os-release: PRETTY_NAME, ID, VERSION_ID"
	case "update_metadata":
		return "/var/lib/apt/periodic/update-success-stamp and /var/cache/dnf: modification time only"
	case "support_status":
		return "No supported offline support-status source; not checked"
	case "automatic_updates":
		return "/etc/apt/apt.conf.d/20auto-upgrades or /etc/dnf/automatic.conf: update settings only"
	case "admin_accounts":
		return "/etc/group and /etc/passwd: UID, shell and sudo/wheel count fields only"
	case "unused_accounts":
		return "No supported last-use source; not checked"
	case "ssh_settings":
		return "/etc/ssh/sshd_config: PermitRootLogin and PasswordAuthentication settings only"
	case "listening_ports":
		return "/proc/net/tcp, tcp6, udp, udp6: socket counts only"
	case "disk_encryption":
		return "/proc/mounts: root filesystem source label only; encryption state not verified"
	case "firewall":
		return "No trusted cross-distribution effective firewall API; not checked"
	case "screen_lock":
		return "No reliable one-run desktop-session screen-lock source; not checked"
	case "shares":
		return "/etc/exports and /etc/samba/smb.conf: configured share counts only"
	case "selected_services":
		return "Fixed systemd service-link paths: telnet, vsftpd, proftpd, Samba, NFS"
	default:
		return "Unknown fixed Linux check source"
	}
}

func readOS() (string, audit.Check) {
	data, err := readFixed("/etc/os-release", 16<<10)
	if err != nil {
		return "unknown", check("os_release", "could_not_check", "Distribution metadata is unavailable.")
	}
	values := map[string]string{}
	s := bufio.NewScanner(strings.NewReader(string(data)))
	for s.Scan() {
		line := s.Text()
		key, value, ok := strings.Cut(line, "=")
		if !ok || (key != "PRETTY_NAME" && key != "ID" && key != "VERSION_ID") {
			continue
		}
		value = strings.Trim(value, "\"'")
		values[key] = boundedText(value, audit.MaxTextBytes)
	}
	label := values["PRETTY_NAME"]
	if label == "" {
		label = strings.TrimSpace(values["ID"] + " " + values["VERSION_ID"])
	}
	if label == "" {
		label = "Linux"
	}
	return label, check("os_release", "observed", "Distribution and release label read from /etc/os-release.")
}

func localUpdateCheck(now time.Time) audit.Check {
	paths := []string{"/var/lib/apt/periodic/update-success-stamp", "/var/cache/dnf"}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err == nil && !info.ModTime().After(now.Add(5*time.Minute)) {
			return check("update_metadata", "observed", "Local package metadata was last changed "+info.ModTime().UTC().Format(time.RFC3339)+". This does not prove all updates are installed.")
		}
	}
	return check("update_metadata", "could_not_check", "No reliable local package update timestamp was found.")
}

func autoUpdateCheck() audit.Check {
	apt, err := readFixed("/etc/apt/apt.conf.d/20auto-upgrades", 8<<10)
	if err == nil {
		if strings.Contains(string(apt), `"1"`) {
			return check("automatic_updates", "observed", "APT automatic update settings are present; settings do not prove successful installation.")
		}
		return check("automatic_updates", "observed", "APT automatic update settings file is present; review it with IT.")
	}
	if _, err := readFixed("/etc/dnf/automatic.conf", 8<<10); err == nil {
		return check("automatic_updates", "observed", "DNF automatic update settings file is present; settings do not prove successful installation.")
	}
	return check("automatic_updates", "could_not_check", "No supported automatic update settings file was found.")
}

func adminCheck() audit.Check {
	data, err := readFixed("/etc/group", 1<<20)
	if err != nil {
		return check("admin_accounts", "could_not_check", "Administrator group metadata is unavailable.")
	}
	adminCount := 0
	s := bufio.NewScanner(strings.NewReader(string(data)))
	for s.Scan() {
		fields := strings.Split(s.Text(), ":")
		if len(fields) >= 4 && (fields[0] == "sudo" || fields[0] == "wheel") {
			adminCount += len(strings.Split(strings.Trim(fields[3], ","), ","))
			if fields[3] == "" {
				adminCount--
			}
		}
	}
	passwd, err := readFixed("/etc/passwd", 1<<20)
	if err != nil {
		return check("admin_accounts", "could_not_check", "Administrator groups are present, but local account metadata is unavailable.")
	}
	humanCount := 0
	users := bufio.NewScanner(strings.NewReader(string(passwd)))
	for users.Scan() {
		fields := strings.Split(users.Text(), ":")
		if len(fields) < 7 {
			continue
		}
		uid, parseErr := strconv.Atoi(fields[2])
		if parseErr == nil && uid >= 1000 && fields[6] != "/usr/sbin/nologin" && fields[6] != "/sbin/nologin" && fields[6] != "/bin/false" {
			humanCount++
		}
	}
	return check("admin_accounts", "observed", fmt.Sprintf("Found %d likely human local account(s) and %d explicit sudo/wheel member entrie(s). Names and last-use times are not sent or checked.", humanCount, max(adminCount, 0)))
}

func sshCheck() audit.Check {
	data, err := readFixed("/etc/ssh/sshd_config", 64<<10)
	if err != nil {
		return check("ssh_settings", "could_not_check", "OpenSSH server configuration is unavailable.")
	}
	if strings.Contains(string(data), "Include ") || strings.Contains(string(data), "Include\t") {
		return check("ssh_settings", "could_not_check", "OpenSSH uses included configuration files; they were not followed.")
	}
	values := map[string]string{}
	s := bufio.NewScanner(strings.NewReader(string(data)))
	for s.Scan() {
		fields := strings.Fields(strings.SplitN(s.Text(), "#", 2)[0])
		if len(fields) == 2 && (strings.EqualFold(fields[0], "PermitRootLogin") || strings.EqualFold(fields[0], "PasswordAuthentication")) {
			key := strings.ToLower(fields[0])
			value := strings.ToLower(fields[1])
			if value == "yes" || value == "no" || value == "prohibit-password" || value == "without-password" {
				values[key] = value
			}
		}
	}
	if len(values) == 0 {
		return check("ssh_settings", "could_not_check", "The two fixed SSH settings were not explicitly present.")
	}
	return check("ssh_settings", "observed", fmt.Sprintf("Read %d explicit SSH security setting(s); ask IT to confirm the effective configuration.", len(values)))
}

func listenCheck() audit.Check {
	count := 0
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"} {
		data, err := readFixed(path, 1<<20)
		if err != nil {
			continue
		}
		s := bufio.NewScanner(strings.NewReader(string(data)))
		first := true
		for s.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(s.Text())
			if len(fields) < 4 {
				continue
			}
			state := fields[3]
			if strings.HasPrefix(path, "/proc/net/udp") || state == "0A" {
				count++
			}
		}
	}
	return check("listening_ports", "observed", fmt.Sprintf("Found %d local TCP/UDP socket entries. No network probe was made.", count))
}

func rootFilesystemCheck() audit.Check {
	data, err := readFixed("/proc/mounts", 1<<20)
	if err != nil {
		return check("disk_encryption", "could_not_check", "Mount metadata is unavailable.")
	}
	s := bufio.NewScanner(strings.NewReader(string(data)))
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) >= 2 && fields[1] == "/" {
			return check("disk_encryption", "could_not_check", "Root filesystem source was inspected, but encryption cannot be confirmed from this label.")
		}
	}
	return check("disk_encryption", "could_not_check", "Root filesystem source was not found.")
}

func shareCheck() audit.Check {
	count := 0
	if data, err := readFixed("/etc/exports", 64<<10); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				count++
			}
		}
	}
	if data, err := readFixed("/etc/samba/smb.conf", 64<<10); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && !strings.EqualFold(line, "[global]") {
				count++
			}
		}
	}
	return check("shares", "observed", fmt.Sprintf("Found %d named NFS/Samba share sections in the fixed system configuration files.", count))
}

func riskyServiceCheck() audit.Check {
	base := "/etc/systemd/system/multi-user.target.wants"
	services := []string{"telnet.socket", "vsftpd.service", "proftpd.service", "smb.service", "nfs-server.service"}
	count := 0
	for _, name := range services {
		if _, err := os.Lstat(filepath.Join(base, name)); err == nil {
			count++
		}
	}
	return check("selected_services", "observed", fmt.Sprintf("Found %d enabled links among five fixed service names. Other init systems may not use these links.", count))
}

func readFixed(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, os.ErrPermission
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() > limit {
		return nil, os.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, os.ErrInvalid
	}
	return data, nil
}

func check(id, status, detail string) audit.Check {
	return audit.Check{ID: id, Status: status, Detail: detail}
}
func boundedText(value string, size int) string {
	value = strings.ToValidUTF8(value, "?")
	var out strings.Builder
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if out.Len()+len(string(r)) > size {
			break
		}
		out.WriteRune(r)
	}
	return out.String()
}

// CheckRootSafety refuses privileged execution from an untrusted executable or path.
func CheckRootSafety() error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("Linux agent is supported only on Linux")
	}
	if os.Geteuid() != 0 {
		return nil
	}
	os.Clearenv()
	if err := os.Chdir("/"); err != nil {
		return fmt.Errorf("set working directory: %w", err)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return rootExecutableSafe(exe)
}

func rootExecutableSafe(exe string) error {
	exe, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return err
	}
	info, err := os.Stat(exe)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("refusing root run: agent executable is writable by group or other users")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
		return fmt.Errorf("refusing root run: agent executable is not root-owned")
	}
	dir := filepath.Dir(exe)
	for {
		st, err := os.Stat(dir)
		if err != nil {
			return err
		}
		stickyTmp := dir == "/tmp" && st.Mode()&os.ModeSticky != 0 && st.Mode().Perm()&0o002 != 0
		if st.Mode().Perm()&0o022 != 0 && !stickyTmp {
			return fmt.Errorf("refusing root run: agent path has a group- or other-writable directory")
		}
		uid := uint32(^uint32(0))
		if raw, ok := st.Sys().(*syscall.Stat_t); ok {
			uid = raw.Uid
		}
		if uid != 0 && !stickyTmp {
			return fmt.Errorf("refusing root run: agent path is not root-owned")
		}
		if dir == "/" {
			break
		}
		dir = filepath.Dir(dir)
	}
	return nil
}
