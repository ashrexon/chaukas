//go:build windows

// Package windowsagent contains the fixed, read-only Windows endpoint checks.
package windowsagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"github.com/ashrexon/chaukas/internal/audit"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const systemFactsScript = `$ErrorActionPreference='Stop'
$r=[ordered]@{hotfixId='';hotfixDate='';antivirusCount=-1;antivirusStates=@();bitlockerVolumes=-1;bitlockerProtected=0}
try { $h=Get-HotFix | Sort-Object -Property InstalledOn -Descending | Select-Object -First 1; if ($h) { $r.hotfixId=[string]$h.HotFixID; if ($h.InstalledOn) { $r.hotfixDate=$h.InstalledOn.ToString('yyyy-MM-dd') } } } catch {}
try { $a=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct -ErrorAction Stop); $r.antivirusCount=$a.Count; $r.antivirusStates=@($a | Select-Object -First 8 -ExpandProperty productState) } catch {}
try { $b=@(Get-BitLockerVolume -ErrorAction Stop); $r.bitlockerVolumes=$b.Count; $r.bitlockerProtected=@($b | Where-Object { ([string]$_.ProtectionStatus -eq 'On') -or ([string]$_.ProtectionStatus -eq '1') }).Count } catch {}
$r | ConvertTo-Json -Compress -Depth 3
`

var ReadPlan = []string{
	"Windows release and local hotfix metadata; this does not prove that every update is installed.",
	"Windows Security Center antivirus registration and BitLocker volume state (administrator required).",
	"Local firewall profiles, local accounts, password/lock policy, Remote Desktop, and configured shares (administrator required where the OS restricts access).",
	"Fixed Run/RunOnce registry key counts and a small installed-software risk-name list; no program names are sent.",
	"Connected Wi-Fi authentication type through the Windows WLAN API; the network name is not read or sent.",
	"Supported Windows release is compared with a dated offline Microsoft lifecycle table; unknown or stale entries are could not check.",
}

func PrepareProcess() error {
	if err := windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32); err != nil {
		return errors.New("could not restrict Windows DLL loading to the system directory")
	}
	return nil
}

func OpenConsoleInput() (*os.File, error) {
	name, err := windows.UTF16PtrFromString("CONIN$")
	if err != nil {
		return nil, errors.New("could not identify the attached Windows console input")
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, errors.New("an attached Windows console is required for hidden invite input")
	}
	return os.NewFile(uintptr(handle), "CONIN$"), nil
}

func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func Collect(ctx context.Context, now time.Time) audit.Result {
	return collect(ctx, now, IsElevated())
}

func collect(ctx context.Context, now time.Time, elevated bool) audit.Result {
	if err := PrepareProcess(); err != nil {
		return unavailableResult(now, elevated, "Windows security initialization failed.")
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	host = bounded(host, audit.MaxHostnameBytes)
	osName, release, edition, build := windowsRelease()
	privilege := "normal"
	if elevated {
		privilege = "administrator"
	}
	facts, factsErr := readSystemFacts(ctx)
	checks := make([]audit.Check, 0, len(audit.ExpectedCheckIDs("Windows")))
	checks = append(checks, updateDetail(facts, factsErr))
	checks = append(checks, supportedVersionCheck(osName, release, edition, build, now))
	checks = append(checks, antivirusCheck(facts, factsErr, elevated))
	checks = append(checks, firewallCheck(elevated))
	checks = append(checks, bitlockerCheck(facts, factsErr, elevated))
	checks = append(checks, accountCheck(now, elevated))
	checks = append(checks, passwordPolicyCheck(elevated))
	checks = append(checks, remoteDesktopCheck())
	checks = append(checks, shareCheck(elevated))
	checks = append(checks, autorunCheck())
	checks = append(checks, softwareRiskCheck())
	checks = append(checks, wifiCheck())
	return audit.Result{Version: audit.ProtocolVersion, Hostname: host, OS: osName, Privilege: privilege, Checks: checks}
}

func unavailableResult(now time.Time, elevated bool, reason string) audit.Result {
	privilege := "normal"
	if elevated {
		privilege = "administrator"
	}
	checks := make([]audit.Check, 0, len(audit.ExpectedCheckIDs("Windows")))
	for _, id := range audit.ExpectedCheckIDs("Windows") {
		checks = append(checks, audit.Check{ID: id, Status: "could_not_check", Detail: reason})
	}
	return audit.Result{Version: audit.ProtocolVersion, Hostname: "unknown", OS: "Windows", Privilege: privilege, Checks: checks}
}

func windowsRelease() (osName, release, edition, build string) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "Windows", "", "", ""
	}
	defer key.Close()
	product, _, _ := key.GetStringValue("ProductName")
	release, _, _ = key.GetStringValue("DisplayVersion")
	build, _, _ = key.GetStringValue("CurrentBuildNumber")
	edition, _, _ = key.GetStringValue("EditionID")
	updateBuild, _, _ := key.GetIntegerValue("UBR")
	parts := []string{strings.TrimSpace(product), strings.TrimSpace(release)}
	label := strings.TrimSpace(strings.Join(parts, " "))
	if label == "" {
		label = "Windows"
	}
	if build != "" {
		label += " build " + build
		if updateBuild != 0 {
			label += "." + strconv.FormatUint(updateBuild, 10)
		}
	}
	return bounded(label, audit.MaxTextBytes), strings.TrimSpace(release), strings.TrimSpace(edition), strings.TrimSpace(build)
}

var supportCatalogReviewed = time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)

func supportedVersionCheck(osName, release, edition, build string, now time.Time) audit.Check {
	if now.After(supportCatalogReviewed.Add(90 * 24 * time.Hour)) {
		return couldNot("supported_version", "The bundled Microsoft lifecycle table is older than 90 days; update Chaukas before relying on this check.")
	}
	product := strings.ToLower(osName)
	if strings.Contains(product, "server") {
		end := ""
		switch {
		case strings.Contains(product, "server 2025"):
			end = "2034-11-14"
		case strings.Contains(product, "server 2022"):
			end = "2031-10-14"
		case strings.Contains(product, "server 2019"):
			end = "2029-01-09"
		case strings.Contains(product, "server 2016"):
			end = "2027-01-12"
		}
		return lifecycleCheck("Windows Server", release, edition, end, now)
	}
	buildNumber, _ := strconv.Atoi(build)
	isWindows11 := strings.HasPrefix(product, "windows 11") || buildNumber >= 22000
	if isWindows11 {
		class := supportEditionClass(edition)
		if class == "enterprise_ltsc" && release == "24H2" {
			return lifecycleCheck("Windows 11 Enterprise LTSC", release, edition, "2029-10-09", now)
		}
		if class == "iot_ltsc" && release == "24H2" {
			return lifecycleCheck("Windows 11 IoT Enterprise LTSC", release, edition, "2034-10-10", now)
		}
		if class != "consumer" && class != "enterprise" {
			return couldNot("supported_version", "Windows release was detected, but this edition is not in the bundled lifecycle table.")
		}
		dates := map[string][2]string{
			"23H2": {"2025-11-11", "2026-11-10"},
			"24H2": {"2026-10-13", "2027-10-12"},
			"25H2": {"2027-10-12", "2028-10-10"},
			"26H1": {"2028-03-14", "2029-03-13"},
			"26H2": {"2028-10-10", "2029-10-09"},
		}
		ends, ok := dates[release]
		if !ok {
			return couldNot("supported_version", "Windows 11 release was detected, but it is not in the bundled lifecycle table.")
		}
		end := ends[1]
		if class == "consumer" {
			end = ends[0]
		}
		return lifecycleCheck("Windows 11", release, edition, end, now)
	}
	if strings.HasPrefix(product, "windows 10") && release == "22H2" && buildNumber == 19045 {
		return audit.Check{ID: "supported_version", Status: "observed", Detail: "Windows 10 22H2 standard servicing ended on 2025-10-14; this offline check cannot verify an Extended Security Updates enrollment."}
	}
	return couldNot("supported_version", "Windows release was detected, but its edition/release is not covered by the current offline lifecycle table.")
}

func supportEditionClass(edition string) string {
	value := strings.ToLower(edition)
	switch {
	case strings.HasPrefix(value, "iotenterprise"):
		return "iot_ltsc"
	case value == "enterprises":
		return "enterprise_ltsc"
	case strings.Contains(value, "enterprise") || strings.Contains(value, "education"):
		return "enterprise"
	case value == "core" || strings.Contains(value, "professional") || strings.Contains(value, "home") || strings.Contains(value, "core"):
		return "consumer"
	default:
		return "unknown"
	}
}

func lifecycleCheck(product, release, edition, end string, now time.Time) audit.Check {
	if end == "" {
		return couldNot("supported_version", "Windows release was detected, but it is not in the bundled offline lifecycle table.")
	}
	state := "is listed to receive updates through " + end
	if now.UTC().Format("2006-01-02") > end {
		state = "reached its listed end-of-updates date " + end
	}
	return audit.Check{ID: "supported_version", Status: "observed", Detail: fmt.Sprintf("Bundled Microsoft lifecycle data says %s %s (%s) %s. Table reviewed 2026-12-29; this is not a check that the latest updates are installed.", bounded(product, 80), bounded(release, 20), bounded(edition, 40), state)}
}

type psFacts struct {
	HotfixID           string `json:"hotfixId"`
	HotfixDate         string `json:"hotfixDate"`
	AntivirusCount     int    `json:"antivirusCount"`
	AntivirusStates    []int  `json:"antivirusStates"`
	BitlockerVolumes   int    `json:"bitlockerVolumes"`
	BitlockerProtected int    `json:"bitlockerProtected"`
}

type limitedBuffer struct {
	bytes.Buffer
	limit    int
	tooLarge bool
}

func (b *limitedBuffer) Write(data []byte) (int, error) {
	if b.Len()+len(data) > b.limit {
		b.tooLarge = true
		return 0, errors.New("system fact output exceeded its fixed limit")
	}
	return b.Buffer.Write(data)
}

func readSystemFacts(ctx context.Context) (psFacts, error) {
	var facts psFacts
	windowsDir, systemDir, powershell, err := powershellPath()
	if err != nil {
		return facts, err
	}
	command := exec.CommandContext(ctx, powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", systemFactsScript)
	command.Dir = systemDir
	modulePath := filepath.Join(systemDir, "WindowsPowerShell", "v1.0", "Modules")
	temp := filepath.Join(windowsDir, "Temp")
	command.Env = []string{"SystemRoot=" + windowsDir, "windir=" + windowsDir, "PATH=" + systemDir, "PSModulePath=" + modulePath, "TEMP=" + temp, "TMP=" + temp}
	stdout := &limitedBuffer{limit: 8 << 10}
	stderr := &limitedBuffer{limit: 8 << 10}
	command.Stdout, command.Stderr = stdout, stderr
	if command.SysProcAttr == nil {
		command.SysProcAttr = &syscall.SysProcAttr{}
	}
	command.SysProcAttr.HideWindow = true
	if err := command.Run(); err != nil || stdout.tooLarge || stderr.tooLarge {
		return facts, errors.New("fixed Windows inventory query failed or exceeded its output limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&facts); err != nil {
		return psFacts{}, errors.New("fixed Windows inventory output was invalid")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return psFacts{}, errors.New("fixed Windows inventory output had trailing data")
	}
	return facts, nil
}

func powershellPath() (windowsDir, systemDir, powershell string, err error) {
	windowsDir, err = windows.GetSystemWindowsDirectory()
	if err != nil {
		return "", "", "", errors.New("could not locate the trusted Windows directory")
	}
	systemDir, err = windows.GetSystemDirectory()
	if err != nil || !filepath.IsAbs(windowsDir) || !filepath.IsAbs(systemDir) {
		return "", "", "", errors.New("could not locate the trusted Windows system directory")
	}
	powershell = filepath.Join(systemDir, "WindowsPowerShell", "v1.0", "powershell.exe")
	info, err := os.Lstat(powershell)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", "", "", errors.New("the trusted system PowerShell executable is unavailable")
	}
	return windowsDir, systemDir, powershell, nil
}

func updateDetail(facts psFacts, err error) audit.Check {
	if err == nil && facts.HotfixID != "" {
		date := facts.HotfixDate
		if date == "" {
			date = "date not reported"
		}
		return audit.Check{ID: "updates", Status: "observed", Detail: "Newest locally listed hotfix: " + bounded(facts.HotfixID, 40) + " (" + bounded(date, 20) + "). This does not prove every update is installed."}
	}
	return audit.Check{ID: "updates", Status: "could_not_check", Detail: "No reliable local hotfix record was available."}
}

func antivirusCheck(facts psFacts, err error, elevated bool) audit.Check {
	if !elevated {
		return needAdmin("antivirus")
	}
	if err != nil || facts.AntivirusCount < 0 {
		return couldNot("antivirus", "Windows Security Center antivirus registrations were unavailable.")
	}
	states := make([]string, 0, len(facts.AntivirusStates))
	for _, state := range facts.AntivirusStates {
		states = append(states, strconv.Itoa(state))
	}
	return audit.Check{ID: "antivirus", Status: "observed", Detail: fmt.Sprintf("Windows Security Center reports %d antivirus registration(s); local product-state codes %s are recorded without treating them as a health verdict.", facts.AntivirusCount, bounded(strings.Join(states, ","), 80))}
}

func bitlockerCheck(facts psFacts, err error, elevated bool) audit.Check {
	if !elevated {
		return needAdmin("disk_encryption")
	}
	if err != nil || facts.BitlockerVolumes < 0 {
		return couldNot("disk_encryption", "BitLocker volume state was unavailable.")
	}
	return audit.Check{ID: "disk_encryption", Status: "observed", Detail: fmt.Sprintf("BitLocker reports %d volume(s), with protection on for %d. Other encryption products are not checked.", facts.BitlockerVolumes, facts.BitlockerProtected)}
}

func firewallCheck(elevated bool) audit.Check {
	if !elevated {
		return needAdmin("firewall")
	}
	profiles := []string{"DomainProfile", "StandardProfile", "PublicProfile"}
	enabled, checked := 0, 0
	for _, profile := range profiles {
		value, ok := firewallProfile(profile)
		if !ok {
			continue
		}
		checked++
		if value {
			enabled++
		}
	}
	if checked != len(profiles) {
		return couldNot("firewall", "One or more local firewall profile settings were unavailable.")
	}
	return audit.Check{ID: "firewall", Status: "observed", Detail: fmt.Sprintf("Local Domain, Private, and Public profile settings report firewall enabled for %d of %d profiles; effective policy may differ.", enabled, len(profiles))}
}

func firewallProfile(profile string) (bool, bool) {
	policyPath := `SOFTWARE\Policies\Microsoft\WindowsFirewall\` + profile
	localPath := `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\` + profile
	if value, ok := registryDWORD(registry.LOCAL_MACHINE, policyPath, "EnableFirewall"); ok {
		return value != 0, true
	}
	value, ok := registryDWORD(registry.LOCAL_MACHINE, localPath, "EnableFirewall")
	return value != 0, ok
}

func registryDWORD(root registry.Key, path, name string) (uint64, bool) {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return 0, false
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue(name)
	return value, err == nil
}

func accountCheck(now time.Time, elevated bool) audit.Check {
	if !elevated {
		return needAdmin("accounts")
	}
	users, err := localAccountRows()
	if err != nil {
		return couldNot("accounts", "Local account or administrator group data was unavailable.")
	}
	admins, err := localAdminMembers()
	if err != nil {
		return couldNot("accounts", "Local account data was read, but administrator group membership was unavailable.")
	}
	unused := 0
	cutoff := uint32(now.Add(-90 * 24 * time.Hour).Unix())
	for _, item := range users {
		const accountDisabled = 0x0002
		if item.Flags&accountDisabled == 0 && (item.LastLogon == 0 || item.LastLogon < cutoff) {
			unused++
		}
	}
	return audit.Check{ID: "accounts", Status: "observed", Detail: fmt.Sprintf("Local SAM reports %d account(s), %d local Administrators group member(s), and %d enabled local account(s) with no recorded logon or a last logon over 90 days ago. Names are not sent; these counts need owner review.", len(users), admins, unused)}
}

type userInfo2 struct {
	Name             *uint16
	Password         *uint16
	PasswordAge      uint32
	Privilege        uint32
	HomeDir          *uint16
	Comment          *uint16
	Flags            uint32
	ScriptPath       *uint16
	AuthFlags        uint32
	FullName         *uint16
	UserComment      *uint16
	Parameters       *uint16
	Workstations     *uint16
	LastLogon        uint32
	LastLogoff       uint32
	AccountExpires   uint32
	MaxStorage       uint32
	UnitsPerWeek     uint32
	LogonHours       *byte
	BadPasswordCount uint32
	LogonCount       uint32
	LogonServer      *uint16
	CountryCode      uint32
	CodePage         uint32
}

func localAccountRows() ([]userInfo2, error) {
	var buffer *byte
	var read, total, resume uint32
	err := windows.NetUserEnum(nil, 2, 2, &buffer, 0xffffffff, &read, &total, &resume)
	if buffer != nil {
		defer windows.NetApiBufferFree(buffer)
	}
	if err != nil || read > 4096 {
		return nil, errors.New("local user enumeration failed or exceeded its limit")
	}
	if read == 0 {
		return []userInfo2{}, nil
	}
	entries := unsafe.Slice((*userInfo2)(unsafe.Pointer(buffer)), int(read))
	return append([]userInfo2(nil), entries...), nil
}

func localAdminMembers() (int, error) {
	adminSID, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return 0, err
	}
	groupName, _, _, err := adminSID.LookupAccount("")
	if err != nil || groupName == "" {
		return 0, errors.New("built-in administrator group name unavailable")
	}
	name, err := windows.UTF16PtrFromString(groupName)
	if err != nil {
		return 0, err
	}
	proc := windows.NewLazySystemDLL("netapi32.dll").NewProc("NetLocalGroupGetMembers")
	if err := proc.Find(); err != nil {
		return 0, err
	}
	var buffer *byte
	var read, total, resume uint32
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&buffer)), 0xffffffff, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if buffer != nil {
		defer windows.NetApiBufferFree(buffer)
	}
	if r != 0 || read > 4096 {
		return 0, errors.New("local Administrators membership unavailable")
	}
	return int(read), nil
}

func passwordPolicyCheck(elevated bool) audit.Check {
	if !elevated {
		return needAdmin("password_lock_policy")
	}
	modals, err := userModals(0)
	if err != nil {
		return couldNot("password_lock_policy", "Password policy values were unavailable.")
	}
	defer windows.NetApiBufferFree((*byte)(modals))
	password := (*userModalsInfo0)(modals)
	lock, err := userModals(3)
	if err != nil {
		return couldNot("password_lock_policy", "Password settings were read, but lockout policy was unavailable.")
	}
	defer windows.NetApiBufferFree((*byte)(lock))
	lockout := (*userModalsInfo3)(lock)
	maxAge := "never"
	if password.MaxPasswordAge != 0xffffffff && password.MaxPasswordAge != 0 {
		maxAge = strconv.FormatUint(uint64(password.MaxPasswordAge/86400), 10) + " day(s)"
	}
	return audit.Check{ID: "password_lock_policy", Status: "observed", Detail: fmt.Sprintf("Local policy reports minimum password length %d, maximum password age %s, and account lockout threshold %d. It does not inspect or judge passwords.", password.MinPasswordLength, maxAge, lockout.LockoutThreshold)}
}

type userModalsInfo0 struct {
	MinPasswordLength uint32
	MaxPasswordAge    uint32
	MinPasswordAge    uint32
	ForceLogoff       uint32
	HistoryLength     uint32
}

type userModalsInfo3 struct {
	LockoutDuration   uint32
	ObservationWindow uint32
	LockoutThreshold  uint32
}

func userModals(level uint32) (unsafe.Pointer, error) {
	proc := windows.NewLazySystemDLL("netapi32.dll").NewProc("NetUserModalsGet")
	if err := proc.Find(); err != nil {
		return nil, err
	}
	var buffer *byte
	r, _, _ := proc.Call(0, uintptr(level), uintptr(unsafe.Pointer(&buffer)))
	if r != 0 || buffer == nil {
		if buffer != nil {
			_ = windows.NetApiBufferFree(buffer)
		}
		return nil, errors.New("NetUserModalsGet failed")
	}
	return unsafe.Pointer(buffer), nil
}

func remoteDesktopCheck() audit.Check {
	value, ok := registryDWORD(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections")
	if !ok {
		return couldNot("remote_desktop", "Remote Desktop setting was unavailable.")
	}
	state := "disabled"
	if value == 0 {
		state = "enabled"
	}
	return audit.Check{ID: "remote_desktop", Status: "observed", Detail: "The local Remote Desktop registry setting is " + state + "; firewall and effective policy may differ."}
}

type shareInfo1 struct {
	Name   *uint16
	Type   uint32
	Remark *uint16
}

func shareCheck(elevated bool) audit.Check {
	if !elevated {
		return needAdmin("shares")
	}
	proc := windows.NewLazySystemDLL("netapi32.dll").NewProc("NetShareEnum")
	if err := proc.Find(); err != nil {
		return couldNot("shares", "Local share enumeration is unavailable.")
	}
	var buffer *byte
	var read, total, resume uint32
	r, _, _ := proc.Call(0, 1, uintptr(unsafe.Pointer(&buffer)), 0xffffffff, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if buffer != nil {
		defer windows.NetApiBufferFree(buffer)
	}
	if r != 0 || read > 4096 {
		return couldNot("shares", "Local share enumeration failed or exceeded its fixed limit.")
	}
	return audit.Check{ID: "shares", Status: "observed", Detail: fmt.Sprintf("Windows reports %d local share(s), including administrative shares; share names are not sent.", read)}
}

func autorunCheck() audit.Check {
	paths := []struct {
		root registry.Key
		path string
		view uint32
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, registry.WOW64_64KEY},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, registry.WOW64_64KEY},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, registry.WOW64_32KEY},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, registry.WOW64_32KEY},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, 0},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, 0},
	}
	total := 0
	for _, item := range paths {
		key, err := registry.OpenKey(item.root, item.path, registry.QUERY_VALUE|item.view)
		if err != nil {
			continue
		}
		values, err := key.ReadValueNames(256)
		key.Close()
		if err != nil {
			return couldNot("autorun", "One or more fixed autorun registry keys exceeded the read limit or were unavailable.")
		}
		total += len(values)
	}
	return audit.Check{ID: "autorun", Status: "observed", Detail: fmt.Sprintf("The fixed machine/user Run and RunOnce registry keys contain %d startup value(s); commands and names are not sent.", total)}
}

func softwareRiskCheck() audit.Check {
	type uninstallKey struct {
		root registry.Key
		path string
		view uint32
	}
	locations := []uninstallKey{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, registry.WOW64_64KEY},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, registry.WOW64_32KEY},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, 0},
	}
	known := []string{"anydesk", "teamviewer", "vnc", "remote utilities", "radmin"}
	installed, remoteTools := 0, 0
	for _, location := range locations {
		key, err := registry.OpenKey(location.root, location.path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|location.view)
		if err != nil {
			continue
		}
		names, err := key.ReadSubKeyNames(1024)
		key.Close()
		if err != nil {
			return couldNot("software_risk", "Installed-software inventory exceeded the fixed registry read limit.")
		}
		for _, name := range names {
			entry, err := registry.OpenKey(location.root, location.path+`\`+name, registry.QUERY_VALUE|location.view)
			if err != nil {
				continue
			}
			displayName, _, _ := entry.GetStringValue("DisplayName")
			entry.Close()
			if displayName == "" {
				continue
			}
			installed++
			lower := strings.ToLower(displayName)
			for _, risky := range known {
				if strings.Contains(lower, risky) {
					remoteTools++
					break
				}
			}
		}
	}
	if remoteTools > 0 {
		return audit.Check{ID: "software_risk", Status: "observed", Detail: fmt.Sprintf("Installed-software inventory found %d entry/entries matching a fixed remote-control review list among %d entries; this is not a vulnerability verdict. Outdated versions need current vendor data.", remoteTools, installed)}
	}
	return audit.Check{ID: "software_risk", Status: "could_not_check", Detail: fmt.Sprintf("Read %d installed-software inventory entry/entries, but no current offline vendor catalog is available to judge risky or outdated versions.", installed)}
}

func wifiCheck() audit.Check {
	security, err := currentWiFiAuthentication()
	if err != nil {
		return couldNot("wifi_security", "A connected Wi-Fi authentication type was unavailable; no network name was read.")
	}
	return audit.Check{ID: "wifi_security", Status: "observed", Detail: "Connected Wi-Fi authentication type: " + security + "; the network name and key were not read."}
}

type wlanInterfaceInfo struct {
	GUID  windows.GUID
	Name  [256]uint16
	State uint32
}

type wlanSSID struct {
	Length uint32
	Value  [32]byte
}

type wlanAssociationAttributes struct {
	SSID          wlanSSID
	BssType       uint32
	BSSID         [6]byte
	Padding       uint16
	PHYType       uint32
	PHYIndex      uint32
	SignalQuality uint32
	ReceiveRate   uint32
	TransmitRate  uint32
}

type wlanSecurityAttributes struct {
	SecurityEnabled int32
	OneXEnabled     int32
	AuthAlgorithm   uint32
	CipherAlgorithm uint32
}

type wlanConnectionAttributes struct {
	State       uint32
	Mode        uint32
	Profile     [256]uint16
	Association wlanAssociationAttributes
	Security    wlanSecurityAttributes
}

func currentWiFiAuthentication() (string, error) {
	dll := windows.NewLazySystemDLL("wlanapi.dll")
	open, enum, query, free, closeHandle := dll.NewProc("WlanOpenHandle"), dll.NewProc("WlanEnumInterfaces"), dll.NewProc("WlanQueryInterface"), dll.NewProc("WlanFreeMemory"), dll.NewProc("WlanCloseHandle")
	for _, proc := range []*windows.LazyProc{open, enum, query, free, closeHandle} {
		if err := proc.Find(); err != nil {
			return "", err
		}
	}
	var negotiated uint32
	var handle uintptr
	ret, _, _ := open.Call(2, 0, uintptr(unsafe.Pointer(&negotiated)), uintptr(unsafe.Pointer(&handle)))
	if ret != 0 || handle == 0 {
		return "", errors.New("WlanOpenHandle failed")
	}
	defer closeHandle.Call(handle, 0)
	var list unsafe.Pointer
	ret, _, _ = enum.Call(handle, 0, uintptr(unsafe.Pointer(&list)))
	if ret != 0 || list == nil {
		return "", errors.New("WlanEnumInterfaces failed")
	}
	defer free.Call(uintptr(list))
	count := *(*uint32)(list)
	if count > 32 {
		return "", errors.New("too many wireless interfaces")
	}
	for i := uint32(0); i < count; i++ {
		item := (*wlanInterfaceInfo)(unsafe.Add(list, uintptr(8)+uintptr(i)*unsafe.Sizeof(wlanInterfaceInfo{})))
		var size uint32
		var data unsafe.Pointer
		var valueType uint32
		ret, _, _ = query.Call(handle, uintptr(unsafe.Pointer(&item.GUID)), 7, 0, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&data)), uintptr(unsafe.Pointer(&valueType)))
		if data != nil {
			defer free.Call(uintptr(data))
		}
		if ret != 0 || data == nil || size < uint32(unsafe.Sizeof(wlanConnectionAttributes{})) {
			continue
		}
		attributes := (*wlanConnectionAttributes)(data)
		if attributes.State != 1 {
			continue
		}
		return authName(attributes.Security.AuthAlgorithm), nil
	}
	return "", errors.New("no connected Wi-Fi interface")
}

func authName(value uint32) string {
	switch value {
	case 1:
		return "Open"
	case 2:
		return "Shared-key (legacy)"
	case 3:
		return "WPA-Enterprise"
	case 4:
		return "WPA-Personal"
	case 5:
		return "WPA-None (legacy)"
	case 6:
		return "WPA2-Enterprise"
	case 7:
		return "WPA2-Personal"
	case 8:
		return "WPA3-Enterprise 192-bit"
	case 9:
		return "WPA3-Personal"
	case 10:
		return "Opportunistic Wireless Encryption (OWE)"
	case 11:
		return "WPA3-Enterprise"
	default:
		return fmt.Sprintf("unknown authentication algorithm %d", value)
	}
}

func check(id, status, detail string) audit.Check {
	return audit.Check{ID: id, Status: status, Detail: bounded(detail, audit.MaxTextBytes)}
}

func couldNot(id, detail string) audit.Check { return check(id, "could_not_check", detail) }
func needAdmin(id string) audit.Check {
	return couldNot(id, "This check requires an elevated Administrator run; no pass is reported.")
}

func bounded(value string, maxBytes int) string {
	var out strings.Builder
	for _, char := range strings.ToValidUTF8(value, "�") {
		if unicode.IsControl(char) || unicode.Is(unicode.Cf, char) {
			char = '?'
		}
		if out.Len()+utf8.RuneLen(char) > maxBytes {
			break
		}
		out.WriteRune(char)
	}
	return out.String()
}
