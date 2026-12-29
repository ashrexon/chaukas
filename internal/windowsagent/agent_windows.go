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
try { $h=Get-HotFix | Sort-Object -Property InstalledOn -Descending | Select-Object -First 1; if ($h) { $r.hotfixId=[string]$h.HotFixID; if ($h.InstalledOn) { $r.hotfixDate=$h.InstalledOn.ToString('yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture) } } } catch {}
try { $a=@(Get-CimInstance -Namespace root/SecurityCenter2 -Query 'SELECT productState FROM AntivirusProduct' -ErrorAction Stop); $r.antivirusCount=$a.Count; $r.antivirusStates=@($a | Select-Object -First 8 -ExpandProperty productState) } catch {}
try { $b=@(Get-BitLockerVolume -ErrorAction Stop); $r.bitlockerVolumes=$b.Count; $r.bitlockerProtected=@($b | Where-Object { [int]$_.ProtectionStatus -eq 1 }).Count } catch {}
$r | ConvertTo-Json -Compress -Depth 3
`

var ReadPlan = []string{
	"[No admin] Localized ProductName, DisplayVersion, EditionID, CurrentBuildNumber and UBR from fixed registry paths, plus ProductType; Windows release classification uses ProductType/EditionID rather than translated display text.",
	"[No admin] Newest local Get-HotFix HotFixID and install date only; this is not a full installed-update list or proof all updates are current.",
	"[Administrator] Windows Security Center AntivirusProduct rows selected for productState only: registration count and up to eight numeric product-state codes. Product names/paths are not queried or sent and this is not a health verdict; Windows Server is reported could_not_check.",
	"[Administrator] Stored EnableFirewall values for Domain, Private/Standard and Public profiles from fixed machine registry paths; effective firewall policy can differ.",
	"[Administrator] Get-BitLockerVolume volume count and numeric ProtectionStatus protection-on count only; no volume names and no other encryption product. Missing/empty data is could_not_check.",
	"[Administrator] On Windows clients, NetUserEnum level 2 returns local account records to memory. Chaukas reads only Flags and LastLogon, then sends account count, disabled count, no-logon/over-90-days count, and built-in Administrators member count. Account names, full names, comments, home/workstation/logon-server fields are not dereferenced or sent; Windows returns the API password field as NULL and Chaukas never reads it. Windows Server account scope may be domain-backed, so those counts are not guessed.",
	"[Administrator] Local SAM minimum password length, maximum password age and lockout threshold only. Password contents are never read; domain policy may differ.",
	"[No admin] Local fDenyTSConnections setting only; no service/firewall/effective-policy check. Home edition is could_not_check because it cannot host incoming Remote Desktop.",
	"[Administrator] Local share count only; share names and comments are not used or sent.",
	"[No admin] Counts of value names in the fixed machine 32/64-bit and current-user Run/RunOnce keys; commands and names are not sent.",
	"[No admin] Installed-software DisplayName text is read locally for a count and fixed remote-control-name matches; names and versions are not sent. Risky/outdated version status is always could_not_check because no current vendor advisory catalog is used.",
	"[No admin] Numeric authentication type from the first connected Wi-Fi interface; network/profile name, SSID and key are not used or sent. No connection or unknown type is could_not_check.",
	"Administrator-only sources are queried only when the agent is elevated; in a normal-user run those sources are not read and their checks say could_not_check. Before consent, this list describes the complete one-run read scope. The result sends the PC hostname, Windows product/release/edition/build label, run privilege, each fixed check ID/status/detail, source, device-reported read time and Administrator-required label. No passwords, personal document contents or browsing history are read or sent.",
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
	osName, release, edition, build, productType := windowsRelease()
	privilege := "normal"
	if elevated {
		privilege = "administrator"
	}
	facts, factsErr := readSystemFacts(ctx, productType, elevated)
	checks := make([]audit.Check, 0, len(audit.ExpectedCheckIDs("Windows")))
	checks = append(checks, annotateCheck(updateDetail(facts, factsErr), time.Now().UTC()))
	checks = append(checks, annotateCheck(supportedVersionCheck(osName, productType, release, edition, build, now), time.Now().UTC()))
	checks = append(checks, annotateCheck(antivirusCheck(facts, factsErr, elevated, productType), time.Now().UTC()))
	checks = append(checks, annotateCheck(firewallCheck(elevated), time.Now().UTC()))
	checks = append(checks, annotateCheck(bitlockerCheck(facts, factsErr, elevated), time.Now().UTC()))
	checks = append(checks, annotateCheck(accountCheck(now, elevated, productType), time.Now().UTC()))
	checks = append(checks, annotateCheck(passwordPolicyCheck(elevated), time.Now().UTC()))
	checks = append(checks, annotateCheck(remoteDesktopCheck(edition, productType), time.Now().UTC()))
	checks = append(checks, annotateCheck(shareCheck(elevated), time.Now().UTC()))
	checks = append(checks, annotateCheck(autorunCheck(), time.Now().UTC()))
	checks = append(checks, annotateCheck(softwareRiskCheck(), time.Now().UTC()))
	checks = append(checks, annotateCheck(wifiCheck(), time.Now().UTC()))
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
	annotateChecks(checks, now, elevated)
	for i := range checks {
		checks[i].Source = bounded("Not read because Windows security initialization failed. Expected source: "+checks[i].Source, 256)
	}
	return audit.Result{Version: audit.ProtocolVersion, Hostname: "unknown", OS: "Windows", Privilege: privilege, Checks: checks}
}

type checkMetadata struct {
	source        string
	adminRequired bool
}

var windowsCheckMetadata = map[string]checkMetadata{
	"updates":              {"Get-HotFix: newest locally listed hotfix ID and InstalledOn date", false},
	"supported_version":    {`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion: ProductName, DisplayVersion, EditionID, CurrentBuildNumber, UBR; HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions: ProductType; bundled lifecycle dates`, false},
	"antivirus":            {"Windows Security Center root/SecurityCenter2 AntivirusProduct: productState-only query, registration count and up to eight numeric codes; Server is not covered", true},
	"firewall":             {`HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall and HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy: EnableFirewall for Domain/Standard/Public`, true},
	"disk_encryption":      {"Get-BitLockerVolume: volume count and numeric ProtectionStatus only", true},
	"accounts":             {"NetUserEnum level 2: local account flags and last-logon times; Windows returns its password field as NULL and Chaukas never reads it; localized built-in Administrators name is resolved from its SID", true},
	"password_lock_policy": {"NetUserModalsGet levels 0 and 3: minimum length, maximum age, lockout threshold", true},
	"remote_desktop":       {`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server: fDenyTSConnections DWORD only`, false},
	"shares":               {"NetShareEnum level 1: local share count only", true},
	"autorun":              {"Registry value-name counts only in machine 64/32-bit and current-user Run/RunOnce keys", false},
	"software_risk":        {"Uninstall registry DisplayName values: count and fixed remote-control-name matches; no versions or names sent", false},
	"wifi_security":        {"WLAN API WlanQueryInterface: connected interface authentication algorithm only; no profile name or SSID used", false},
}

func annotateChecks(checks []audit.Check, now time.Time, _ bool) {
	for i := range checks {
		checks[i] = annotateCheck(checks[i], now)
	}
}

func annotateCheck(check audit.Check, readAt time.Time) audit.Check {
	metadata, ok := windowsCheckMetadata[check.ID]
	if !ok {
		return couldNot(check.ID, "No fixed source description is available for this check.")
	}
	source := metadata.source
	if strings.Contains(check.Detail, "requires an elevated Administrator run") {
		source = "Not read; elevated Administrator required. Expected source: " + source
	}
	if strings.Contains(check.Detail, "Windows Server account scope") {
		source = "Not read; Server local/domain account scope is unknown. Expected source: " + source
	}
	if check.ID == "accounts" && strings.Contains(check.Detail, "Windows product type was unavailable") {
		source = "Not read; Windows product type was unavailable. Expected source: " + source
	}
	if check.ID == "antivirus" && (strings.Contains(check.Detail, "Windows Server") || strings.Contains(check.Detail, "product type was unavailable")) {
		source = "Not read; Windows Security Center support was not established for this product type. Expected source: " + source
	}
	if check.Status == "could_not_check" && strings.Contains(check.Detail, "unavailable") && !strings.HasPrefix(source, "Not read;") {
		source = "Read attempted; a usable value was unavailable. Expected source: " + source
	}
	check.Source = bounded(source, 256)
	check.ReadAt = readAt.UTC()
	check.AdminRequired = metadata.adminRequired
	return check
}

func windowsRelease() (osName, release, edition, build, productType string) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "Windows", "", "", "", ""
	}
	defer key.Close()
	product, _, _ := key.GetStringValue("ProductName")
	release, _, _ = key.GetStringValue("DisplayVersion")
	build, _, _ = key.GetStringValue("CurrentBuildNumber")
	edition, _, _ = key.GetStringValue("EditionID")
	updateBuild, _, _ := key.GetIntegerValue("UBR")
	productType = windowsProductType()
	label := windowsOSLabel(product, release, build, updateBuild)
	return bounded(label, audit.MaxTextBytes), strings.TrimSpace(release), strings.TrimSpace(edition), strings.TrimSpace(build), productType
}

func windowsOSLabel(product, release, build string, updateBuild uint64) string {
	label := "Windows"
	if product = strings.TrimSpace(product); product != "" {
		label += " (" + product + ")"
	}
	if release = strings.TrimSpace(release); release != "" {
		label += " " + release
	}
	if build = strings.TrimSpace(build); build != "" {
		label += " build " + build
		if updateBuild != 0 {
			label += "." + strconv.FormatUint(updateBuild, 10)
		}
	}
	return label
}

func windowsProductType() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\ProductOptions`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer key.Close()
	value, _, err := key.GetStringValue("ProductType")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(value)
}

var supportCatalogReviewed = time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)

func supportedVersionCheck(osName, productType, release, edition, build string, now time.Time) audit.Check {
	if now.After(supportCatalogReviewed.Add(90 * 24 * time.Hour)) {
		return couldNot("supported_version", "The bundled Microsoft lifecycle table is older than 90 days; update Chaukas before relying on this check.")
	}
	buildNumber, parseErr := strconv.Atoi(build)
	if parseErr != nil || buildNumber < 1 {
		return couldNot("supported_version", "Windows build number was unavailable; lifecycle was not guessed.")
	}
	if productType == "ServerNT" || productType == "LanmanNT" {
		type serverRelease struct{ version, end string }
		serverReleases := map[int]serverRelease{
			14393: {"1607", "2027-01-12"},
			17763: {"1809", "2029-01-09"},
			20348: {"21H2", "2031-10-14"},
			26100: {"24H2", "2034-11-14"},
		}
		known, ok := serverReleases[buildNumber]
		if !ok || release != known.version {
			return couldNot("supported_version", "Windows Server build/release is not a recognized match in the bundled lifecycle table.")
		}
		switch edition {
		case "ServerStandard", "ServerDatacenter", "ServerEssentials", "ServerDatacenterAzureEdition":
		default:
			return couldNot("supported_version", "Windows Server edition is not in the bundled lifecycle table.")
		}
		return lifecycleCheck("Windows Server", release, edition, known.end, now)
	}
	if productType != "WinNT" {
		return couldNot("supported_version", "Windows client/server product type was not available from the local OS API; lifecycle was not guessed.")
	}
	isWindows11 := buildNumber >= 22000
	if isWindows11 {
		class := supportEditionClass(edition)
		if class == "enterprise_ltsc" && release == "24H2" {
			return lifecycleCheck("Windows 11 Enterprise LTSC", release, edition, "2029-10-09", now)
		}
		if class == "iot_ltsc" && release == "24H2" {
			return lifecycleCheck("Windows 11 IoT Enterprise LTSC", release, edition, "2034-10-10", now)
		}
		if class != "consumer" && class != "business" {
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
	if release == "22H2" && buildNumber == 19045 && supportEditionClass(edition) != "unknown" {
		return couldNot("supported_version", "Windows 10 22H2 standard servicing ended on 2025-10-14; this offline check cannot verify Extended Security Updates enrollment, so current support could not be determined.")
	}
	return couldNot("supported_version", "Windows release was detected, but its edition/release is not covered by the current offline lifecycle table.")
}

func supportEditionClass(edition string) string {
	value := strings.ToLower(strings.TrimSpace(edition))
	switch {
	case strings.HasPrefix(value, "iotenterprise"):
		return "iot_ltsc"
	case value == "enterprises":
		return "enterprise_ltsc"
	case value == "core" || value == "coren" || value == "coresinglelanguage" || value == "corecountryspecific" || value == "coreconnected" || value == "coreconnectedn":
		return "consumer"
	case strings.Contains(value, "professional") || strings.Contains(value, "business") || strings.Contains(value, "enterprise") || strings.Contains(value, "education"):
		return "business"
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

func readSystemFacts(ctx context.Context, productType string, elevated bool) (psFacts, error) {
	var facts psFacts
	windowsDir, systemDir, powershell, err := powershellPath()
	if err != nil {
		return facts, err
	}
	command := exec.CommandContext(ctx, powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", systemFactsScriptFor(productType, elevated))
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
	facts, err = decodeSystemFacts(stdout.Bytes())
	if err != nil {
		return psFacts{}, err
	}
	return facts, nil
}

func systemFactsScriptFor(productType string, elevated bool) string {
	const antivirusQuery = "try { $a=@(Get-CimInstance -Namespace root/SecurityCenter2 -Query 'SELECT productState FROM AntivirusProduct' -ErrorAction Stop); $r.antivirusCount=$a.Count; $r.antivirusStates=@($a | Select-Object -First 8 -ExpandProperty productState) } catch {}\n"
	const bitlockerQuery = "try { $b=@(Get-BitLockerVolume -ErrorAction Stop); $r.bitlockerVolumes=$b.Count; $r.bitlockerProtected=@($b | Where-Object { [int]$_.ProtectionStatus -eq 1 }).Count } catch {}\n"
	script := systemFactsScript
	if productType != "WinNT" || !elevated {
		script = strings.Replace(script, antivirusQuery, "", 1)
	}
	if !elevated {
		script = strings.Replace(script, bitlockerQuery, "", 1)
	}
	return script
}

func decodeSystemFacts(data []byte) (psFacts, error) {
	var facts psFacts
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&facts); err != nil {
		return psFacts{}, errors.New("fixed Windows inventory output was invalid")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return psFacts{}, errors.New("fixed Windows inventory output had trailing data")
	}
	if facts.AntivirusCount < -1 || facts.AntivirusCount > 256 || len(facts.AntivirusStates) > 8 || facts.BitlockerVolumes < -1 || facts.BitlockerVolumes > 256 || facts.BitlockerProtected < 0 || facts.BitlockerProtected > 256 || (facts.BitlockerVolumes >= 0 && facts.BitlockerProtected > facts.BitlockerVolumes) {
		return psFacts{}, errors.New("fixed Windows inventory output had out-of-range facts")
	}
	for _, state := range facts.AntivirusStates {
		if state < 0 || uint64(state) > uint64(^uint32(0)) {
			return psFacts{}, errors.New("fixed Windows inventory output had an out-of-range antivirus state")
		}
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
		return couldNot("updates", "Newest locally listed hotfix: "+bounded(facts.HotfixID, 40)+" ("+bounded(date, 20)+"). Windows does not provide a reliable complete pending-update view through this check, so current update status could not be determined.")
	}
	return audit.Check{ID: "updates", Status: "could_not_check", Detail: "No reliable local hotfix record was available."}
}

func antivirusCheck(facts psFacts, err error, elevated bool, productType string) audit.Check {
	if !elevated {
		return needAdmin("antivirus")
	}
	if productType == "ServerNT" || productType == "LanmanNT" {
		return couldNot("antivirus", "Windows Security Center antivirus registration is not a supported source on Windows Server; this check did not decide whether antivirus is present.")
	}
	if productType != "WinNT" {
		return couldNot("antivirus", "Windows product type was unavailable; antivirus source support was not guessed.")
	}
	if err != nil || facts.AntivirusCount < 0 {
		return couldNot("antivirus", "Windows Security Center antivirus registrations were unavailable.")
	}
	if facts.AntivirusCount == 0 {
		return couldNot("antivirus", "Windows Security Center reported no registered antivirus products; this cannot establish whether a third-party product is installed or healthy.")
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
	if facts.BitlockerVolumes == 0 {
		return couldNot("disk_encryption", "Get-BitLockerVolume returned no volumes; disk-encryption state could not be established.")
	}
	return audit.Check{ID: "disk_encryption", Status: "observed", Detail: fmt.Sprintf("BitLocker reports %d volume(s), with protection on for %d. Other encryption products are not checked.", facts.BitlockerVolumes, facts.BitlockerProtected)}
}

func firewallCheck(elevated bool) audit.Check {
	if !elevated {
		return needAdmin("firewall")
	}
	profiles := []string{"DomainProfile", "StandardProfile", "PublicProfile"}
	values := make([]firewallValue, 0, len(profiles))
	for _, profile := range profiles {
		value, ok := firewallProfile(profile)
		values = append(values, firewallValue{value: value, available: ok})
	}
	return firewallCheckFrom(values, elevated)
}

type firewallValue struct {
	value     uint64
	available bool
}

func firewallCheckFrom(values []firewallValue, elevated bool) audit.Check {
	if !elevated {
		return needAdmin("firewall")
	}
	if len(values) != 3 {
		return couldNot("firewall", "Expected three local firewall profile values; the inventory was incomplete.")
	}
	enabled := 0
	for _, item := range values {
		if !item.available || item.value > 1 {
			return couldNot("firewall", "One or more local firewall profile settings were unavailable or had an unknown value.")
		}
		if item.value == 1 {
			enabled++
		}
	}
	return audit.Check{ID: "firewall", Status: "observed", Detail: fmt.Sprintf("Stored Domain, Private, and Public profile values report firewall enabled for %d of 3 profiles; effective policy may differ.", enabled)}
}

func firewallProfile(profile string) (uint64, bool) {
	policyPath := `SOFTWARE\Policies\Microsoft\WindowsFirewall\` + profile
	localPath := `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\` + profile
	if value, ok, err := registryDWORDRead(registry.LOCAL_MACHINE, policyPath, "EnableFirewall"); ok {
		return value, true
	} else if err != nil && !registryValueMissing(err) {
		return 0, false
	}
	value, ok, err := registryDWORDRead(registry.LOCAL_MACHINE, localPath, "EnableFirewall")
	return value, ok && err == nil
}

func registryDWORD(root registry.Key, path, name string) (uint64, bool) {
	value, ok, err := registryDWORDRead(root, path, name)
	return value, ok && err == nil
}

func registryDWORDRead(root registry.Key, path, name string) (uint64, bool, error) {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return 0, false, err
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue(name)
	return value, err == nil, err
}

func registryValueMissing(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func accountCheck(now time.Time, elevated bool, productType string) audit.Check {
	if !elevated || productType != "WinNT" {
		return accountCheckFromPlatform(now, productType, elevated, nil, nil, 0, nil)
	}
	users, userErr := localAccountRows()
	admins, adminErr := localAdminMembers()
	return accountCheckFromPlatform(now, productType, elevated, users, userErr, admins, adminErr)
}

func accountCheckFromPlatform(now time.Time, productType string, elevated bool, users []userInfo2, userErr error, admins int, adminErr error) audit.Check {
	if !elevated {
		return needAdmin("accounts")
	}
	if productType == "ServerNT" || productType == "LanmanNT" {
		return couldNot("accounts", "Windows Server account scope may be local or domain-backed; the offline check cannot distinguish a domain controller, so account counts were not reported.")
	}
	if productType != "WinNT" {
		return couldNot("accounts", "Windows product type was unavailable; local account scope was not guessed.")
	}
	return accountCheckFrom(now, users, userErr, admins, adminErr)
}

func accountCheckFrom(now time.Time, users []userInfo2, userErr error, admins int, adminErr error) audit.Check {
	if userErr != nil {
		return couldNot("accounts", "Local account data was unavailable; no account counts were treated as complete.")
	}
	if adminErr != nil {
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

// userInfo2 mirrors USER_INFO_2. Microsoft documents that NetUserEnum returns
// its password member as NULL; the agent never dereferences that member.
type userInfo2 struct {
	Name                *uint16
	PasswordNotReturned *uint16
	PasswordAge         uint32
	Privilege           uint32
	HomeDir             *uint16
	Comment             *uint16
	Flags               uint32
	ScriptPath          *uint16
	AuthFlags           uint32
	FullName            *uint16
	UserComment         *uint16
	Parameters          *uint16
	Workstations        *uint16
	LastLogon           uint32
	LastLogoff          uint32
	AccountExpires      uint32
	MaxStorage          uint32
	UnitsPerWeek        uint32
	LogonHours          *byte
	BadPasswordCount    uint32
	LogonCount          uint32
	LogonServer         *uint16
	CountryCode         uint32
	CodePage            uint32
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
	groupName, _, _, lookupErr := adminSID.LookupAccount("")
	groupName, err = resolvedAdminGroupName(groupName, lookupErr)
	if err != nil {
		return 0, err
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

func resolvedAdminGroupName(name string, lookupErr error) (string, error) {
	name = strings.TrimSpace(name)
	if lookupErr != nil || name == "" {
		return "", errors.New("built-in administrator group name unavailable")
	}
	return name, nil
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
	return passwordPolicyCheckFrom(password.MinPasswordLength, password.MaxPasswordAge, lockout.LockoutThreshold, true, true)
}

func passwordPolicyCheckFrom(minimumLength, maximumAge, lockoutThreshold uint32, passwordRead, lockoutRead bool) audit.Check {
	if !passwordRead {
		return couldNot("password_lock_policy", "Password policy values were unavailable.")
	}
	if !lockoutRead {
		return couldNot("password_lock_policy", "Password settings were read, but lockout policy was unavailable.")
	}
	maxAge := "never"
	if maximumAge != 0xffffffff && maximumAge != 0 {
		maxAge = strconv.FormatUint(uint64(maximumAge/86400), 10) + " day(s)"
	}
	return audit.Check{ID: "password_lock_policy", Status: "observed", Detail: fmt.Sprintf("Local SAM policy reports minimum password length %d, maximum password age %s, and account lockout threshold %d. It does not inspect passwords and may not reflect a domain policy.", minimumLength, maxAge, lockoutThreshold)}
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

func remoteDesktopCheck(edition, productType string) audit.Check {
	value, ok := registryDWORD(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections")
	return remoteDesktopCheckFrom(value, ok, edition, productType)
}

func remoteDesktopCheckFrom(value uint64, available bool, edition, productType string) audit.Check {
	if !available {
		return couldNot("remote_desktop", "Remote Desktop local setting was unavailable.")
	}
	if productType != "ServerNT" && productType != "LanmanNT" && productType != "WinNT" {
		return couldNot("remote_desktop", "Windows product type is unknown; the local Remote Desktop flag is not enough to classify host support.")
	}
	if productType == "WinNT" && supportEditionClass(edition) == "consumer" {
		return couldNot("remote_desktop", "Windows Home cannot act as an incoming Remote Desktop host; the local registry flag is not a usable host verdict.")
	}
	if productType == "WinNT" {
		class := supportEditionClass(edition)
		if class != "business" && class != "enterprise_ltsc" {
			return couldNot("remote_desktop", "Windows client edition is not in the fixed Remote Desktop host support map; host support was not guessed.")
		}
	}
	if value > 1 {
		return couldNot("remote_desktop", "Remote Desktop registry flag had an unknown value.")
	}
	state := "disabled"
	if value == 0 {
		state = "enabled"
	}
	return audit.Check{ID: "remote_desktop", Status: "observed", Detail: "The local Remote Desktop registry setting is " + state + "; this does not prove the service, firewall, or effective policy allows connections."}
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
		return shareCheckFrom(0, false)
	}
	var buffer *byte
	var read, total, resume uint32
	r, _, _ := proc.Call(0, 1, uintptr(unsafe.Pointer(&buffer)), 0xffffffff, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if buffer != nil {
		defer windows.NetApiBufferFree(buffer)
	}
	if r != 0 || read > 4096 {
		return shareCheckFrom(0, false)
	}
	return shareCheckFrom(int(read), true)
}

func shareCheckFrom(count int, available bool) audit.Check {
	if !available || count < 0 || count > 4096 {
		return couldNot("shares", "Local share enumeration failed or exceeded its fixed limit.")
	}
	return audit.Check{ID: "shares", Status: "observed", Detail: fmt.Sprintf("Windows reports %d local share(s), including administrative shares; share names are not sent.", count)}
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
	counts := make([]registryValueCount, 0, len(paths))
	for _, item := range paths {
		key, err := registry.OpenKey(item.root, item.path, registry.QUERY_VALUE|item.view)
		if err != nil {
			counts = append(counts, registryValueCount{available: registryValueMissing(err)})
			if !registryValueMissing(err) {
				counts[len(counts)-1].available = false
			}
			continue
		}
		values, err := key.ReadValueNames(257)
		key.Close()
		if err != nil || len(values) > 256 {
			counts = append(counts, registryValueCount{available: false})
			continue
		}
		counts = append(counts, registryValueCount{count: len(values), available: true})
	}
	return autorunCheckFrom(counts)
}

type registryValueCount struct {
	count     int
	available bool
}

func autorunCheckFrom(counts []registryValueCount) audit.Check {
	if len(counts) != 6 {
		return couldNot("autorun", "The fixed machine/user Run and RunOnce key inventory was incomplete.")
	}
	total := 0
	for _, item := range counts {
		if !item.available || item.count < 0 || item.count > 256 {
			return couldNot("autorun", "One or more fixed Run/RunOnce registry keys could not be read completely.")
		}
		total += item.count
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
	installedNames := make([]string, 0, 128)
	complete := true
	for _, location := range locations {
		key, err := registry.OpenKey(location.root, location.path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|location.view)
		if err != nil {
			if !registryValueMissing(err) {
				complete = false
			}
			continue
		}
		names, err := key.ReadSubKeyNames(1025)
		key.Close()
		if err != nil || len(names) > 1024 {
			complete = false
			continue
		}
		for _, name := range names {
			entry, err := registry.OpenKey(location.root, location.path+`\`+name, registry.QUERY_VALUE|location.view)
			if err != nil {
				if !registryValueMissing(err) {
					complete = false
				}
				continue
			}
			displayName, _, readErr := entry.GetStringValue("DisplayName")
			entry.Close()
			if registryValueMissing(readErr) || (readErr == nil && displayName == "") {
				continue
			}
			if readErr != nil {
				complete = false
				continue
			}
			installedNames = append(installedNames, displayName)
		}
	}
	return softwareRiskCheckFrom(installedNames, complete, known)
}

func softwareRiskCheckFrom(installedNames []string, complete bool, reviewNames []string) audit.Check {
	matches := 0
	for _, displayName := range installedNames {
		lower := strings.ToLower(displayName)
		for _, reviewName := range reviewNames {
			if strings.Contains(lower, strings.ToLower(reviewName)) {
				matches++
				break
			}
		}
	}
	if !complete {
		return couldNot("software_risk", fmt.Sprintf("Installed-software inventory was incomplete (%d display-name(s) were readable, %d matched the fixed remote-control review list); risky or outdated versions could not be checked.", len(installedNames), matches))
	}
	return couldNot("software_risk", fmt.Sprintf("Read %d installed-software display name(s); %d matched the fixed remote-control review list. Current risky or outdated versions could not be checked because versions and a current vendor advisory catalog are not used.", len(installedNames), matches))
}

func wifiCheck() audit.Check {
	security, err := currentWiFiAuthentication()
	return wifiCheckFrom(security, err)
}

func wifiCheckFrom(security string, err error) audit.Check {
	if err != nil {
		return couldNot("wifi_security", "A connected Wi-Fi authentication type was unavailable; no network name was read.")
	}
	if strings.HasPrefix(security, "unknown authentication algorithm ") || security == "" {
		return couldNot("wifi_security", "The connected Wi-Fi authentication algorithm was not recognized; security type was not guessed.")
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
