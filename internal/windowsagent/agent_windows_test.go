//go:build windows

package windowsagent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ashrexon/chaukas/internal/agentclient"
	"github.com/ashrexon/chaukas/internal/audit"
)

func TestWindowsAgentResultUsesFixedCatalogAndValidStatuses(t *testing.T) {
	result := collect(context.Background(), time.Now(), false)
	if err := audit.ValidateResult(result); err != nil {
		t.Fatalf("normal-user result is invalid: %v", err)
	}
	if result.Privilege != "normal" || len(result.Checks) != 12 {
		t.Fatalf("unexpected Windows result envelope: privilege=%s checks=%d", result.Privilege, len(result.Checks))
	}
	adminOnly := map[string]bool{"antivirus": true, "firewall": true, "disk_encryption": true, "accounts": true, "password_lock_policy": true, "shares": true}
	for _, item := range result.Checks {
		if adminOnly[item.ID] && item.Status != "could_not_check" {
			t.Errorf("normal user got a non-could-not-check status for %s: %s", item.ID, item.Status)
		}
		if item.Status == "observed" && strings.Contains(strings.ToLower(item.Detail), "pass") {
			t.Errorf("check %s presents an observation as a pass: %s", item.ID, item.Detail)
		}
	}
}

func TestWindowsAgentPrivilegeMatchesCurrentToken(t *testing.T) {
	result := Collect(context.Background(), time.Now())
	want := "normal"
	if IsElevated() {
		want = "administrator"
	}
	if result.Privilege != want {
		t.Fatalf("agent reported privilege %q for current token, want %q", result.Privilege, want)
	}
	if want == "normal" {
		adminOnly := map[string]bool{"antivirus": true, "firewall": true, "disk_encryption": true, "accounts": true, "password_lock_policy": true, "shares": true}
		for _, item := range result.Checks {
			if adminOnly[item.ID] && item.Status != "could_not_check" {
				t.Errorf("non-admin current token got a non-could-not-check status for %s: %s", item.ID, item.Status)
			}
		}
	}
}

func TestWindowsAgentRunsPinnedFullAuditAgainstFakeHub(t *testing.T) {
	broker := audit.NewBroker()
	server := httptest.NewUnstartedServer(broker.Handler())
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	sum := sha256.Sum256(server.Certificate().Raw)
	secret, _, err := broker.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	parsed := audit.ParsedInvite{Endpoint: server.URL, Fingerprint: hex.EncodeToString(sum[:]), Secret: secret}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := agentclient.VerifyHub(ctx, parsed); err != nil {
		t.Fatalf("hub pin check failed: %v", err)
	}
	result := collect(ctx, time.Now(), false)
	if err := audit.ValidateResult(result); err != nil {
		t.Fatalf("agent result failed the shared wire validation: %v", err)
	}
	if err := agentclient.EnrollAndSubmit(ctx, parsed, result); err != nil {
		t.Fatalf("pinned result upload failed: %v", err)
	}
	received := broker.Results()
	if len(received) != 1 || received[0].Confirmed || received[0].Result.OS[:7] != "Windows" {
		t.Fatalf("fake hub did not keep exactly one pending Windows result (count=%d)", len(received))
	}
}

func TestPowerShellPathIgnoresSpoofedSystemRoot(t *testing.T) {
	old := os.Getenv("SystemRoot")
	if err := os.Setenv("SystemRoot", `C:\attacker-controlled`); err != nil {
		t.Fatal(err)
	}
	defer os.Setenv("SystemRoot", old)
	_, systemDir, powershell, err := powershellPath()
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(strings.ToLower(powershell), `c:\attacker-controlled`) || !strings.HasPrefix(strings.ToLower(powershell), strings.ToLower(systemDir)) {
		t.Fatalf("PowerShell path did not come from the Windows system directory: %q", powershell)
	}
}

func TestFixedPowerShellDoesNotAcceptUserCommands(t *testing.T) {
	for _, forbidden := range []string{"Read-Host", "$args", "Invoke-Expression", "Start-Process", "ConvertTo-SecureString"} {
		if strings.Contains(systemFactsScript, forbidden) {
			t.Fatalf("fixed system query contains a user-command path: %q", forbidden)
		}
	}
	if !strings.Contains(systemFactsScript, "SELECT productState FROM AntivirusProduct") || strings.Contains(systemFactsScript, "ExpandProperty displayName") || strings.Contains(systemFactsScript, "ExpandProperty pathToSignedProductExe") {
		t.Fatal("fake-free PowerShell inventory did not limit antivirus rows to the numeric productState field")
	}
	for _, productType := range []string{"ServerNT", "LanmanNT", ""} {
		if strings.Contains(systemFactsScriptFor(productType, true), "SecurityCenter2") {
			t.Errorf("unsupported product type %q still queries Windows Security Center", productType)
		}
	}
}

func TestAdministratorOnlyWindowsSourcesAreNotQueriedForNormalUser(t *testing.T) {
	normal := systemFactsScriptFor("WinNT", false)
	if strings.Contains(normal, "SecurityCenter2") || strings.Contains(normal, "Get-BitLockerVolume") {
		t.Fatal("normal-user PowerShell script still queries Administrator-only antivirus or BitLocker sources")
	}
	if strings.Contains(systemFactsScriptFor("ServerNT", true), "SecurityCenter2") {
		t.Fatal("Windows Server script still queries unsupported Security Center antivirus registration")
	}
	clientAdmin := systemFactsScriptFor("WinNT", true)
	if !strings.Contains(clientAdmin, "SecurityCenter2") || !strings.Contains(clientAdmin, "Get-BitLockerVolume") {
		t.Fatal("elevated Windows client script omitted its approved Administrator-only sources")
	}
	if got := firewallCheck(false); got.Status != "could_not_check" || !strings.Contains(got.Detail, "requires an elevated Administrator") {
		t.Fatalf("normal-user firewall check did not stop before reading: %+v", got)
	}
}

func TestWiFiAuthenticationNamesCoverWindowsEnums(t *testing.T) {
	want := map[uint32]string{
		1: "Open", 2: "Shared-key (legacy)", 3: "WPA-Enterprise", 4: "WPA-Personal",
		5: "WPA-None (legacy)", 6: "WPA2-Enterprise", 7: "WPA2-Personal",
		8: "WPA3-Enterprise 192-bit", 9: "WPA3-Personal",
		10: "Opportunistic Wireless Encryption (OWE)", 11: "WPA3-Enterprise",
	}
	for value, name := range want {
		if got := authName(value); got != name {
			t.Errorf("authName(%d) = %q, want %q", value, got, name)
		}
	}
}

func TestSupportedVersionUsesDatedOfflineLifecycleCatalog(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name, osName, productType, release, edition, build, wantDetail, wantStatus string
		at                                                                         time.Time
	}{
		{"Windows Server 2016", "Windows Server 2016 Standard", "ServerNT", "1607", "ServerStandard", "14393", "2027-01-12", "observed", now},
		{"Windows Server 2019", "Windows Server 2019 Standard", "LanmanNT", "1809", "ServerStandard", "17763", "2029-01-09", "observed", now},
		{"Windows Server 2025", "Windows Server 2025 Standard", "ServerNT", "24H2", "ServerStandard", "26100", "2034-11-14", "observed", now},
		{"Windows Server 2022", "Windows Server 2022 Standard", "LanmanNT", "21H2", "ServerStandard", "20348", "2031-10-14", "observed", now},
		{"Windows Server unknown edition", "Windows Server", "ServerNT", "24H2", "UnknownServerSKU", "26100", "not in the bundled lifecycle table", "could_not_check", now},
		{"Windows Server mismatched release", "Windows Server", "ServerNT", "23H2", "ServerStandard", "26100", "build/release is not a recognized match", "could_not_check", now},
		{"Windows Server unsupported build", "Windows Server 2012 R2", "ServerNT", "6.3", "ServerStandard", "9600", "build/release is not a recognized match", "could_not_check", now},
		{"Windows 10 Home", "Windows 10 Home", "WinNT", "22H2", "Core", "19045", "Extended Security Updates enrollment", "could_not_check", now},
		{"Windows 10 Pro", "Windows 10 Pro", "WinNT", "22H2", "Professional", "19045", "Extended Security Updates enrollment", "could_not_check", now},
		{"Windows 11 Home expired", "Windows 11 Home", "WinNT", "24H2", "CoreSingleLanguage", "26100", "reached its listed end-of-updates date 2026-10-13", "observed", now},
		{"Windows 11 Pro supported", "Windows 11 Pro", "WinNT", "24H2", "Professional", "26100", "2027-10-12", "observed", now},
		{"Windows 11 Pro non-English label", "Windows 11 Professionnel", "WinNT", "24H2", "Professional", "26100", "2027-10-12", "observed", now},
		{"Windows 11 IoT Enterprise LTSC", "Windows 11 IoT Enterprise LTSC", "WinNT", "24H2", "IoTEnterpriseS", "26100", "2034-10-10", "observed", now},
		{"Windows 11 unknown edition", "Windows 11", "WinNT", "26H2", "UnknownSKU", "26300", "not in the bundled lifecycle table", "could_not_check", now},
		{"unknown product type", "Windows 11 Pro", "", "26H2", "Professional", "26300", "product type was not available", "could_not_check", now},
		{"stale catalog", "Windows 11 Pro", "WinNT", "26H2", "Professional", "26300", "older than 90 days", "could_not_check", now.Add(91 * 24 * time.Hour)},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			got := supportedVersionCheck(test.osName, test.productType, test.release, test.edition, test.build, test.at)
			if got.Status != test.wantStatus || !strings.Contains(got.Detail, test.wantDetail) {
				t.Fatalf("support result=%+v; want status=%s and detail containing %q", got, test.wantStatus, test.wantDetail)
			}
		})
	}
}

func TestLocalizedWindowsProductNameStillUsesWindowsResultCatalog(t *testing.T) {
	label := windowsOSLabel("Microsoft Windows 11 Professionnel", "24H2", "26100", 1234)
	if !strings.HasPrefix(label, "Windows ") || !strings.Contains(label, "Professionnel") || !strings.Contains(label, "24H2") || !strings.Contains(label, "26100.1234") {
		t.Fatalf("localized Windows label lost its stable platform prefix or report detail: %q", label)
	}
	if len(audit.ExpectedCheckIDs(label)) != len(audit.ExpectedCheckIDs("Windows")) {
		t.Fatalf("localized Windows label selected a non-Windows check catalog: %q", label)
	}
}

func TestWindowsFakeOutputProfilesAcrossServerHomeProAndLocale(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	fakeFacts, err := decodeSystemFacts([]byte(`{"hotfixId":"KB9999999","hotfixDate":"2026-12-01","antivirusCount":1,"antivirusStates":[397568],"bitlockerVolumes":1,"bitlockerProtected":1}`))
	if err != nil {
		t.Fatal(err)
	}
	profiles := []struct {
		name, osName, productType, release, edition, build string
		wantSupport, wantAntivirus, wantRDP                string
	}{
		{"Windows Server 2025 fake", "Windows Server 2025 Standard", "ServerNT", "24H2", "ServerStandard", "26100", "2034-11-14", "Windows Security Center antivirus registration is not a supported source", "local Remote Desktop registry setting is disabled"},
		{"Windows 10 Home fake", "Windows 10 Home", "WinNT", "22H2", "Core", "19045", "Extended Security Updates enrollment", "1 antivirus registration", "Windows Home cannot act as an incoming Remote Desktop host"},
		{"Windows 10 Pro fake", "Windows 10 Pro", "WinNT", "22H2", "Professional", "19045", "Extended Security Updates enrollment", "1 antivirus registration", "local Remote Desktop registry setting is disabled"},
		{"Windows 11 Home fake", "Windows 11 Home", "WinNT", "24H2", "CoreSingleLanguage", "26100", "2026-10-13", "1 antivirus registration", "Windows Home cannot act as an incoming Remote Desktop host"},
		{"Windows 11 Pro fake", "Windows 11 Pro", "WinNT", "24H2", "Professional", "26100", "2027-10-12", "1 antivirus registration", "local Remote Desktop registry setting is disabled"},
		{"Windows 11 Pro French label fake", "Windows 11 Professionnel", "WinNT", "24H2", "Professional", "26100", "2027-10-12", "1 antivirus registration", "local Remote Desktop registry setting is disabled"},
	}
	for _, profile := range profiles {
		t.Run(profile.name, func(t *testing.T) {
			checks := []audit.Check{
				updateDetail(fakeFacts, nil),
				supportedVersionCheck(profile.osName, profile.productType, profile.release, profile.edition, profile.build, now),
				antivirusCheck(fakeFacts, nil, true, profile.productType),
				firewallCheckFrom([]firewallValue{{value: 1, available: true}, {value: 1, available: true}, {value: 0, available: true}}, true),
				bitlockerCheck(fakeFacts, nil, true),
				accountCheckFromPlatform(now, profile.productType, true, []userInfo2{{Flags: 0, LastLogon: uint32(now.Add(-120 * 24 * time.Hour).Unix())}, {Flags: 2}}, nil, 2, nil),
				passwordPolicyCheckFrom(12, 0xffffffff, 5, true, true),
				remoteDesktopCheckFrom(1, true, profile.edition, profile.productType),
				shareCheckFrom(3, true),
				autorunCheckFrom([]registryValueCount{{1, true}, {2, true}, {3, true}, {4, true}, {5, true}, {6, true}}),
				softwareRiskCheckFrom([]string{"TeamViewer Host"}, true, []string{"teamviewer", "anydesk", "vnc", "radmin"}),
				wifiCheckFrom("WPA2-Personal", nil),
			}
			annotateChecks(checks, now, true)
			wantStatuses := []string{"could_not_check", "observed", "observed", "observed", "observed", "observed", "observed", "observed", "observed", "observed", "could_not_check", "observed"}
			if profile.release == "22H2" {
				wantStatuses[1] = "could_not_check"
			}
			if profile.productType == "ServerNT" || profile.productType == "LanmanNT" {
				wantStatuses[2] = "could_not_check"
				wantStatuses[5] = "could_not_check"
			}
			if profile.edition == "Core" || profile.edition == "CoreSingleLanguage" {
				wantStatuses[7] = "could_not_check"
			}
			if err := audit.ValidateResult(audit.Result{Version: audit.ProtocolVersion, Hostname: "fake-pc", OS: profile.osName, Privilege: "administrator", Checks: checks}); err != nil {
				t.Fatalf("fake platform result was invalid: %v", err)
			}
			for index, check := range checks {
				if check.Status != wantStatuses[index] {
					t.Errorf("%s status=%s, want %s: %s", check.ID, check.Status, wantStatuses[index], check.Detail)
				}
				if check.Source == "" || !check.ReadAt.Equal(now) {
					t.Errorf("%s omitted source/read time: %+v", check.ID, check)
				}
			}
			if !strings.Contains(checks[1].Detail, profile.wantSupport) || !strings.Contains(checks[2].Detail, profile.wantAntivirus) || !strings.Contains(checks[7].Detail, profile.wantRDP) {
				t.Fatalf("fake profile was misclassified: support=%q antivirus=%q RDP=%q", checks[1].Detail, checks[2].Detail, checks[7].Detail)
			}
			if strings.Contains(checks[2].Detail, "Sample Third-Party Antivirus") || ((profile.productType != "ServerNT" && profile.productType != "LanmanNT") && !strings.Contains(checks[2].Detail, "397568")) {
				t.Fatal("antivirus result should use registration state only, never the product name")
			}
			if !checks[5].AdminRequired || checks[0].AdminRequired || checks[11].AdminRequired {
				t.Fatal("admin-required metadata does not match the fixed check catalog")
			}
			normalChecks := []audit.Check{
				updateDetail(fakeFacts, nil),
				supportedVersionCheck(profile.osName, profile.productType, profile.release, profile.edition, profile.build, now),
				antivirusCheck(fakeFacts, nil, false, profile.productType),
				firewallCheckFrom([]firewallValue{{value: 1, available: true}, {value: 1, available: true}, {value: 0, available: true}}, false),
				bitlockerCheck(fakeFacts, nil, false),
				accountCheckFromPlatform(now, profile.productType, false, []userInfo2{{Flags: 0}, {Flags: 2}}, nil, 2, nil),
				passwordPolicyCheckFrom(12, 0xffffffff, 5, false, false),
				remoteDesktopCheckFrom(1, true, profile.edition, profile.productType),
				shareCheckFrom(0, false),
				autorunCheckFrom([]registryValueCount{{1, true}, {2, true}, {3, true}, {4, true}, {5, true}, {6, true}}),
				softwareRiskCheckFrom([]string{"TeamViewer Host"}, true, []string{"teamviewer"}),
				wifiCheckFrom("WPA2-Personal", nil),
			}
			annotateChecks(normalChecks, now, false)
			for _, check := range normalChecks {
				if check.AdminRequired && check.Status != "could_not_check" {
					t.Errorf("normal-user %s check was not marked could_not_check: %+v", check.ID, check)
				}
				if check.AdminRequired != audit.CheckRequiresAdmin("Windows", check.ID) || !check.ReadAt.Equal(now) || check.Source == "" {
					t.Errorf("normal-user %s metadata is incomplete or inaccurate: %+v", check.ID, check)
				}
				if check.AdminRequired && !strings.HasPrefix(check.Source, "Not read; elevated Administrator required.") {
					t.Errorf("normal-user %s claims its protected source was read: %q", check.ID, check.Source)
				}
			}
		})
	}
}

func TestWindowsThirdPartyAntivirusRegistrationIsNotAHealthVerdict(t *testing.T) {
	registered := antivirusCheck(psFacts{AntivirusCount: 2, AntivirusStates: []int{397568, 266240}}, nil, true, "WinNT")
	if registered.Status != "observed" || !strings.Contains(registered.Detail, "2 antivirus registration(s)") || !strings.Contains(registered.Detail, "397568,266240") || strings.Contains(registered.Detail, "Third Party AV Name") || strings.Contains(strings.ToLower(registered.Detail), "healthy") {
		t.Fatalf("registered third-party output was treated as a health verdict or exposed names: %+v", registered)
	}
	missing := antivirusCheck(psFacts{AntivirusCount: 0}, nil, true, "WinNT")
	if missing.Status != "could_not_check" || !strings.Contains(missing.Detail, "cannot establish") {
		t.Fatalf("missing Security Center registration became a pass: %+v", missing)
	}
	server := antivirusCheck(psFacts{AntivirusCount: 1}, nil, true, "ServerNT")
	if server.Status != "could_not_check" || !strings.Contains(server.Detail, "Windows Server") {
		t.Fatalf("Windows Server antivirus state was guessed: %+v", server)
	}
	server = annotateCheck(server, time.Now())
	if !strings.HasPrefix(server.Source, "Not read;") {
		t.Fatalf("Windows Server Security Center source was reported as read: %+v", server)
	}
	unknown := antivirusCheck(psFacts{AntivirusCount: 1}, nil, true, "")
	if unknown.Status != "could_not_check" || !strings.Contains(unknown.Detail, "product type was unavailable") {
		t.Fatalf("unknown Windows product type was treated as a client AV result: %+v", unknown)
	}
	denied := antivirusCheck(psFacts{}, errors.New("fake access denied"), true, "WinNT")
	if denied.Status != "could_not_check" || !strings.Contains(denied.Detail, "unavailable") {
		t.Fatalf("unavailable third-party antivirus output became a pass: %+v", denied)
	}
}

func TestWindowsMetadataCatalogCoversEveryFixedCheck(t *testing.T) {
	ids := audit.ExpectedCheckIDs("Windows")
	if len(ids) != len(windowsCheckMetadata) {
		t.Fatalf("metadata catalog has %d entries for %d checks", len(windowsCheckMetadata), len(ids))
	}
	for _, id := range ids {
		metadata, ok := windowsCheckMetadata[id]
		if !ok || strings.TrimSpace(metadata.source) == "" || metadata.adminRequired != audit.CheckRequiresAdmin("Windows", id) {
			t.Errorf("Windows check %q has incomplete/mismatched source and privilege metadata: %+v", id, metadata)
		}
	}
}

func TestRemoteDesktopUnknownWindowsClientEditionIsNotObservedAsEnabled(t *testing.T) {
	for _, test := range []struct {
		name, edition, productType, wantStatus string
	}{
		{"Home", "Core", "WinNT", "could_not_check"},
		{"Pro", "Professional", "WinNT", "observed"},
		{"localized Pro label", "Professional", "WinNT", "observed"},
		{"unknown client edition", "UnknownSKU", "WinNT", "could_not_check"},
		{"unknown product type", "Professional", "", "could_not_check"},
		{"Server", "ServerStandard", "ServerNT", "observed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := remoteDesktopCheckFrom(0, true, test.edition, test.productType)
			if got.Status != test.wantStatus {
				t.Fatalf("RDP setting classified as %q, want %q: %+v", got.Status, test.wantStatus, got)
			}
			if test.wantStatus == "could_not_check" && strings.TrimSpace(got.Detail) == "" {
				t.Fatal("unknown RDP support case has no reason")
			}
		})
	}
}

func TestWindowsServerAccountScopeIsNotLabeledLocalSAM(t *testing.T) {
	for _, productType := range []string{"ServerNT", "LanmanNT"} {
		got := accountCheckFromPlatform(time.Now(), productType, true, []userInfo2{{Flags: 0}}, nil, 1, nil)
		if got.Status != "could_not_check" || !strings.Contains(got.Detail, "domain controller") {
			t.Errorf("Server account scope was treated as a local SAM result: %+v", got)
		}
		annotated := annotateCheck(got, time.Now())
		if !strings.HasPrefix(annotated.Source, "Not read; Server local/domain account scope is unknown.") {
			t.Errorf("Server account source was reported as read: %q", annotated.Source)
		}
	}
}

func TestWindowsReadPlanStatesExactOutboundFieldsAndExclusions(t *testing.T) {
	joined := strings.Join(ReadPlan, "\n")
	for _, want := range []string{"productState", "Flags and LastLogon", "EnableFirewall", "ProtectionStatus", "minimum password length", "fDenyTSConnections", "DisplayName", "authentication type", "PC hostname", "Administrator-required label", "No passwords", "personal document contents", "browsing history"} {
		if !strings.Contains(joined, want) {
			t.Errorf("pre-consent read plan does not state %q", want)
		}
	}
	for _, item := range []string{"password contents are collected", "password values are read", "personal document contents are read", "browsing history is read"} {
		if strings.Contains(strings.ToLower(joined), strings.ToLower(item)) {
			t.Errorf("read plan includes prohibited collection: %q", item)
		}
	}
}

func TestWindowsInitializationFailureStatesSourcesWereNotRead(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	result := unavailableResult(now, false, "fake initialization failure")
	if err := audit.ValidateResult(result); err != nil {
		t.Fatalf("initialization failure result was invalid: %v", err)
	}
	for _, check := range result.Checks {
		if check.Status != "could_not_check" || !strings.HasPrefix(check.Source, "Not read because Windows security initialization failed") || !check.ReadAt.Equal(now) {
			t.Errorf("initialization failure did not explain the actual source/time: %+v", check)
		}
	}
}

func TestWindowsFakeUnavailableOutputsNeverBecomePasses(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	facts, err := decodeSystemFacts([]byte(`{"hotfixId":"","hotfixDate":"","antivirusCount":-1,"antivirusStates":[],"bitlockerVolumes":-1,"bitlockerProtected":0}`))
	if err != nil {
		t.Fatal(err)
	}
	checks := []audit.Check{
		updateDetail(facts, nil),
		supportedVersionCheck("Windows 11", "", "24H2", "Professional", "26100", now),
		antivirusCheck(facts, nil, true, "WinNT"),
		firewallCheckFrom([]firewallValue{{available: false}, {available: false}, {available: false}}, true),
		bitlockerCheck(facts, nil, true),
		accountCheckFrom(now, nil, errors.New("fake SAM denied"), 0, nil),
		passwordPolicyCheckFrom(0, 0, 0, false, false),
		remoteDesktopCheckFrom(0, false, "Professional", "WinNT"),
		shareCheckFrom(0, false),
		autorunCheckFrom([]registryValueCount{{available: false}, {available: false}, {available: false}, {available: false}, {available: false}, {available: false}}),
		softwareRiskCheckFrom(nil, false, []string{"teamviewer"}),
		wifiCheckFrom("unknown authentication algorithm 255", nil),
	}
	for _, check := range checks {
		if check.Status != "could_not_check" || strings.TrimSpace(check.Detail) == "" {
			t.Errorf("missing fake output became a pass/observation for %s: %+v", check.ID, check)
		}
	}
}

func TestDecodeSystemFactsAcceptsInvariantFakeOutputAndRejectsBadOutput(t *testing.T) {
	facts, err := decodeSystemFacts([]byte(`{"hotfixId":"KB-fake-01","hotfixDate":"2026-11-08","antivirusCount":1,"antivirusStates":[397568],"bitlockerVolumes":2,"bitlockerProtected":1}`))
	if err != nil || facts.HotfixDate != "2026-11-08" || facts.BitlockerProtected != 1 {
		t.Fatalf("valid fixed-format fake output: facts=%+v err=%v", facts, err)
	}
	for _, data := range [][]byte{
		[]byte(`{"hotfixId":"KB1","hotfixDate":"8/11/2026","antivirusCount":1,"antivirusStates":[],"bitlockerVolumes":0,"bitlockerProtected":0,"unreviewed":"extra"}`),
		[]byte(`{"hotfixId":"KB1","hotfixDate":"2026-11-08","antivirusCount":1,"antivirusStates":[],"bitlockerVolumes":1,"bitlockerProtected":2}`),
		[]byte(`{"hotfixId":"KB1","hotfixDate":"2026-11-08","antivirusCount":9,"antivirusStates":[1,2,3,4,5,6,7,8,9],"bitlockerVolumes":1,"bitlockerProtected":1}`),
		[]byte(`{"hotfixId":"KB1","hotfixDate":"2026-11-08","antivirusCount":1,"antivirusStates":[4294967296],"bitlockerVolumes":1,"bitlockerProtected":1}`),
		[]byte(`{"hotfixId":"KB1","hotfixDate":"2026-11-08","antivirusCount":1,"antivirusStates":[],"bitlockerVolumes":257,"bitlockerProtected":1}`),
	} {
		if _, err := decodeSystemFacts(data); err == nil {
			t.Fatalf("accepted bad fake PowerShell output: %s", data)
		}
	}
}

func TestResolvedBuiltInAdministratorNameAllowsLocalizedWindows(t *testing.T) {
	for _, name := range []string{"Administrators", "Administratoren", "Administrateurs", "Administradores"} {
		if got, err := resolvedAdminGroupName(name, nil); err != nil || got != name {
			t.Errorf("localized group name %q was rejected: got=%q err=%v", name, got, err)
		}
	}
	if _, err := resolvedAdminGroupName("", nil); err == nil {
		t.Fatal("missing localized built-in group name was guessed")
	}
}
