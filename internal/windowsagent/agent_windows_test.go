//go:build windows

package windowsagent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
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
		name, osName, release, edition, build, wantDetail, wantStatus string
		at                                                            time.Time
	}{
		{"Windows 11 consumer current", "Windows 11 Pro", "26H2", "Professional", "26300", "2028-10-10", "observed", now},
		{"Windows 11 enterprise expired", "Windows 11 Enterprise", "23H2", "Enterprise", "22631", "reached its listed end-of-updates date 2026-11-10", "observed", now},
		{"Windows 11 IoT Enterprise LTSC", "Windows 11 IoT Enterprise LTSC", "24H2", "IoTEnterpriseS", "26100", "2034-10-10", "observed", now},
		{"Windows Server supported", "Windows Server 2025 Datacenter", "24H2", "ServerStandard", "26100", "2034-11-14", "observed", now},
		{"Windows 10 ESU unknown", "Windows 10 Pro", "22H2", "Professional", "19045", "Extended Security Updates enrollment", "observed", now},
		{"unknown edition", "Windows 11", "26H2", "UnknownSKU", "26300", "not in the bundled lifecycle table", "could_not_check", now},
		{"stale catalog", "Windows 11 Pro", "26H2", "Professional", "26300", "older than 90 days", "could_not_check", now.Add(91 * 24 * time.Hour)},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			got := supportedVersionCheck(test.osName, test.release, test.edition, test.build, test.at)
			if got.Status != test.wantStatus || !strings.Contains(got.Detail, test.wantDetail) {
				t.Fatalf("support result=%+v; want status=%s and detail containing %q", got, test.wantStatus, test.wantDetail)
			}
		})
	}
}
