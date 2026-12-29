//go:build windows

package hubui

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ashrexon/chaukas/internal/agentclient"
	"github.com/ashrexon/chaukas/internal/audit"
	"github.com/ashrexon/chaukas/internal/windowsagent"
	"golang.org/x/sys/windows"
)

func TestWindowsFullAuditThroughPermissionGatedHub(t *testing.T) {
	if !windowsagent.IsElevated() {
		if os.Getenv("CHAUKAS_REQUIRE_WINDOWS_E2E") == "1" {
			t.Fatal("the required selected-interface Windows audit needs the administrator CI step")
		}
		t.Skip("the selected-interface Windows audit is exercised in the administrator CI step")
	}
	available := interfaces()
	if len(available) == 0 {
		if os.Getenv("CHAUKAS_REQUIRE_WINDOWS_E2E") == "1" {
			t.Fatal("CI requires an up non-loopback interface for the authorized hub listener")
		}
		t.Skip("Windows runner has no up non-loopback interface for the authorized hub listener")
	}
	server, address, err := Start(Config{DataPath: filepath.Join(t.TempDir(), "fake-windows-audit.enc"), Passphrase: "fake-windows-training-password", Open: false, Retention: &testRetention{}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	response, err := http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	cookie := response.Cookies()[0]
	response.Body.Close()
	match := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindSubmatch(body)
	if len(match) != 2 {
		t.Fatal("hub permission form did not issue a CSRF token")
	}
	form := url.Values{
		"csrf":          {string(match[1])},
		"office":        {"Fake Windows CI Office"},
		"auditor":       {"CI Test Auditor"},
		"scope":         {"Fake Windows CI test only"},
		"permission":    {"FAKE-CI-PERMISSION"},
		"interface":     {available[0].Address},
		"owner_confirm": {"yes"},
	}
	request, _ := http.NewRequest(http.MethodPost, address+"start", strings.NewReader(form.Encode()))
	request.Header.Set("Origin", server.origin)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	startBody, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(startBody), "listener is open only on the selected address") {
		t.Fatalf("owner-approved hub start failed: status=%d", response.StatusCode)
	}
	server.mu.Lock()
	listener := server.listener
	server.mu.Unlock()
	if listener == nil {
		t.Fatal("owner-approved hub did not open its selected-interface listener")
	}
	allowLocalHubTraffic(t, listener.Address)
	invite, err := listener.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := audit.ParseInvite(invite.Code)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := agentclient.VerifyHub(ctx, parsed); err != nil {
		t.Fatalf("Windows agent rejected the hub pin: %v", err)
	}
	result := windowsagent.Collect(ctx, time.Now())
	if err := audit.ValidateResult(result); err != nil {
		t.Fatalf("Windows agent result was not valid on the shared protocol: %v", err)
	}
	if err := agentclient.EnrollAndSubmit(ctx, parsed, result); err != nil {
		t.Fatalf("Windows agent could not submit one result: %v", err)
	}
	results := server.store.Results()
	if len(results) != 1 || results[0].Confirmed || results[0].Result.OS[:7] != "Windows" {
		t.Fatalf("hub did not retain exactly one pending Windows result for owner review (count=%d)", len(results))
	}
}

func allowLocalHubTraffic(t *testing.T, address string) {
	t.Helper()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := "Chaukas-Windows-E2E-" + port
	netsh := filepath.Join(systemDir, "netsh.exe")
	args := []string{"advfirewall", "firewall", "add", "rule", "name=" + name, "dir=in", "action=allow", "protocol=TCP", "localip=" + host, "localport=" + port, "remoteip=" + host, "program=" + executable, "profile=any"}
	if output, err := exec.Command(netsh, args...).CombinedOutput(); err != nil {
		t.Fatalf("could not add temporary local Windows CI firewall rule: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	t.Cleanup(func() {
		_ = exec.Command(netsh, "advfirewall", "firewall", "delete", "rule", "name="+name).Run()
	})
}
