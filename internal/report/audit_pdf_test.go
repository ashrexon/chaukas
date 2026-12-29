package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ashrexon/chaukas/internal/audit"
)

func TestAuditPDFEncryptsHostileResultText(t *testing.T) {
	checks := make([]audit.Check, 0, audit.FixedCheckCount)
	ids := []string{"os_release", "update_metadata", "support_status", "automatic_updates", "admin_accounts", "unused_accounts", "ssh_settings", "listening_ports", "disk_encryption", "firewall", "screen_lock", "shares", "selected_services"}
	for _, id := range ids {
		checks = append(checks, audit.Check{ID: id, Status: "could_not_check", Detail: "Not available.", Source: "fake test source", ReadAt: time.Now().UTC()})
	}
	checks[0] = audit.Check{ID: "os_release", Status: "observed", Detail: `<img src=x onerror=alert(1)>\u0000`, Source: "fake test source", ReadAt: time.Now().UTC()}
	result := audit.Pending{ID: "0123456789abcdef", Received: time.Now(), Result: audit.Result{Version: audit.ProtocolVersion, Hostname: `<script>alert("office")</script>`, OS: "Linux", Privilege: "normal", Checks: checks}}
	data, err := BuildAuditPDF(audit.AuditDetails{Office: "Sample", Scope: "Fake-only", Created: time.Now()}, []audit.Pending{result}, "fake-training-password")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		t.Fatal("audit output is not a PDF")
	}
	if !bytes.Contains(data, []byte("/Encrypt")) {
		t.Fatal("audit PDF is not encrypted")
	}
	for _, sensitive := range []string{"<script>", "onerror=", `alert("office")`} {
		if bytes.Contains(data, []byte(sensitive)) {
			t.Fatalf("hostile text leaked in PDF bytes: %s", sensitive)
		}
	}
	if got := pdfPlainText("<script>\n\x00ok</script>", 512); strings.ContainsAny(got, "\n\x00") {
		t.Fatal("PDF text sanitizer retained control characters")
	}
}

func TestAuditPDFRejectsInvalidResult(t *testing.T) {
	if _, err := BuildAuditPDF(audit.AuditDetails{}, []audit.Pending{{Result: audit.Result{Version: 1}}}, "fake-training-password"); err == nil {
		t.Fatal("invalid hostile result entered PDF generator")
	}
}

func TestAuditPDFProvenanceLineIncludesSourceTimeAndAdminRequirement(t *testing.T) {
	readAt := time.Date(2026, 12, 29, 12, 34, 56, 0, time.FixedZone("test", 5*60*60+30*60))
	line := auditCheckProvenance(audit.Check{Source: "fake registry source", ReadAt: readAt, AdminRequired: true})
	for _, part := range []string{"Read from: fake registry source", "2026-12-29T07:04:56Z", "Administrator required: yes"} {
		if !strings.Contains(line, part) {
			t.Errorf("PDF provenance line omitted %q: %s", part, line)
		}
	}
}
