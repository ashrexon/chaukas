package report

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"strings"
	"time"

	pdfjet "github.com/edragoev1/pdfjet/v9/src"
	"github.com/edragoev1/pdfjet/v9/src/IBMPlexSans"
	"github.com/edragoev1/pdfjet/v9/src/encryption"
	"github.com/edragoev1/pdfjet/v9/src/letter"

	"github.com/ashrexon/chaukas/internal/audit"
	"github.com/ashrexon/chaukas/internal/securestore"
)

// BuildAuditPDF returns a password-encrypted text report for hostile agent observations.
func BuildAuditPDF(details audit.AuditDetails, results []audit.Pending, passphrase string) ([]byte, error) {
	if err := securestore.ValidatePassphrase(passphrase); err != nil {
		return nil, err
	}
	if len(results) > audit.MaxSavedResults {
		return nil, errors.New("audit report has too many results")
	}
	for _, item := range results {
		if err := audit.ValidateResult(item.Result); err != nil {
			return nil, errors.New("audit report contains an invalid result")
		}
	}

	var output bytes.Buffer
	writer := bufio.NewWriter(&output)
	doc := pdfjet.NewPDF(writer)
	doc.SetTitle("Chaukas encrypted Linux audit results")
	doc.SetAuthor("Chaukas")
	ownerPassword, err := randomOwnerPassword()
	if err != nil {
		return nil, err
	}
	passwords := encryption.NewPasswords().SetUserPassword(passphrase).SetOwnerPassword(ownerPassword)
	permissions := encryption.NewPermissions()
	permissions.Grant(encryption.Print | encryption.PrintHighQuality | encryption.CopyContents)
	enc, err := pdfjet.NewEncryption(doc, passwords, permissions)
	if err != nil {
		return nil, err
	}
	doc.SetEncryption(enc)
	font := pdfjet.NewFontFromFile(doc, IBMPlexSans.Regular)
	font.SetSize(10)
	page := pdfjet.NewPage(doc, letter.Portrait())
	y := float32(48)
	write := func(value string, size float32) error {
		clean := pdfPlainText(value, 2048)
		block := makeTextBlock(font, font, "en", clean, 516, size)
		measure := block.DrawOn(nil)
		if y+measure[1] > pageBottom {
			page = pdfjet.NewPage(doc, letter.Portrait())
			y = 48
		}
		end, err := drawText(page, font, font, "en", clean, 48, y, 516, size)
		if err != nil {
			return err
		}
		y = end + 8
		return nil
	}
	for _, line := range []struct {
		value string
		size  float32
	}{{"Chaukas | Encrypted endpoint audit results", 18}, {"Local training use only. PC results are untrusted observations, not proof of compliance.", 10}, {"Office: " + details.Office, 10}, {"Scope: " + details.Scope, 10}, {"Auditor: " + details.Auditor, 10}, {"Written permission reference: " + details.PermissionRef, 10}, {fmt.Sprintf("Results: %d", len(results)), 11}} {
		if err := write(line.value, line.size); err != nil {
			return nil, err
		}
	}
	for index, item := range results {
		state := "Pending owner confirmation"
		if item.Confirmed {
			state = "Owner/auditor confirmed PC name"
		}
		for _, line := range []struct {
			value string
			size  float32
		}{{fmt.Sprintf("PC result %d — %s", index+1, pdfPlainText(item.Result.Hostname, 255)), 13}, {"Confirmation: " + state, 9}, {"OS: " + pdfPlainText(item.Result.OS, 512) + " · Run privilege: " + item.Result.Privilege, 9}, {"Received: " + item.Received.UTC().Format("2006-01-02 15:04 UTC"), 9}} {
			if err := write(line.value, line.size); err != nil {
				return nil, err
			}
		}
		for _, check := range item.Result.Checks {
			if err := write(check.ID+": "+check.Status+" — "+check.Detail, 9); err != nil {
				return nil, err
			}
			if err := write(auditCheckProvenance(check), 8); err != nil {
				return nil, err
			}
		}
		if err := write("", 9); err != nil {
			return nil, err
		}
	}
	if err := doc.Complete(); err != nil {
		return nil, err
	}
	if err := writer.Flush(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func auditCheckProvenance(check audit.Check) string {
	admin := "no"
	if check.AdminRequired {
		admin = "yes"
	}
	return "Read from: " + check.Source + " · device-reported read at " + check.ReadAt.UTC().Format(time.RFC3339) + " · Administrator required: " + admin
}

func WriteAuditPDF(path string, details audit.AuditDetails, results []audit.Pending, passphrase string) error {
	data, err := BuildAuditPDF(details, results, passphrase)
	if err != nil {
		return err
	}
	return securestore.WriteAtomic(path, data, 0o600)
}

func pdfPlainText(value string, maxBytes int) string {
	value = strings.ToValidUTF8(value, "?")
	var output strings.Builder
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			continue
		}
		text := string(r)
		if output.Len()+len(text) > maxBytes {
			break
		}
		output.WriteString(text)
	}
	return output.String()
}
