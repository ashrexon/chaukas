package retention

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

func TestWindowsTaskDefinitionIsEscapedLeastPrivilegeAndPersistent(t *testing.T) {
	dataPath := `C:\Users\Sample\Office & O'Brien\audit.enc`
	markerPath := `C:\Users\Sample\AppData\Chaukas\retention\job.scheduled`
	name := "ChaukasExpire_0123456789abcdef"
	command := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	powershell := expiryPowerShell(dataPath, name, markerPath)
	arguments := "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -Command " + windowsQuoteArg(powershell)
	deadline := time.Date(2030, 2, 3, 4, 5, 6, 0, time.UTC)
	data, err := scheduledTaskXML("S-1-5-21-1-2-3-1001", command, arguments, `C:\Users\Sample\AppData\Roaming\Chaukas\retention`, deadline)
	if err != nil {
		t.Fatal(err)
	}
	var task struct {
		XMLName   xml.Name `xml:"Task"`
		Principal struct {
			UserID    string `xml:"UserId"`
			LogonType string `xml:"LogonType"`
			RunLevel  string `xml:"RunLevel"`
		} `xml:"Principals>Principal"`
		StartWhenAvailable bool `xml:"Settings>StartWhenAvailable"`
		Action             struct {
			Command   string `xml:"Exec>Command"`
			Arguments string `xml:"Exec>Arguments"`
		} `xml:"Actions"`
	}
	if err := xml.Unmarshal(data, &task); err != nil {
		t.Fatalf("scheduled task XML is invalid: %v\n%s", err, data)
	}
	if task.XMLName.Local != "Task" || task.Principal.UserID != "S-1-5-21-1-2-3-1001" || task.Principal.LogonType != "S4U" || task.Principal.RunLevel != "LeastPrivilege" || !task.StartWhenAvailable {
		t.Fatalf("scheduled task security/lifetime fields are wrong: %+v", task)
	}
	if task.Action.Command != command || !strings.Contains(task.Action.Arguments, "Office & O''Brien") || !strings.Contains(task.Action.Arguments, "Remove-Item -LiteralPath") || !strings.Contains(string(data), deadline.Format(time.RFC3339)) {
		t.Fatalf("scheduled task action did not preserve its literal file path: %+v", task.Action)
	}
}

func TestWindowsCommandLineQuotesEmbeddedQuotesAndBackslashes(t *testing.T) {
	value := `powershell -Command "a b\\"`
	quoted := windowsQuoteArg(value)
	if !strings.HasPrefix(quoted, `"`) || !strings.HasSuffix(quoted, `"`) || !strings.Contains(quoted, `\\\"`) {
		t.Fatalf("Windows argument was not quoted safely: %s", quoted)
	}
}
