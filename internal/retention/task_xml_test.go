package retention

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestWindowsTaskDefinitionIsEscapedLeastPrivilegeAndPersistent(t *testing.T) {
	dataPath := `C:\Users\Sample\Office & O'Brien\audit.enc`
	markerPath := `C:\Users\Sample\AppData\Chaukas\retention\job.scheduled`
	name := scheduledTaskName("S-1-5-21-1-2-3-1001", dataPath)
	command := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	schtasks := `C:\Windows\System32\schtasks.exe`
	powershell := expiryPowerShell(dataPath, name, markerPath, schtasks)
	arguments := "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -Command " + windowsQuoteArg(powershell)
	deadline := time.Date(2030, 2, 3, 4, 5, 6, 0, time.UTC)
	workDir := `C:\Windows\System32`
	data, err := scheduledTaskXML("S-1-5-21-1-2-3-1001", command, arguments, workDir, deadline)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 2 || data[0] != 0xff || data[1] != 0xfe || len(data)%2 != 0 {
		t.Fatalf("scheduled task XML is not UTF-16LE with a BOM: prefix=%x length=%d", data[:min(2, len(data))], len(data))
	}
	units := make([]uint16, (len(data)-2)/2)
	for index := range units {
		units[index] = binary.LittleEndian.Uint16(data[2+index*2:])
	}
	text := string(utf16.Decode(units))
	var task struct {
		XMLName   xml.Name `xml:"Task"`
		Principal struct {
			UserID    string `xml:"UserId"`
			LogonType string `xml:"LogonType"`
			RunLevel  string `xml:"RunLevel"`
		} `xml:"Principals>Principal"`
		StartWhenAvailable bool   `xml:"Settings>StartWhenAvailable"`
		RepeatEvery        string `xml:"Triggers>TimeTrigger>Repetition>Interval"`
		RepeatDuration     string `xml:"Triggers>TimeTrigger>Repetition>Duration"`
		Action             struct {
			Command          string `xml:"Exec>Command"`
			Arguments        string `xml:"Exec>Arguments"`
			WorkingDirectory string `xml:"Exec>WorkingDirectory"`
		} `xml:"Actions"`
	}
	if err := xml.Unmarshal([]byte(strings.Replace(text, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)), &task); err != nil {
		t.Fatalf("scheduled task XML is invalid: %v\n%s", err, text)
	}
	if task.XMLName.Local != "Task" || task.Principal.UserID != "S-1-5-21-1-2-3-1001" || task.Principal.LogonType != "S4U" || task.Principal.RunLevel != "LeastPrivilege" || !task.StartWhenAvailable || task.RepeatEvery != "P1D" || task.RepeatDuration != "" {
		t.Fatalf("scheduled task security/lifetime fields are wrong: %+v", task)
	}
	if task.Action.Command != command || task.Action.WorkingDirectory != workDir || !strings.Contains(task.Action.Arguments, psEncodedLiteral(dataPath)) || !strings.Contains(task.Action.Arguments, psEncodedLiteral(markerPath)) || !strings.Contains(task.Action.Arguments, psEncodedLiteral(schtasks)) || strings.Contains(task.Action.Arguments, dataPath) || !strings.Contains(task.Action.Arguments, "Schedule.Service") || !strings.Contains(text, deadline.Format(time.RFC3339)) {
		t.Fatalf("scheduled task action did not safely preserve its exact file paths: %+v", task.Action)
	}
}

func TestRetentionTaskIdentityIncludesUserAndCancellationDoesNotTrustMarker(t *testing.T) {
	path := `C:\Users\Sample\Office\audit.enc`
	first := scheduledTaskName("S-1-5-21-1-2-3-1001", path)
	second := scheduledTaskName("S-1-5-21-1-2-3-1002", path)
	if first == second {
		t.Fatal("different Windows users share a retention task identity")
	}
	marker := `C:\Users\Sample\AppData\Chaukas\retention\job.scheduled`
	script := cancelTaskPowerShell(first, marker, `C:\Windows\System32\schtasks.exe`)
	if !strings.Contains(script, "$taskPath='\\'+$n; $exists=$true; try { $null=$root.GetTask($taskPath)") || !strings.Contains(script, "$si.Arguments='/Delete /TN \\'+$n+' /F'") || !strings.Contains(script, "Task Scheduler retained the cleanup task after cancellation") || !strings.Contains(script, "[IO.File]::Exists($m)") {
		t.Fatal("cancellation does not check/delete the exact task independently of its marker")
	}
	if strings.Contains(script, "if ([IO.File]::Exists($m)) { $svc") {
		t.Fatal("missing marker can skip cancellation of an existing scheduled task")
	}
}

func TestRetentionPowerShellEmbedsBase64PathsAndExactRoot(t *testing.T) {
	path := `C:\Users\Sample\Office '%COMSPEC%; Start-Process calc\audit.enc`
	marker := `C:\Users\Sample\AppData\retention\job.scheduled`
	taskName := "ChaukasExpire_safe"
	script := expiryPowerShell(path, taskName, marker, `C:\Windows\System32\schtasks.exe`)
	for _, value := range []string{path, marker} {
		encoded := "'" + base64.StdEncoding.EncodeToString([]byte(value)) + "'"
		if strings.Contains(script, value) || !strings.Contains(script, encoded) {
			t.Fatal("task action did not embed a path as a base64 literal")
		}
	}
	if strings.Contains(script, "%") {
		t.Fatal("task action can expand an environment variable from an exact path")
	}
	encodedTask := "'" + base64.StdEncoding.EncodeToString([]byte(taskName)) + "'"
	decodedTask := "$n=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(" + encodedTask + "))"
	if !strings.Contains(script, decodedTask) || strings.Contains(script, taskName) {
		t.Fatal("expiry action did not decode the exact task name before Task Scheduler calls")
	}
	if strings.Contains(script, "Unregister-ScheduledTask") || strings.Contains(script, "Remove-Item") || !strings.Contains(script, "System.Diagnostics.ProcessStartInfo") {
		t.Fatal("expiry depends on PowerShell module/cmdlet path resolution")
	}
	rootPath := `$root=$svc.GetFolder('\')`
	if !strings.Contains(script, rootPath) || strings.Contains(script, `$svc.GetFolder('\\')`) {
		t.Fatalf("Task Scheduler COM root path must be one literal backslash: %q", script)
	}
	cancel := cancelTaskPowerShell(taskName, marker, `C:\Windows\System32\schtasks.exe`)
	encodedMarker := "'" + base64.StdEncoding.EncodeToString([]byte(marker)) + "'"
	if strings.Contains(cancel, marker) || !strings.Contains(cancel, encodedMarker) || !strings.Contains(cancel, decodedTask) {
		t.Fatal("cancel action did not decode its exact task name and marker path")
	}
}
func TestWindowsCommandLineQuotesEmbeddedQuotesAndBackslashes(t *testing.T) {
	value := `powershell -Command "a b\\"`
	quoted := windowsQuoteArg(value)
	if !strings.HasPrefix(quoted, `"`) || !strings.HasSuffix(quoted, `"`) || !strings.Contains(quoted, `\\\"`) {
		t.Fatalf("Windows argument was not quoted safely: %s", quoted)
	}
}
