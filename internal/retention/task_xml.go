package retention

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
)

func scheduledTaskName(userID, absolutePath string) string {
	sum := sha256.Sum256([]byte(userID + "\x00" + filepath.Clean(absolutePath)))
	return "ChaukasExpire_" + hex.EncodeToString(sum[:16])
}

func expiryPowerShell(dataPath, taskName, markerPath, schtasksPath string) string {
	return "$ErrorActionPreference='Stop'; $p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(" + psEncodedLiteral(dataPath) + ")); if ([IO.File]::Exists($p)) { [IO.File]::Delete($p) }; $m=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(" + psEncodedLiteral(markerPath) + ")); if ([IO.File]::Exists($m)) { [IO.File]::Delete($m) }; $n=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(" + psEncodedLiteral(taskName) + ")); $exe=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(" + psEncodedLiteral(schtasksPath) + ")); $svc=New-Object -ComObject Schedule.Service; $svc.Connect(); " + taskSchedulerRoot + " $taskPath='\\'+$n; $null=$root.GetTask($taskPath); $si=New-Object System.Diagnostics.ProcessStartInfo; $si.FileName=$exe; $si.Arguments='/Delete /TN \\'+$n+' /F'; $si.UseShellExecute=$false; $si.CreateNoWindow=$true; $proc=[System.Diagnostics.Process]::Start($si); $proc.WaitForExit(); if ($proc.ExitCode -ne 0) { throw 'Task Scheduler refused to remove the retention task.' }"
}

func cancelTaskPowerShell(taskName, markerPath, schtasksPath string) string {
	return "$ErrorActionPreference='Stop'; $n=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(" + psEncodedLiteral(taskName) + ")); $m=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(" + psEncodedLiteral(markerPath) + ")); $exe=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(" + psEncodedLiteral(schtasksPath) + ")); $svc=New-Object -ComObject Schedule.Service; $svc.Connect(); " + taskSchedulerRoot + " $taskPath='\\'+$n; $exists=$true; try { $null=$root.GetTask($taskPath) } catch { if ($_.Exception.HResult -eq -2147024894) { $exists=$false } else { throw } }; if ($exists) { $si=New-Object System.Diagnostics.ProcessStartInfo; $si.FileName=$exe; $si.Arguments='/Delete /TN \\'+$n+' /F'; $si.UseShellExecute=$false; $si.CreateNoWindow=$true; $proc=[System.Diagnostics.Process]::Start($si); $proc.WaitForExit(); if ($proc.ExitCode -ne 0) { throw 'Task Scheduler refused to remove the retention task.' }; try { $null=$root.GetTask($taskPath); throw 'Task Scheduler retained the cleanup task after cancellation.' } catch { if ($_.Exception.HResult -ne -2147024894) { throw } } }; if ([IO.File]::Exists($m)) { [IO.File]::Delete($m) }"
}

func psEncodedLiteral(value string) string {
	return "'" + base64.StdEncoding.EncodeToString([]byte(value)) + "'"
}

const taskSchedulerRoot = `$root=$svc.GetFolder('\');`

func scheduledTaskXML(userID, command, arguments, workDir string, deadline time.Time) ([]byte, error) {
	task := struct {
		XMLName      xml.Name `xml:"Task"`
		Version      string   `xml:"version,attr"`
		XMLNS        string   `xml:"xmlns,attr"`
		Registration struct {
			Author string `xml:"Author"`
		} `xml:"RegistrationInfo"`
		Triggers struct {
			Time struct {
				StartBoundary string `xml:"StartBoundary"`
				Enabled       bool   `xml:"Enabled"`
				Repetition    struct {
					Interval          string `xml:"Interval"`
					Duration          string `xml:"Duration,omitempty"`
					StopAtDurationEnd bool   `xml:"StopAtDurationEnd"`
				} `xml:"Repetition"`
			} `xml:"TimeTrigger"`
		} `xml:"Triggers"`
		Principals struct {
			Principal struct {
				ID        string `xml:"id,attr"`
				UserID    string `xml:"UserId"`
				LogonType string `xml:"LogonType"`
				RunLevel  string `xml:"RunLevel"`
			} `xml:"Principal"`
		} `xml:"Principals"`
		Settings struct {
			StartWhenAvailable bool   `xml:"StartWhenAvailable"`
			Enabled            bool   `xml:"Enabled"`
			DisallowBatteries  bool   `xml:"DisallowStartIfOnBatteries"`
			StopOnBattery      bool   `xml:"StopIfGoingOnBatteries"`
			ExecutionLimit     string `xml:"ExecutionTimeLimit"`
			Restart            struct {
				Interval string `xml:"Interval"`
				Count    int    `xml:"Count"`
			} `xml:"RestartOnFailure"`
		} `xml:"Settings"`
		Actions struct {
			Context string `xml:"Context,attr"`
			Exec    struct {
				Command          string `xml:"Command"`
				Arguments        string `xml:"Arguments"`
				WorkingDirectory string `xml:"WorkingDirectory"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}{Version: "1.4", XMLNS: "http://schemas.microsoft.com/windows/2004/02/mit/task"}
	task.Registration.Author = "Chaukas"
	task.Triggers.Time.StartBoundary = deadline.UTC().Format(time.RFC3339)
	task.Triggers.Time.Enabled = true
	task.Triggers.Time.Repetition.Interval = "P1D"
	task.Triggers.Time.Repetition.StopAtDurationEnd = false
	task.Principals.Principal.ID = "CurrentUser"
	task.Principals.Principal.UserID = userID
	task.Principals.Principal.LogonType = "S4U"
	task.Principals.Principal.RunLevel = "LeastPrivilege"
	task.Settings.StartWhenAvailable = true
	task.Settings.Enabled = true
	task.Settings.DisallowBatteries = false
	task.Settings.StopOnBattery = false
	task.Settings.ExecutionLimit = "PT5M"
	task.Settings.Restart.Interval = "PT5M"
	task.Settings.Restart.Count = 3
	task.Actions.Context = "CurrentUser"
	task.Actions.Exec.Command = command
	task.Actions.Exec.Arguments = arguments
	task.Actions.Exec.WorkingDirectory = workDir
	data, err := xml.MarshalIndent(task, "", "  ")
	if err != nil {
		return nil, err
	}
	utf8XML := append([]byte(`<?xml version="1.0" encoding="UTF-16"?>`+"\n"), data...)
	units := utf16.Encode([]rune(string(utf8XML)))
	encoded := make([]byte, 2+len(units)*2)
	encoded[0], encoded[1] = 0xff, 0xfe
	for index, unit := range units {
		binary.LittleEndian.PutUint16(encoded[2+index*2:], unit)
	}
	return encoded, nil
}

func windowsQuoteArg(value string) string {
	if value != "" && !strings.ContainsAny(value, " \t\n\v\"") {
		return value
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for _, r := range value {
		if r == '\\' {
			backslashes++
			continue
		}
		if r == '"' {
			b.WriteString(strings.Repeat("\\", backslashes*2+1))
			b.WriteRune(r)
			backslashes = 0
			continue
		}
		b.WriteString(strings.Repeat("\\", backslashes))
		backslashes = 0
		b.WriteRune(r)
	}
	b.WriteString(strings.Repeat("\\", backslashes*2))
	b.WriteByte('"')
	return b.String()
}
