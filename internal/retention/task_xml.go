package retention

import (
	"encoding/xml"
	"strings"
	"time"
)

func expiryPowerShell(dataPath, taskName, markerPath string) string {
	quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", "''") + "'" }
	return "$ErrorActionPreference='Stop'; $p=" + quote(dataPath) + "; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction Stop }; Unregister-ScheduledTask -TaskName " + quote(taskName) + " -Confirm:$false -ErrorAction Stop; Remove-Item -LiteralPath " + quote(markerPath) + " -Force -ErrorAction Stop"
}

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
	return append([]byte(xml.Header), data...), nil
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
