//go:build windows

package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/ashrexon/chaukas/internal/audit"
	"golang.org/x/sys/windows"
)

func TestHardDeadlineFires(t *testing.T) {
	fired := make(chan struct{})
	timer := armDeadline(time.Now().Add(20*time.Millisecond), func() { close(fired) })
	defer timer.Stop()
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("one-run deadline did not fire")
	}
}

func TestBuiltWindowsAgentRunsOnceWithoutLocalStateOrListener(t *testing.T) {
	executable := os.Getenv("CHAUKAS_AGENT_EXE")
	if executable == "" {
		t.Skip("set CHAUKAS_AGENT_EXE to the built one-run agent to run the native process test")
	}
	if _, err := os.Stat(executable); err != nil {
		t.Fatalf("built agent executable is unavailable: %v", err)
	}
	broker := audit.NewBroker()
	server := httptest.NewUnstartedServer(broker.Handler())
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	secret, _, err := broker.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := audit.Fingerprint(server.Certificate().Raw)
	address := strings.TrimPrefix(server.URL, "https://")
	code, err := audit.InviteCode(address, fingerprint, secret)
	if err != nil {
		t.Fatal(err)
	}
	workDir := t.TempDir()
	console, chunks, err := launchAgentInPseudoConsole(executable, workDir)
	if err != nil {
		t.Fatal(err)
	}
	defer console.close()
	var output bytes.Buffer
	if err := readUntil(t, chunks, &output, "hidden input:"); err != nil {
		var processState uint32
		_ = windows.GetExitCodeProcess(console.process.Process, &processState)
		t.Fatalf("%v; process state=%d; agent output=%s", err, processState, safeAgentOutput(output.String(), code))
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := console.input.WriteString(code + "\r"); err != nil {
		t.Fatal(err)
	}
	if err := readUntil(t, chunks, &output, "Type yes:"); err != nil {
		t.Fatal(err)
	}
	assertNoProcessListener(t, console.process.ProcessId)
	if _, err := console.input.WriteString("yes\r\n"); err != nil {
		t.Fatal(err)
	}
	exitCode, err := console.wait(45 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	console.close()
	for chunk := range chunks {
		_, _ = output.Write(chunk)
	}
	if exitCode != 0 {
		t.Fatalf("built Windows agent exited %d: %s", exitCode, safeAgentOutput(output.String(), code))
	}
	if !strings.Contains(output.String(), "The bounded result was sent once.") {
		t.Fatalf("built Windows agent did not report a completed one-run upload: %s", safeAgentOutput(output.String(), code))
	}
	if strings.Contains(output.String(), code) {
		t.Fatal("hidden invite code was echoed by the terminal agent")
	}
	if got := len(broker.Results()); got != 1 {
		t.Fatalf("fake hub received %d results, want one", got)
	}
	entries, err := os.ReadDir(workDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("agent left local state in its working directory: entries=%d err=%v", len(entries), err)
	}
}

type pseudoAgent struct {
	process windows.ProcessInformation
	console windows.Handle
	input   *os.File
	output  *os.File
}

func launchAgentInPseudoConsole(executable, workingDirectory string) (*pseudoAgent, <-chan []byte, error) {
	var inputRead, inputWrite, outputRead, outputWrite windows.Handle
	for _, pair := range []struct{ read, write *windows.Handle }{{&inputRead, &inputWrite}, {&outputRead, &outputWrite}} {
		if err := windows.CreatePipe(pair.read, pair.write, nil, 0); err != nil {
			return nil, nil, err
		}
	}
	var pseudoconsole windows.Handle
	if err := windows.CreatePseudoConsole(windows.Coord{X: 120, Y: 36}, inputRead, outputWrite, 0, &pseudoconsole); err != nil {
		_ = windows.CloseHandle(inputRead)
		_ = windows.CloseHandle(inputWrite)
		_ = windows.CloseHandle(outputRead)
		_ = windows.CloseHandle(outputWrite)
		return nil, nil, err
	}
	_ = windows.CloseHandle(inputRead)
	_ = windows.CloseHandle(outputWrite)
	attributes, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		windows.ClosePseudoConsole(pseudoconsole)
		_ = windows.CloseHandle(inputWrite)
		_ = windows.CloseHandle(outputRead)
		return nil, nil, err
	}
	defer attributes.Delete()
	// The pseudoconsole process attribute takes the opaque HPCON handle value itself.
	consoleValue := *(*unsafe.Pointer)(unsafe.Pointer(&pseudoconsole))
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, consoleValue, unsafe.Sizeof(pseudoconsole)); err != nil {
		windows.ClosePseudoConsole(pseudoconsole)
		_ = windows.CloseHandle(inputWrite)
		_ = windows.CloseHandle(outputRead)
		return nil, nil, err
	}
	app, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return nil, nil, err
	}
	commandLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{executable}))
	if err != nil {
		return nil, nil, err
	}
	workDir, err := windows.UTF16PtrFromString(workingDirectory)
	if err != nil {
		return nil, nil, err
	}
	startup := windows.StartupInfoEx{
		StartupInfo:             windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfoEx{}))},
		ProcThreadAttributeList: attributes.List(),
	}
	var process windows.ProcessInformation
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT)
	if err := windows.CreateProcess(app, commandLine, nil, nil, false, flags, nil, workDir, &startup.StartupInfo, &process); err != nil {
		windows.ClosePseudoConsole(pseudoconsole)
		_ = windows.CloseHandle(inputWrite)
		_ = windows.CloseHandle(outputRead)
		return nil, nil, err
	}
	input := os.NewFile(uintptr(inputWrite), "chaukas-agent-test-input")
	output := os.NewFile(uintptr(outputRead), "chaukas-agent-test-output")
	chunks := make(chan []byte, 64)
	go func() {
		defer close(chunks)
		buf := make([]byte, 4096)
		for {
			n, readErr := output.Read(buf)
			if n > 0 {
				chunks <- append([]byte(nil), buf[:n]...)
			}
			if readErr != nil {
				return
			}
		}
	}()
	return &pseudoAgent{process: process, console: pseudoconsole, input: input, output: output}, chunks, nil
}

func (p *pseudoAgent) wait(timeout time.Duration) (uint32, error) {
	result, err := windows.WaitForSingleObject(p.process.Process, uint32(timeout/time.Millisecond))
	if err != nil {
		return 0, err
	}
	if result != windows.WAIT_OBJECT_0 {
		return 0, fmt.Errorf("agent did not exit before %s", timeout)
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(p.process.Process, &exitCode); err != nil {
		return 0, err
	}
	return exitCode, nil
}

func (p *pseudoAgent) close() {
	if p.process.Process != 0 {
		var exitCode uint32
		if windows.GetExitCodeProcess(p.process.Process, &exitCode) == nil && exitCode == 259 {
			_ = windows.TerminateProcess(p.process.Process, 1)
			_, _ = windows.WaitForSingleObject(p.process.Process, 1000)
		}
		_ = windows.CloseHandle(p.process.Thread)
		_ = windows.CloseHandle(p.process.Process)
		p.process.Thread = 0
		p.process.Process = 0
	}
	if p.console != 0 {
		windows.ClosePseudoConsole(p.console)
		p.console = 0
	}
	if p.input != nil {
		_ = p.input.Close()
		p.input = nil
	}
	if p.output != nil {
		_ = p.output.Close()
		p.output = nil
	}
}

func readUntil(t *testing.T, chunks <-chan []byte, output *bytes.Buffer, marker string) error {
	t.Helper()
	deadline := time.After(15 * time.Second)
	for !strings.Contains(output.String(), marker) {
		select {
		case chunk, ok := <-chunks:
			if !ok {
				return fmt.Errorf("agent exited before prompt %q", marker)
			}
			_, _ = output.Write(chunk)
		case <-deadline:
			return fmt.Errorf("agent did not reach prompt %q", marker)
		}
	}
	return nil
}

func assertNoProcessListener(t *testing.T, pid uint32) {
	t.Helper()
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	netstat := exec.Command(filepath.Join(systemDir, "netstat.exe"), "-ano", "-p", "tcp")
	data, err := netstat.CombinedOutput()
	if err != nil {
		t.Fatalf("could not verify the agent had no listener: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[len(fields)-1] == strconv.FormatUint(uint64(pid), 10) && strings.Contains(strings.ToUpper(line), "LISTENING") {
			t.Fatalf("one-run agent PID %d created a TCP listener: %s", pid, strings.TrimSpace(line))
		}
	}
}

func safeAgentOutput(value, invite string) string {
	value = strings.ReplaceAll(value, invite, "[hidden invite]")
	if len(value) > 4000 {
		return value[:4000]
	}
	return value
}
