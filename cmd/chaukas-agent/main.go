//go:build linux

// chaukas-agent is a one-run, outbound-only Linux read-only check client.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ashrexon/chaukas/internal/agentclient"
	"github.com/ashrexon/chaukas/internal/audit"
	"github.com/ashrexon/chaukas/internal/linuxagent"
	"golang.org/x/term"
)

func main() {
	deadline := time.Now().Add(10 * time.Minute)
	timer := armDeadline(deadline, func() { fmt.Fprintln(os.Stderr, "Agent stopped at its 10-minute deadline."); os.Exit(124) })
	defer timer.Stop()
	if len(os.Args) != 1 {
		fail("This one-run agent accepts no arguments.")
	}
	if err := linuxagent.CheckRootSafety(); err != nil {
		fail(err.Error())
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fail("A terminal is required so the invite and consent are handled by a person.")
	}

	fmt.Println("Chaukas Linux one-run check. No install, service, startup entry, listener, or local result file is created.")
	fmt.Printf("Run privilege: %s\n", privilege())
	fmt.Println("The fixed checks below read only the named operating-system metadata/configuration. No passwords, personal document contents, or browsing history are read or sent; only the listed settings and counts are sent.")
	for _, line := range linuxagent.ReadPlan {
		fmt.Println(" -", line)
	}
	if privilege() == "root" {
		fmt.Println("Root mode: environment cleared; working directory is /; execution refused unless this binary and its path are root-owned and not writable by other users.")
	}

	code, err := hiddenInvite()
	if err != nil {
		fail(err.Error())
	}
	parsed, err := audit.ParseInvite(code)
	if err != nil {
		fail("The invitation is not valid.")
	}
	fmt.Printf("Hub endpoint: %s\nHub certificate fingerprint: %s\n", parsed.Endpoint, parsed.Fingerprint)
	if err := agentclient.VerifyHub(ctx, parsed); err != nil {
		fail("Could not verify the hub. The invitation secret was not sent. " + err.Error())
	}
	fmt.Println("Hub certificate verified against the fingerprint in the invitation.")
	fmt.Print("Do you approve these read-only checks and sending the result to this hub? Type yes: ")
	line, err := bufio.NewReader(io.LimitReader(os.Stdin, 64)).ReadString('\n')
	if err != nil || strings.TrimSpace(strings.ToLower(line)) != "yes" {
		fail("No checks were run; consent was not given.")
	}

	result := linuxagent.Collect(time.Now())
	if err := audit.ValidateResult(result); err != nil {
		fail("Local result validation failed.")
	}
	if err := agentclient.EnrollAndSubmit(ctx, parsed, result); err != nil {
		fail(err.Error())
	}
	fmt.Println("The bounded result was sent once. The owner must confirm this PC name before it counts.")
}

func hiddenInvite() (string, error) {
	fmt.Fprint(os.Stderr, "Paste the invite code (hidden input): ")
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if len(value) > 2048 {
		return "", errors.New("invite code is too long")
	}
	return strings.TrimSpace(string(value)), nil
}

func privilege() string {
	if os.Geteuid() == 0 {
		return "root"
	}
	return "normal user"
}
func fail(message string) { fmt.Fprintln(os.Stderr, "Chaukas agent:", message); os.Exit(1) }

func armDeadline(deadline time.Time, expire func()) *time.Timer {
	return time.AfterFunc(time.Until(deadline), expire)
}
