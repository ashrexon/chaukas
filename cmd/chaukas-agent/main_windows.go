//go:build windows

// chaukas-agent is a one-run, outbound-only Windows read-only check client.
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
	"github.com/ashrexon/chaukas/internal/windowsagent"
	"golang.org/x/term"
)

func main() {
	deadline := time.Now().Add(10 * time.Minute)
	timer := armDeadline(deadline, func() {
		fmt.Fprintln(os.Stderr, "Agent stopped at its 10-minute deadline.")
		os.Exit(124)
	})
	defer timer.Stop()
	if len(os.Args) != 1 {
		fail("This one-run agent accepts no arguments.")
	}
	if err := windowsagent.PrepareProcess(); err != nil {
		fail(err.Error())
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	consoleInput, err := windowsagent.OpenConsoleInput()
	if err != nil {
		fail("A terminal is required so the invite and consent are handled by a person.")
	}
	defer consoleInput.Close()

	privilege := "normal user"
	if windowsagent.IsElevated() {
		privilege = "Administrator (elevated)"
	}
	fmt.Println("Chaukas Windows one-run check. No install, service, startup entry, listener, or local result file is created.")
	fmt.Printf("Run privilege: %s\n", privilege)
	fmt.Println("The fixed checks below read only the named Windows metadata. No passwords, personal document contents, or browsing history are read or sent; the list says exactly which counts and settings are sent.")
	for _, line := range windowsagent.ReadPlan {
		fmt.Println(" -", line)
	}
	if privilege == "normal user" {
		fmt.Println("Checks that require an elevated Administrator run will be marked could_not_check, never passed.")
	}

	code, err := hiddenInvite(consoleInput)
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
	line, err := bufio.NewReader(io.LimitReader(consoleInput, 64)).ReadString('\n')
	if err != nil || strings.TrimSpace(strings.ToLower(line)) != "yes" {
		fail("No checks were run; consent was not given.")
	}

	result := windowsagent.Collect(ctx, time.Now())
	if err := audit.ValidateResult(result); err != nil {
		fail("Local result validation failed.")
	}
	if err := agentclient.EnrollAndSubmit(ctx, parsed, result); err != nil {
		fail(err.Error())
	}
	fmt.Println("The bounded result was sent once. The owner must confirm this PC name before it counts.")
}

func hiddenInvite(input *os.File) (string, error) {
	fmt.Fprint(os.Stderr, "Paste the invite code (hidden input): ")
	value, err := term.ReadPassword(int(input.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if len(value) > 2048 {
		return "", errors.New("invite code is too long")
	}
	return strings.TrimSpace(string(value)), nil
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "Chaukas agent:", message)
	os.Exit(1)
}

func armDeadline(deadline time.Time, expire func()) *time.Timer {
	return time.AfterFunc(time.Until(deadline), expire)
}
