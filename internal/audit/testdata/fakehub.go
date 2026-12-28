// fakehub is a test-only process used by the Linux distribution container check.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ashrexon/chaukas/internal/audit"
)

func main() {
	if len(os.Args) != 6 {
		fail("usage: fakehub IP INVITE_FILE RESULT_FILE COUNT TIMEOUT_SECONDS")
	}
	ip := net.ParseIP(os.Args[1])
	if ip == nil {
		fail("invalid selected IP")
	}
	count, err := strconv.Atoi(os.Args[4])
	if err != nil || count < 1 || count > 10 {
		fail("invalid test count")
	}
	seconds, err := strconv.Atoi(os.Args[5])
	if err != nil || seconds < 1 || seconds > 120 {
		fail("invalid timeout")
	}
	listener, err := audit.StartListener(ip)
	if err != nil {
		fail("could not bind fake hub")
	}
	defer listener.Close()
	codes := make([]string, 0, count)
	for i := 0; i < count; i++ {
		invite, err := listener.NewInvite()
		if err != nil {
			fail("could not create invite")
		}
		codes = append(codes, invite.Code)
	}
	if err := os.WriteFile(os.Args[2], []byte(strings.Join(codes, "\n")+"\n"), 0o600); err != nil {
		fail("could not write private test invite file")
	}
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	for time.Now().Before(deadline) {
		results := listener.Broker.Results()
		if len(results) == count {
			type summary struct {
				OS        string `json:"os"`
				Privilege string `json:"privilege"`
				Checks    int    `json:"checks"`
			}
			out := make([]summary, 0, len(results))
			for _, result := range results {
				out = append(out, summary{OS: result.Result.OS, Privilege: result.Result.Privilege, Checks: len(result.Result.Checks)})
			}
			data, _ := json.MarshalIndent(out, "", "  ")
			if err := os.WriteFile(os.Args[3], data, 0o600); err != nil {
				fail("could not write test result summary")
			}
			fmt.Printf("Fake hub received %d bounded result(s).\n", len(results))
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	fail("timed out waiting for all fake agent results")
}

func fail(message string) { fmt.Fprintln(os.Stderr, "fakehub:", message); os.Exit(1) }
