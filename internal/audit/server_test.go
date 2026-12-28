package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"
)

func testInterfaceIP(t *testing.T) net.IP {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range interfaces {
		if item.Flags&net.FlagUp == 0 || item.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := item.Addrs()
		for _, addr := range addrs {
			var ip net.IP
			switch value := addr.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			if ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast() && !ip.IsUnspecified() {
				return ip
			}
		}
	}
	t.Skip("no up non-loopback interface for exact-bind integration test")
	return nil
}

func TestSelectedInterfaceTLSAndHubCrash(t *testing.T) {
	ip := testInterfaceIP(t)
	listener, err := StartListener(ip)
	if err != nil {
		t.Fatal(err)
	}
	parsedInvite, err := listener.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseInvite(parsedInvite.Code)
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listener.Address)
	if err != nil {
		t.Fatal(err)
	}
	bound, _, err := net.SplitHostPort(listener.Address)
	if err != nil || !net.ParseIP(bound).Equal(ip) {
		t.Fatalf("listener bound to %q, want %s", listener.Address, ip)
	}
	if err := VerifyPinnedForTest(context.Background(), parsed); err != nil {
		t.Fatalf("pinned TLS: %v", err)
	}
	if err := EnrollForTest(context.Background(), parsed, validResult()); err != nil {
		t.Fatalf("upload: %v", err)
	}
	if len(listener.Broker.Results()) != 1 {
		t.Fatal("result did not arrive")
	}
	_ = listener.Close()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), port), 250*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("listener remained open after audit close")
	}
}

func VerifyPinnedForTest(ctx context.Context, parsed ParsedInvite) error {
	client, err := PinnedClient(parsed, time.Second*5)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.Endpoint+"/v1/ping", nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return &statusError{response.StatusCode}
	}
	return nil
}

func EnrollForTest(ctx context.Context, parsed ParsedInvite, result Result) error {
	client, err := PinnedClient(parsed, time.Second*5)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	body, _ := json.Marshal(struct {
		Secret string `json:"secret"`
	}{parsed.Secret})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.Endpoint+"/v1/join", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return &statusError{response.StatusCode}
	}
	var joined struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(response.Body).Decode(&joined); err != nil {
		return err
	}
	body, _ = json.Marshal(result)
	request, err = http.NewRequestWithContext(ctx, http.MethodPost, parsed.Endpoint+"/v1/result", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+joined.Token)
	request.Header.Set("Content-Type", "application/json")
	response, err = client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		return &statusError{response.StatusCode}
	}
	return nil
}

type statusError struct{ status int }

func (e *statusError) Error() string { return http.StatusText(e.status) }

func TestHubCrashAfterPinButBeforeSecretSendsNothing(t *testing.T) {
	ip := testInterfaceIP(t)
	listener, err := StartListener(ip)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := listener.NewInvite()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseInvite(invite.Code)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedForTest(context.Background(), parsed); err != nil {
		t.Fatal(err)
	}
	portAddress := listener.Address
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := listener.Broker.consume(parsed.Secret); err == nil {
		t.Fatal("crashed audit retained an unused invitation")
	}
	if err := EnrollForTest(context.Background(), parsed, validResult()); err == nil {
		t.Fatal("upload succeeded after the hub crashed")
	}
	if got := len(listener.Broker.Results()); got != 0 {
		t.Fatalf("crashed hub retained %d partial results", got)
	}
	if conn, err := net.DialTimeout("tcp", portAddress, 250*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("crashed listener still accepts connections")
	}
}
