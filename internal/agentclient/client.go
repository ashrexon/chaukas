// Package agentclient implements the shared pinned join and one-result upload.
package agentclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/ashrexon/chaukas/internal/audit"
)

func VerifyHub(ctx context.Context, parsed audit.ParsedInvite) error {
	client, err := audit.PinnedClient(parsed, 10*time.Second)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.Endpoint+"/v1/ping", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("hub TLS pin check failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("hub did not answer the pinned health check")
	}
	return nil
}

func EnrollAndSubmit(ctx context.Context, parsed audit.ParsedInvite, result audit.Result) error {
	client, err := audit.PinnedClient(parsed, 10*time.Second)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(struct {
		Secret string `json:"secret"`
	}{parsed.Secret})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.Endpoint+"/v1/join", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("hub enrollment failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("hub rejected the invitation; it may be expired or already used")
	}
	var joined struct {
		Token string `json:"token"`
	}
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
	if err != nil || len(responseBody) > 1024 {
		return errors.New("hub returned an oversized enrollment response")
	}
	dec := json.NewDecoder(bytes.NewReader(responseBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&joined); err != nil || len(joined.Token) != 43 {
		return errors.New("hub returned an invalid enrollment token")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("hub returned trailing enrollment data")
	}
	decodedToken, tokenErr := base64.RawURLEncoding.DecodeString(joined.Token)
	if tokenErr != nil || len(decodedToken) != 32 {
		return errors.New("hub returned an invalid enrollment token")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, parsed.Endpoint+"/v1/result", bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+joined.Token)
	resp, err = client.Do(req)
	if err != nil {
		return fmt.Errorf("result upload failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return errors.New("hub rejected the bounded check result")
	}
	return nil
}
