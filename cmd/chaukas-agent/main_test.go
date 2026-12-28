//go:build linux

package main

import (
	"testing"
	"time"
)

func TestHardDeadlineFires(t *testing.T) {
	fired := make(chan struct{})
	timer := armDeadline(time.Now().Add(20*time.Millisecond), func() { close(fired) })
	defer timer.Stop()
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("agent hard deadline did not fire")
	}
}
