// Package retention registers an OS user task to remove expired encrypted audits.
package retention

import (
	"errors"
	"time"
)

type Manager interface {
	Schedule(dataPath string, deadline time.Time) error
	Cancel(dataPath string) error
}

type allTaskCanceller interface{ CancelAll() error }

func New() Manager { return newPlatformManager() }

// CancelAllTasks removes every exact Chaukas expiry task for the current OS user.
func CancelAllTasks() error {
	manager, ok := newPlatformManager().(allTaskCanceller)
	if !ok {
		return errors.New("bulk cleanup is unavailable on this operating system")
	}
	return manager.CancelAll()
}
