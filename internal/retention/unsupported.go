//go:build !linux && !windows

package retention

import (
	"errors"
	"time"
)

type unsupportedManager struct{}

func newPlatformManager() Manager { return unsupportedManager{} }
func (unsupportedManager) Schedule(string, time.Time) error {
	return errors.New("automatic result deletion is not supported on this host operating system")
}
func (unsupportedManager) Cancel(string) error { return nil }
func (unsupportedManager) CancelAll() error    { return nil }
