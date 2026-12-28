// Package retention registers an OS user task to remove expired encrypted audits.
package retention

import "time"

type Manager interface {
	Schedule(dataPath string, deadline time.Time) error
	Cancel(dataPath string) error
}

func New() Manager { return newPlatformManager() }
