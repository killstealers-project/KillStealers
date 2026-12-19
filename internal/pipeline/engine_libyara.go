//go:build libyara

package pipeline

import (
	"killstealers/internal/yara"
)

// newLibEngine returns the in-process libyara backend in tagged builds.
func newLibEngine() (yara.Engine, error) {
	return yara.NewLibEngine()
}
