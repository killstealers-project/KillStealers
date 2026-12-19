//go:build !libyara

package pipeline

import (
	"errors"

	"killstealers/internal/yara"
)

// newLibEngine returns an error in builds without the libyara tag; the
// auto engine then falls back to the yara CLI subprocess backend.
func newLibEngine() (yara.Engine, error) {
	return nil, errors.New("this build does not embed libyara (rebuild with -tags libyara)")
}
