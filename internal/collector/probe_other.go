//go:build !linux

package collector

import (
	"fmt"
	"runtime"
	"time"

	"ufg/internal/spec"
	"ufg/internal/symbolize"
)

// NewProbe 在非 Linux 平台上不可用。
func NewProbe(*spec.ProbeSpec) (Collector, error) {
	return nil, fmt.Errorf("recording requires Linux (this is %s)", runtime.GOOS)
}

// Precheck 在非 Linux 平台上不可用。
func Precheck(*spec.ProbeSpec, Options, symbolize.Symbolizer, time.Duration) (map[string]float64, error) {
	return nil, fmt.Errorf("recording requires Linux (this is %s)", runtime.GOOS)
}
