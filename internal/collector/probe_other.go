//go:build !linux

package collector

import (
	"fmt"
	"runtime"
	"time"

	"ufg/internal/spec"
	"ufg/internal/symbolize"
)

// NewProbe is not available outside Linux.
func NewProbe(*spec.ProbeSpec) (Collector, error) {
	return nil, fmt.Errorf("recording requires Linux (this is %s)", runtime.GOOS)
}

// Precheck is not available outside Linux.
func Precheck(*spec.ProbeSpec, Options, symbolize.Symbolizer, time.Duration) (map[string]float64, error) {
	return nil, fmt.Errorf("recording requires Linux (this is %s)", runtime.GOOS)
}
