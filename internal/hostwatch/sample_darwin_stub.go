//go:build !darwin

package hostwatch

import (
	"errors"
)

var errDarwinUnavailable = errors.New("darwin collector unavailable")

func darwinLoad() ([3]float64, error)                 { return [3]float64{}, errDarwinUnavailable }
func darwinMemory() (string, float64, float64, error) { return "unknown", 0, 0, errDarwinUnavailable }
func darwinLimits(int, int) map[string]LimitUsage     { return nil }
