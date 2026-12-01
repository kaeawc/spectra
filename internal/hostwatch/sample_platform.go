package hostwatch

import (
	"context"
	"strconv"
	"strings"

	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

func platformLoad(os hostos.Kind, read func(string) ([]byte, error)) ([3]float64, error) {
	if os == hostos.Darwin {
		return darwinLoad()
	}
	return linuxLoad(read)
}
func platformMemory(os hostos.Kind, read func(string) ([]byte, error)) (string, float64, float64, error) {
	if os == hostos.Darwin {
		return darwinMemory()
	}
	return linuxMemory(read)
}
func platformLimits(os hostos.Kind, read func(string) ([]byte, error), n, uidCount int) map[string]LimitUsage {
	if os == hostos.Darwin {
		return darwinLimits(n, uidCount)
	}
	return linuxLimits(read, n, uidCount)
}
func platformThermal(ctx context.Context, os hostos.Kind, run proc.Runner) (bool, error) {
	if os == hostos.Darwin {
		return darwinThermal(ctx, run)
	}
	return false, nil
}

// darwinThermal reports whether `pmset -g therm` shows a CPU speed limit below
// 100. It reads only command output, so it is not tied to a darwin build.
func darwinThermal(ctx context.Context, run proc.Runner) (bool, error) {
	out, err := proc.Output(ctx, run, "pmset", "-g", "therm")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "CPU_Speed_Limit") {
			_, value, ok := strings.Cut(line, "=")
			if ok {
				n, e := strconv.Atoi(strings.TrimSpace(value))
				if e == nil {
					return n < 100, nil
				}
			}
		}
	}
	return false, nil
}
