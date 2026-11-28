package sysinfo

import (
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/kaeawc/spectra/internal/hostos"
)

// PowerState captures battery and thermal facts.
// See docs/design/system-inventory.md#powerstate.
type PowerState struct {
	OnBattery  bool `json:"on_battery"`
	BatteryPct int  `json:"battery_pct"`
	// HasBattery says whether the machine has a battery at all, so a
	// desktop, server or VM is not read as a battery at 0%. nil when the
	// power source could not be read.
	HasBattery              *bool            `json:"has_battery,omitempty"`
	ThermalPressure         string           `json:"thermal_pressure,omitempty"` // "nominal", "fair", "serious", "critical"
	ThermalThrottled        bool             `json:"thermal_throttled"`
	CPUSpeedLimitPct        int              `json:"cpu_speed_limit_pct,omitempty"`
	LowestCPUSpeedLimitPct  int              `json:"lowest_cpu_speed_limit_pct,omitempty"`
	AverageCPUSpeedLimitPct int              `json:"average_cpu_speed_limit_pct,omitempty"`
	PercentThermalThrottled int              `json:"percent_thermal_throttled,omitempty"`
	CPUSpeedLimitSamples    []int            `json:"cpu_speed_limit_samples,omitempty"`
	Assertions              []PowerAssertion `json:"assertions,omitempty"`
	EnergyTopUsers          []EnergyUser     `json:"energy_top_users,omitempty"`
}

// EnergyUser is one entry from `top -l 1 -o power`.
type EnergyUser struct {
	PID          int     `json:"pid"`
	EnergyImpact float64 `json:"energy_impact"`
	Command      string  `json:"command"`
}

// PowerAssertion is one pmset sleep/display assertion.
type PowerAssertion struct {
	Type string `json:"type"`
	PID  int    `json:"pid"`
	Name string `json:"name,omitempty"`
}

// PowerSource provides the raw macOS command output for power collection.
type PowerSource interface {
	Battery() ([]byte, error)
	Thermal() ([]byte, error)
	Assertions() ([]byte, error)
	EnergyTop() ([]byte, error)
}

// CommandPowerSource shells out to the built-in macOS power tools.
type CommandPowerSource struct {
	Run CmdRunner
}

func (s CommandPowerSource) runner() CmdRunner {
	if s.Run == nil {
		return DefaultRunner
	}
	return s.Run
}

func (s CommandPowerSource) Battery() ([]byte, error) {
	return s.runner()("pmset", "-g", "batt")
}

func (s CommandPowerSource) Thermal() ([]byte, error) {
	return s.runner()("pmset", "-g", "therm")
}

func (s CommandPowerSource) Assertions() ([]byte, error) {
	return s.runner()("pmset", "-g", "assertions")
}

func (s CommandPowerSource) EnergyTop() ([]byte, error) {
	// Two samples 1s apart: `top` computes the power column as a delta between
	// consecutive samples, so a single-sample run reports 0.0 for every pid.
	return s.runner()("top", "-l", "2", "-s", "1", "-n", "10", "-o", "power", "-stats", "pid,power,command")
}

// PowerCollector turns raw source output into structured power state.
type PowerCollector struct {
	Source PowerSource
}

// CollectAssertions runs only the assertions sub-command. Callers that need
// just the active assertions (e.g. the impact subcommand) shouldn't pay for
// battery/thermal/top.
func CollectAssertions(run CmdRunner) []PowerAssertion {
	out, err := CommandPowerSource{Run: run}.Assertions()
	if err != nil {
		return nil
	}
	return parseAssertions(string(out))
}

// CollectPower gathers PowerState from pmset. Any sub-command failure is
// silently absorbed; partial results are still valid.
func CollectPower(run CmdRunner) PowerState {
	if hostos.Current() == hostos.Linux {
		return collectPowerLinux("/sys/class/power_supply")
	}
	return PowerCollector{Source: CommandPowerSource{Run: run}}.Collect()
}

// CollectPowerLinux gathers PowerState from the power_supply tree at root
// (normally /sys/class/power_supply), whatever the host OS.
func CollectPowerLinux(root string) PowerState { return collectPowerLinux(root) }

// Collect gathers PowerState. Probes run concurrently; any source failure is
// silently absorbed and partial results are still valid. Wall-clock is bounded
// by the slowest single probe — typically ~1s for `top -l 2`.
func (c PowerCollector) Collect() PowerState {
	var ps PowerState
	src := c.Source
	if src == nil {
		src = CommandPowerSource{}
	}

	var mu sync.Mutex
	run := func(fetch func() ([]byte, error), apply func(string, *PowerState)) func() {
		return func() {
			out, err := fetch()
			if err != nil {
				return
			}
			s := string(out)
			mu.Lock()
			defer mu.Unlock()
			apply(s, &ps)
		}
	}

	probes := []func(){
		run(src.Battery, parseBatt),
		run(src.Thermal, parseTherm),
		run(src.Assertions, func(s string, p *PowerState) { p.Assertions = parseAssertions(s) }),
		run(src.EnergyTop, func(s string, p *PowerState) { p.EnergyTopUsers = parseEnergyTop(s) }),
	}

	var wg sync.WaitGroup
	wg.Add(len(probes))
	for _, p := range probes {
		go func(p func()) {
			defer wg.Done()
			p()
		}(p)
	}
	wg.Wait()
	return ps
}

// parseEnergyTop parses `top -l N -o power -stats pid,power,command` output.
// When N>1 there are multiple sample blocks; we keep only entries from the
// last block, since `top` computes the power column as a delta from the
// previous sample and the first block always reports zeros.
func parseEnergyTop(out string) []EnergyUser {
	var result []EnergyUser
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[0] == "PID" {
			result = result[:0]
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		impact, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			continue
		}
		result = append(result, EnergyUser{PID: pid, EnergyImpact: impact, Command: strings.Join(fields[2:], " ")})
	}
	return result
}

// parseBatt extracts OnBattery + BatteryPct from `pmset -g batt` output.
//
// Example line: "Now drawing from 'Battery Power'"
// Percentage line: " -InternalBattery-0 (id=...)	85%; discharging; ..."
func parseBatt(out string, ps *PowerState) {
	hasBattery := strings.Contains(out, "InternalBattery")
	ps.HasBattery = &hasBattery
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Battery Power") {
			ps.OnBattery = true
		}
		if pct := extractPct(line); pct >= 0 {
			ps.BatteryPct = pct
		}
	}
}

var pctRe = regexp.MustCompile(`(\d+)%`)

func extractPct(line string) int {
	m := pctRe.FindStringSubmatch(line)
	if len(m) < 2 {
		return -1
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// parseTherm extracts thermal pressure from `pmset -g therm`.
//
// Example: "CPU_Speed_Limit	= 100" and "System thermal state: nominal"
func parseTherm(out string, ps *PowerState) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "System thermal state:") {
			ps.ThermalPressure = strings.TrimSpace(strings.TrimPrefix(line, "System thermal state:"))
			continue
		}
		// Fallback: some macOS versions print "thermal state: X"
		if strings.HasPrefix(line, "thermal state:") {
			ps.ThermalPressure = strings.TrimSpace(strings.TrimPrefix(line, "thermal state:"))
			continue
		}
		if strings.Contains(line, "CPU_Speed_Limit") {
			if limit, ok := parseDiagnosticInt(line); ok {
				ps.CPUSpeedLimitSamples = append(ps.CPUSpeedLimitSamples, limit)
			}
		}
	}
	summarizeCPUSpeedLimits(ps)
}

func parseDiagnosticInt(line string) (int, bool) {
	_, value, ok := strings.Cut(line, "=")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, false
	}
	return n, true
}

func summarizeCPUSpeedLimits(ps *PowerState) {
	if len(ps.CPUSpeedLimitSamples) == 0 {
		return
	}
	latest := ps.CPUSpeedLimitSamples[len(ps.CPUSpeedLimitSamples)-1]
	lowest := ps.CPUSpeedLimitSamples[0]
	sum := 0
	throttled := 0
	for _, limit := range ps.CPUSpeedLimitSamples {
		sum += limit
		if limit < lowest {
			lowest = limit
		}
		if limit < 100 {
			throttled++
		}
	}
	ps.CPUSpeedLimitPct = latest
	ps.LowestCPUSpeedLimitPct = lowest
	ps.AverageCPUSpeedLimitPct = sum / len(ps.CPUSpeedLimitSamples)
	ps.PercentThermalThrottled = (throttled * 100) / len(ps.CPUSpeedLimitSamples)
	ps.ThermalThrottled = throttled > 0
}

// parseAssertions extracts active assertions from `pmset -g assertions`.
//
// Real output line format (per-process listing):
//
//	" pid 412(Slack): [0x000165b8000002f1] 00:00:04 PreventUserIdleSleep named: "audio" "
var (
	assertionPIDRe  = regexp.MustCompile(`pid (\d+)\(`)
	assertionTypeRe = regexp.MustCompile(`\]\s+[\d:]+\s+(\w+)`)
	assertionNameRe = regexp.MustCompile(`named:\s+"([^"]*)"`)
)

func parseAssertions(out string) []PowerAssertion {
	var result []PowerAssertion
	for _, line := range strings.Split(out, "\n") {
		pidM := assertionPIDRe.FindStringSubmatch(line)
		if len(pidM) < 2 {
			continue
		}
		typeM := assertionTypeRe.FindStringSubmatch(line)
		if len(typeM) < 2 {
			continue
		}
		pid, _ := strconv.Atoi(pidM[1])
		a := PowerAssertion{Type: typeM[1], PID: pid}
		if nameM := assertionNameRe.FindStringSubmatch(line); len(nameM) >= 2 {
			a.Name = nameM[1]
		}
		result = append(result, a)
	}
	return result
}
