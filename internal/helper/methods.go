package helper

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"github.com/kaeawc/spectra/internal/bundleid"
)

// CmdRunner abstracts subprocess calls for testability.
type CmdRunner func(name string, args ...string) ([]byte, error)

// allowedPowermetricsSamplers is the strict allowlist of sampler names the
// helper will pass to powermetrics. Untrusted callers may name any subset.
var allowedPowermetricsSamplers = map[string]bool{
	"tasks":      true,
	"cpu_power":  true,
	"gpu_power":  true,
	"ane_power":  true,
	"network":    true,
	"disk":       true,
	"interrupts": true,
	"thermal":    true,
}

// validatePowermetricsSamplers returns the joined sampler string when every
// element is on the allowlist. An empty list (or any unknown sampler) yields
// the empty string so the caller falls back to the helper default.
func validatePowermetricsSamplers(in []string) string {
	if len(in) == 0 {
		return ""
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !allowedPowermetricsSamplers[s] {
			return ""
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

const (
	defaultPowermetricsDurationMS = 500
	// maxPowermetricsDurationMS bounds how long one request can hold the root
	// helper inside a powermetrics sample.
	maxPowermetricsDurationMS   = 10_000
	defaultPowermetricsSamplers = "cpu_power,gpu_power,network,disk"
)

// parsePowermetricsParams validates helper.powermetrics.sample params. An
// omitted duration_ms uses the default; an explicit value must be in
// (0, maxPowermetricsDurationMS].
func parsePowermetricsParams(params json.RawMessage) (int, string, error) {
	var p struct {
		DurationMS *int     `json:"duration_ms"`
		Samplers   []string `json:"samplers"`
	}
	if len(params) != 0 && string(params) != "null" {
		if err := json.Unmarshal(params, &p); err != nil {
			return 0, "", fmt.Errorf("helper.powermetrics.sample invalid params: %w", err)
		}
	}
	durationMS := defaultPowermetricsDurationMS
	if p.DurationMS != nil {
		durationMS = *p.DurationMS
	}
	if durationMS <= 0 || durationMS > maxPowermetricsDurationMS {
		return 0, "", fmt.Errorf("helper.powermetrics.sample requires 0 < duration_ms <= %d", maxPowermetricsDurationMS)
	}
	samplers := validatePowermetricsSamplers(p.Samplers)
	if samplers == "" {
		samplers = defaultPowermetricsSamplers
	}
	return durationMS, samplers, nil
}

// defaultRunner runs the real command.
func defaultRunner(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).Output()
}

// RegisterAll registers all helper methods on d using the provided runner.
// run may be nil (uses the real commands).
// The launchd methods use the real host, commands and filesystem; they
// return hostos.Unsupported off macOS.
func RegisterAll(d *Dispatcher, run CmdRunner) {
	RegisterAllWith(d, run, LaunchdOptions{})
}

// RegisterAllWith is RegisterAll with the launchd methods' host, commands
// and filesystem injected, for tests that serve a recorded host.
func RegisterAllWith(d *Dispatcher, run CmdRunner, opts LaunchdOptions) {
	registerAll(d, run, nil)
	registerLaunchd(d, opts)
}

func registerAll(d *Dispatcher, run CmdRunner, fsUsageStarter fsUsageStarter) {
	registerAllWith(d, run, fsUsageStarter, nil)
}

// registerAllWith takes the capture manager too (nil: real tcpdump under
// the default directory), so recorders can capture into a temp directory.
func registerAllWith(d *Dispatcher, run CmdRunner, fsUsageStarter fsUsageStarter, netCapture *netCaptureManager) {
	if run == nil {
		run = defaultRunner
	}
	fsUsage := newFSUsageManager(fsUsageStarter)
	if netCapture == nil {
		netCapture = newNetCaptureManager(nil, "")
	}

	d.Register("helper.health", func(_ uint32, _ json.RawMessage) (any, error) {
		return map[string]any{"ok": true, "helper": true}, nil
	})

	d.Register("helper.powermetrics.sample", func(_ uint32, params json.RawMessage) (any, error) {
		durationMS, samplers, err := parsePowermetricsParams(params)
		if err != nil {
			return nil, err
		}
		out, err := run("powermetrics",
			"--samplers", samplers,
			"-n", "1",
			"-i", fmt.Sprint(durationMS),
			"--format", "plist",
		)
		if err != nil {
			return nil, fmt.Errorf("powermetrics: %w", err)
		}
		return map[string]any{"raw_plist": string(out)}, nil
	})

	d.Register("helper.process.tree", func(_ uint32, _ json.RawMessage) (any, error) {
		// ps -axwwo with full information — same as the user-space collector
		// but run as root so system daemons appear.
		out, err := run("ps", "-axwwo", "pid=,ppid=,rss=,vsz=,uid=,user=,command=")
		if err != nil {
			return nil, fmt.Errorf("ps: %w", err)
		}
		return map[string]any{"raw_ps": string(out)}, nil
	})

	d.Register("helper.firewall.rules", func(_ uint32, _ json.RawMessage) (any, error) {
		out, err := run("pfctl", "-s", "rules")
		if err != nil {
			return nil, fmt.Errorf("pfctl rules: %w", err)
		}
		return map[string]any{"raw_rules": string(out)}, nil
	})

	d.Register("helper.fs_usage.start", func(uid uint32, params json.RawMessage) (any, error) {
		var p fsUsageStartParams
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, fmt.Errorf("helper.fs_usage.start invalid params: %w", err)
		}
		return fsUsage.start(uid, p)
	})

	d.Register("helper.fs_usage.stop", func(uid uint32, params json.RawMessage) (any, error) {
		var p fsUsageStopParams
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, fmt.Errorf("helper.fs_usage.stop invalid params: %w", err)
		}
		return fsUsage.stop(uid, p)
	})

	d.Register("helper.net_capture.start", func(uid uint32, params json.RawMessage) (any, error) {
		var p netCaptureStartParams
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, fmt.Errorf("helper.net_capture.start invalid params: %w", err)
		}
		return netCapture.start(uid, p)
	})

	d.Register("helper.net_capture.stop", func(uid uint32, params json.RawMessage) (any, error) {
		var p netCaptureStopParams
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, fmt.Errorf("helper.net_capture.stop invalid params: %w", err)
		}
		return netCapture.stop(uid, p)
	})

	d.Register("helper.tcc.system.query", func(_ uint32, params json.RawMessage) (any, error) {
		var p struct {
			BundleID string `json:"bundle_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BundleID == "" {
			return nil, fmt.Errorf("helper.tcc.system.query requires {\"bundle_id\":\"...\"}")
		}
		if !bundleid.Valid(p.BundleID) {
			return nil, fmt.Errorf("helper.tcc.system.query rejects invalid bundle_id %q", p.BundleID)
		}
		const tccDB = "/Library/Application Support/com.apple.TCC/TCC.db"
		query := fmt.Sprintf(
			`SELECT service, auth_value FROM access WHERE client=%q`,
			p.BundleID,
		)
		out, err := run("sqlite3", tccDB, query)
		if err != nil {
			return nil, fmt.Errorf("tcc query: %w (is Full Disk Access granted to the helper?)", err)
		}
		return map[string]any{"raw_rows": string(out), "bundle_id": p.BundleID}, nil
	})
}
