// Package netstate captures a point-in-time snapshot of the machine's
// network configuration: default route, DNS resolvers, proxy settings,
// /etc/hosts overrides, and current listening ports.
//
// All collection is user-privilege, read-only, no network I/O.
// See docs/design/system-inventory.md#networkstate.
package netstate

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

// State is the NetworkState slice of a Spectra snapshot.
type State struct {
	DefaultRouteIface           string          `json:"default_route_iface,omitempty"`
	DefaultRouteGW              string          `json:"default_route_gw,omitempty"`
	DNSServers                  []string        `json:"dns_servers,omitempty"`
	Proxy                       ProxyConfig     `json:"proxy"`
	HostsOverrides              []HostsEntry    `json:"hosts_overrides,omitempty"`
	ListeningPorts              []ListeningPort `json:"listening_ports,omitempty"`
	EstablishedConnectionsCount int             `json:"established_connections_count,omitempty"`
	ProcessThroughput           []Throughput    `json:"process_throughput,omitempty"`

	// VPNActive is true when at least one tunnel interface (utun*) is UP with
	// an assigned address. macOS uses utun interfaces for all VPN types:
	// Tailscale, Cisco AnyConnect, WireGuard, OpenVPN, and built-in IKEv2.
	VPNActive     bool     `json:"vpn_active"`
	VPNInterfaces []string `json:"vpn_interfaces,omitempty"`
}

// ProxyConfig is the system HTTP/HTTPS/SOCKS proxy configuration.
type ProxyConfig struct {
	HTTP  string `json:"http,omitempty"`
	HTTPS string `json:"https,omitempty"`
	SOCKS string `json:"socks,omitempty"`
}

// HostsEntry is one non-default line from /etc/hosts.
type HostsEntry struct {
	IP    string   `json:"ip"`
	Names []string `json:"names"`
}

// ListeningPort is one TCP/UDP socket currently bound on the machine.
type ListeningPort struct {
	Port      int    `json:"port"`
	Proto     string `json:"proto"` // "tcp", "udp"
	LocalAddr string `json:"local_addr,omitempty"`
	PID       int    `json:"pid,omitempty"`
	Command   string `json:"command,omitempty"`
	User      string `json:"user,omitempty"`
	AppPath   string `json:"app_path,omitempty"`
}

// Throughput is a per-process network throughput sample from nettop.
type Throughput struct {
	PID            int    `json:"pid"`
	Command        string `json:"command"`
	BytesInPerSec  int64  `json:"bytes_in_per_sec"`
	BytesOutPerSec int64  `json:"bytes_out_per_sec"`
}

// CmdRunner abstracts shell-out for testability.
type CmdRunner func(name string, args ...string) ([]byte, error)

// DefaultRunner runs the real command. ps runs with TZ=UTC0 and LC_ALL=C
// because process.CollectAll, which this runner also feeds, parses lstart as
// UTC.
func DefaultRunner(name string, args ...string) ([]byte, error) {
	return ContextRunner(context.Background())(name, args...)
}

// ContextRunner is DefaultRunner with the child also killed when ctx ends.
func ContextRunner(parent context.Context) CmdRunner {
	return func(name string, args ...string) ([]byte, error) {
		if name == "ps" {
			ctx, cancel := context.WithTimeout(parent, proc.DefaultTimeout)
			defer cancel()
			return proc.OutputEnv(ctx, nil, proc.StableTimeEnv(), name, args...)
		}
		return proc.BoundedOutputContext(parent, name, args...)
	}
}

// Host is where the collectors read on-disk state. Root prefixes every
// absolute path read (/etc/hosts; on Linux also /proc, /sys and
// /etc/resolv.conf) and Getenv reads the Linux proxy variables; the zero
// value reads the host. Contract tests point it at a fixture tree.
type Host struct {
	Root   string
	Getenv func(string) string
}

func (h Host) path(p string) string {
	if h.Root == "" {
		return p
	}
	return filepath.Join(h.Root, p)
}

func (h Host) getenv(k string) string {
	if h.Getenv == nil {
		return os.Getenv(k)
	}
	return h.Getenv(k)
}

// Collect gathers network state. Any sub-command failure is silently
// absorbed; partial results are still valid.
func Collect(run CmdRunner) State {
	return CollectOn(Host{}, run)
}

// CollectOn is Collect reading on-disk state through h.
func CollectOn(h Host, run CmdRunner) State {
	if hostos.Current() == hostos.Linux {
		return collectLinux(h, run)
	}
	return collectWithConnections(h, run, collectConnectionRows(run))
}

// CollectWithConnections is Collect for callers that have already gathered the
// active socket list (via CollectConnections). It reuses those rows for the
// established-connection count instead of running `lsof -i -P -n` a second time.
// netdiag.Diagnose needs both the full connection list and the State, so it
// collects once and passes the rows here.
func CollectWithConnections(run CmdRunner, conns []Connection) State {
	return collectWithConnections(Host{}, run, conns)
}

// CollectWithConnectionsOn is CollectWithConnections reading on-disk state
// through h.
func CollectWithConnectionsOn(h Host, run CmdRunner, conns []Connection) State {
	return collectWithConnections(h, run, conns)
}

func collectWithConnections(h Host, run CmdRunner, conns []Connection) State {
	if hostos.Current() == hostos.Linux {
		return collectLinux(h, run)
	}
	var s State
	if out, err := run("route", "-n", "get", "default"); err == nil {
		s.DefaultRouteIface, s.DefaultRouteGW = parseRoute(string(out))
	}
	if out, err := run("scutil", "--dns"); err == nil {
		s.DNSServers = parseDNS(string(out))
	}
	if out, err := run("scutil", "--proxy"); err == nil {
		s.Proxy = parseProxy(string(out))
	}
	s.HostsOverrides = readHostsOverrides(h.path("/etc/hosts"), hostsDefaultsDarwin)
	if out, err := run("lsof", "-i", "-P", "-n", "-sTCP:LISTEN"); err == nil {
		s.ListeningPorts = parseLSOFListen(string(out))
	}
	if out, err := run("ifconfig"); err == nil {
		s.VPNInterfaces = parseVPNInterfaces(string(out))
		s.VPNActive = len(s.VPNInterfaces) > 0
	}
	s.EstablishedConnectionsCount = countEstablishedConnections(conns)
	s.ProcessThroughput = CollectThroughput(run)
	return s
}

func collectConnectionRows(run CmdRunner) []Connection {
	if out, err := run("lsof", "-i", "-P", "-n"); err == nil {
		return parseLSOFConnections(string(out))
	}
	if out, err := run("netstat", "-an"); err == nil {
		return parseNetstatConnections(string(out))
	}
	return nil
}

func countEstablishedConnections(conns []Connection) int {
	count := 0
	for _, conn := range conns {
		if conn.Proto == "tcp" && conn.State == "established" {
			count++
		}
	}
	return count
}

// CollectThroughput samples per-process external-interface network throughput.
// It asks nettop for two CSV samples in delta mode and uses the final sample;
// the first sample is cumulative since process start on some macOS releases.
func CollectThroughput(run CmdRunner) []Throughput {
	out, err := run("nettop", "-P", "-L", "2", "-x", "-d", "-J", "bytes_in,bytes_out", "-t", "external")
	if err != nil {
		return nil
	}
	rows := parseNettopThroughput(string(out))
	active := rows[:0]
	for _, row := range rows {
		if row.BytesInPerSec > 0 || row.BytesOutPerSec > 0 {
			active = append(active, row)
		}
	}
	return active
}

// ProcessBytes is the external-interface bytes one process moved during one
// interval.
type ProcessBytes struct {
	PID      int
	Command  string
	BytesIn  int64
	BytesOut int64
}

// ProcessBytesArgs is the nettop invocation CollectProcessBytes runs for an
// interval of secs whole seconds. nettop's per-process row without -d is a
// sum over the flows open right now, so it drops when a connection closes
// and is useless for diffing; in delta mode (-d) the second block is what
// every flow moved during the delay, including flows that closed in it.
func ProcessBytesArgs(secs int64) []string {
	return []string{"-P", "-x", "-d", "-L", "2", "-s", strconv.FormatInt(secs, 10), "-J", "bytes_in,bytes_out", "-t", "external"}
}

// CollectProcessBytes runs nettop for one interval (rounded up to whole
// seconds, at least one, since nettop's -s takes whole seconds) and returns
// the bytes each process moved in it. Cancelling ctx kills nettop.
func CollectProcessBytes(ctx context.Context, r proc.Runner, interval time.Duration) ([]ProcessBytes, error) {
	secs := max(int64((interval+time.Second-1)/time.Second), 1)
	out, err := proc.Output(ctx, r, "nettop", ProcessBytesArgs(secs)...)
	if err != nil {
		return nil, fmt.Errorf("nettop: %w", err)
	}
	blocks := parseNettopBlocks(string(out))
	if len(blocks) < 2 {
		return nil, fmt.Errorf("nettop: want 2 sample blocks, got %d", len(blocks))
	}
	rows := blocks[1]
	res := make([]ProcessBytes, 0, len(rows))
	for _, r := range rows {
		res = append(res, ProcessBytes{PID: r.PID, Command: r.Command, BytesIn: r.BytesInPerSec, BytesOut: r.BytesOutPerSec})
	}
	return res, nil
}

// parseNettopBlocks splits nettop CSV logging output into its sample blocks,
// one per header line; unlike parseNettopThroughput an empty block is kept.
func parseNettopBlocks(out string) [][]Throughput {
	r := csv.NewReader(strings.NewReader(out))
	r.FieldsPerRecord = -1
	var blocks [][]Throughput
	for {
		record, err := r.Read()
		if err != nil {
			break
		}
		if len(record) < 3 {
			continue
		}
		if record[0] == "" && record[1] == "bytes_in" && record[2] == "bytes_out" {
			blocks = append(blocks, []Throughput{})
			continue
		}
		if row, ok := parseNettopThroughputRow(record); ok && len(blocks) > 0 {
			blocks[len(blocks)-1] = append(blocks[len(blocks)-1], row)
		}
	}
	return blocks
}

func parseNettopThroughput(out string) []Throughput {
	r := csv.NewReader(strings.NewReader(out))
	r.FieldsPerRecord = -1

	var sample []Throughput
	var last []Throughput
	for {
		record, err := r.Read()
		if err != nil {
			break
		}
		if len(record) < 3 {
			continue
		}
		if record[0] == "" && record[1] == "bytes_in" && record[2] == "bytes_out" {
			if sample != nil {
				last = sample
			}
			sample = nil
			continue
		}
		row, ok := parseNettopThroughputRow(record)
		if ok {
			sample = append(sample, row)
		}
	}
	if sample != nil {
		last = sample
	}
	return last
}

func parseNettopThroughputRow(record []string) (Throughput, bool) {
	command, pid, ok := splitNettopProcess(record[0])
	if !ok {
		return Throughput{}, false
	}
	bytesIn, err := strconv.ParseInt(strings.TrimSpace(record[1]), 10, 64)
	if err != nil {
		return Throughput{}, false
	}
	bytesOut, err := strconv.ParseInt(strings.TrimSpace(record[2]), 10, 64)
	if err != nil {
		return Throughput{}, false
	}
	return Throughput{
		PID:            pid,
		Command:        command,
		BytesInPerSec:  bytesIn,
		BytesOutPerSec: bytesOut,
	}, true
}

func splitNettopProcess(raw string) (string, int, bool) {
	raw = strings.TrimSpace(raw)
	idx := strings.LastIndex(raw, ".")
	if idx <= 0 || idx == len(raw)-1 {
		return "", 0, false
	}
	pid, err := strconv.Atoi(raw[idx+1:])
	if err != nil || pid <= 0 {
		return "", 0, false
	}
	return raw[:idx], pid, true
}

// parseRoute extracts interface and gateway from `route -n get default`.
//
// Example:
//
//	interface: en0
//	gateway: 192.168.1.1
func parseRoute(out string) (iface, gw string) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, ":"); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			switch k {
			case "interface":
				iface = v
			case "gateway":
				gw = v
			}
		}
	}
	return
}

// parseDNS extracts unique nameserver addresses from `scutil --dns`.
//
// Example relevant lines: "nameserver[0] : 8.8.8.8"
func parseDNS(out string) []string {
	seen := map[string]bool{}
	var result []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "nameserver") {
			continue
		}
		_, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		ip := strings.TrimSpace(v)
		if ip != "" && !seen[ip] {
			seen[ip] = true
			result = append(result, ip)
		}
	}
	return result
}

// parseProxy extracts HTTP/HTTPS/SOCKS proxy settings from `scutil --proxy`.
//
// Example:
//
//	HTTPSEnable : 1
//	HTTPSProxy : proxy.example.com
//	HTTPSPort  : 8080
func parseProxy(out string) ProxyConfig {
	kv := scutilKV(out)
	var pc ProxyConfig
	if kv["HTTPEnable"] == "1" {
		pc.HTTP = kv["HTTPProxy"] + portSuffix(kv["HTTPPort"])
	}
	if kv["HTTPSEnable"] == "1" {
		pc.HTTPS = kv["HTTPSProxy"] + portSuffix(kv["HTTPSPort"])
	}
	if kv["SOCKSEnable"] == "1" {
		pc.SOCKS = kv["SOCKSProxy"] + portSuffix(kv["SOCKSPort"])
	}
	return pc
}

func portSuffix(port string) string {
	if port == "" || port == "0" {
		return ""
	}
	return ":" + port
}

// scutilKV parses "Key : Value" lines from scutil output into a map.
func scutilKV(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		m[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return m
}

// hostsDefaults lists stock /etc/hosts addresses, keyed by canonical IP. A
// nil alias list skips the line whatever it names; a non-nil list skips it
// only when every name on it is one of those stock aliases, so a real
// hostname pinned to a well-known address is still reported.
type hostsDefaults map[string][]string

// hostsDefaultsDarwin are the stock macOS /etc/hosts IPs.
var hostsDefaultsDarwin = hostsDefaults{
	"127.0.0.1":       nil,
	"255.255.255.255": nil,
	"::1":             nil,
	"fe80::1%lo0":     nil,
}

// isDefault reports whether the hosts line ip/names is a stock entry.
func (d hostsDefaults) isDefault(ip string, names []string) bool {
	key := ip
	if parsed := net.ParseIP(ip); parsed != nil {
		key = parsed.String()
	}
	aliases, ok := d[key]
	if !ok {
		return false
	}
	if aliases == nil {
		return true
	}
	for _, n := range names {
		if !containsFold(aliases, n) {
			return false
		}
	}
	return true
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// readHostsOverrides reads /etc/hosts and returns non-default, non-comment
// lines. hostsPath and defaults are parameterised for testing and per-OS
// default filtering.
func readHostsOverrides(hostsPath string, defaults hostsDefaults) []HostsEntry {
	f, err := os.Open(hostsPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var entries []HostsEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// hosts(5): "#" starts a comment anywhere on the line, so a trailing
		// comment is not part of the hostname list.
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		if defaults.isDefault(ip, fields[1:]) {
			continue
		}
		entries = append(entries, HostsEntry{IP: ip, Names: fields[1:]})
	}
	return entries
}

// parseLSOFListen parses `lsof -i -P -n -sTCP:LISTEN` for listening ports.
//
// Relevant line format:
//
//	com.apple.WebKit  412   alice  29u  IPv4  ...  TCP *:8080 (LISTEN)
func parseLSOFListen(out string) []ListeningPort {
	var ports []ListeningPort
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		// Need at least: command pid user fd type ... name(LISTEN)
		if len(fields) < 9 {
			continue
		}
		nodeIdx := lsofNodeIndex(fields)
		if nodeIdx < 0 || nodeIdx+1 >= len(fields) {
			continue
		}
		state := ""
		if nodeIdx+2 < len(fields) {
			state = fields[nodeIdx+2]
		}
		name := fields[nodeIdx+1]
		if !isListenState(name, state) {
			continue
		}
		local, port, ok := parseListenAddr(name)
		if !ok {
			continue
		}
		pid, _ := strconv.Atoi(fields[1])
		proto := strings.ToLower(fields[nodeIdx])
		key := proto + "/" + strconv.Itoa(pid) + "/" + local + "/" + strconv.Itoa(port)
		if seen[key] {
			continue
		}
		seen[key] = true
		ports = append(ports, ListeningPort{
			Port:      port,
			Proto:     proto,
			LocalAddr: local,
			PID:       pid,
			Command:   fields[0],
			User:      fields[2],
		})
	}
	return ports
}

func lsofNodeIndex(fields []string) int {
	for i, f := range fields {
		upper := strings.ToUpper(f)
		if upper == "TCP" || upper == "UDP" {
			return i
		}
	}
	return -1
}

func isListenState(name, state string) bool {
	return strings.Contains(name, "(LISTEN)") || state == "(LISTEN)"
}

func parseListenAddr(name string) (string, int, bool) {
	addr := strings.TrimSpace(strings.TrimSuffix(name, "(LISTEN)"))
	idx := strings.LastIndex(addr, ":")
	if idx < 0 || idx == len(addr)-1 {
		return "", 0, false
	}
	port := parsePort(addr[idx+1:])
	if port <= 0 {
		return "", 0, false
	}
	local := strings.TrimSpace(addr[:idx])
	if local == "" {
		local = "*"
	}
	return local, port, true
}

func parsePort(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// parseVPNInterfaces scans `ifconfig` output for active utun interfaces.
// macOS assigns a utun* name to every VPN tunnel (IKEv2, Tailscale,
// AnyConnect, WireGuard, OpenVPN). An interface counts as active when
// its block contains an "inet" address line, meaning the tunnel is
// established and has an assigned IP.
//
// Example block that matches:
//
//	utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
//	        inet 100.64.0.1 --> 100.64.0.1 netmask 0xffffffff
func parseVPNInterfaces(out string) []string {
	var active []string
	var current string
	hasInet := false

	commit := func() {
		if current != "" && hasInet {
			active = append(active, current)
		}
		current = ""
		hasInet = false
	}

	for _, line := range strings.Split(out, "\n") {
		// Interface header: name followed by colon, at column 0.
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
			commit()
			if idx := strings.Index(line, ":"); idx > 0 {
				name := line[:idx]
				if strings.HasPrefix(name, "utun") {
					current = name
				}
			}
			continue
		}
		// Continuation line inside the current interface block.
		if current != "" && strings.Contains(line, "inet ") {
			hasInet = true
		}
	}
	commit()
	return active
}
