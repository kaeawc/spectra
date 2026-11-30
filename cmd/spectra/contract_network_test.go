package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/captiveportal"
	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostload"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/netcap"
	"github.com/kaeawc/spectra/internal/netstate"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
)

// --- network (state) ----------------------------------------------------

const contractNetRoute = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n"

const contractNetDNS = "DNS configuration\n\nresolver #1\n  search domain[0] : corp.example\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : 1.1.1.1\n  flags    : Request A records\n\nresolver #2\n  domain   : local\n  nameserver[0] : 1.1.1.1\n  nameserver[1] : 2606:4700:4700::1111\n"

const contractNetProxy = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n  }\n  HTTPEnable : 1\n  HTTPPort : 8080\n  HTTPProxy : proxy.corp.example\n  HTTPSEnable : 1\n  HTTPSPort : 0\n  HTTPSProxy : secure.corp.example\n  SOCKSEnable : 0\n  SOCKSProxy : socks.corp.example\n}\n"

const contractNetListen = "COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\n" +
	"launchd       1   root   11u  IPv6 0x1111111111111111      0t0  TCP *:22 (LISTEN)\n" +
	"launchd       1   root   12u  IPv4 0x1111111111111112      0t0  TCP *:22 (LISTEN)\n" +
	"ControlCe   512   user    9u  IPv4 0x2222222222222221      0t0  TCP *:7000 (LISTEN)\n" +
	"ControlCe   512   user   10u  IPv6 0x2222222222222222      0t0  TCP *:7000 (LISTEN)\n" +
	"node        730   user   21u  IPv4 0x3333333333333331      0t0  TCP 127.0.0.1:3000 (LISTEN)\n" +
	"node        730   user   22u  IPv6 0x3333333333333332      0t0  TCP [::1]:3000 (LISTEN)\n" +
	"postgres    810   user    7u  IPv4 0x4444444444444441      0t0  TCP 127.0.0.1:5432 (LISTEN)\n" +
	"postgres    810   user    8u  IPv4 0x4444444444444441      0t0  TCP 127.0.0.1:5432 (LISTEN)\n" +
	"com.docke   900   user   40u  IPv6 0x5555555555555551      0t0  TCP *:8080 (LISTEN)\n" +
	"rapportd    412   user    4u  IPv4 0x6666666666666661      0t0  TCP [::1]:9229(LISTEN)\n"

const contractNetIfconfig = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n" +
	"en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.42 netmask 0xffffff00 broadcast 192.168.1.255\n" +
	"utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n\tinet6 fe80::1%utun0 prefixlen 64 scopeid 0xa\n" +
	"utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\tinet 100.64.0.1 --> 100.64.0.1 netmask 0xffffffff\n" +
	"utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffff00\n"

const contractNetLsof = "COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\n" +
	"Google      400   user   13u  IPv4 0x1234567890abcdf0      0t0  TCP 192.168.1.42:50000->142.250.80.46:443 (ESTABLISHED)\n" +
	"Google      400   user   14u  IPv4 0x1234567890abcdf1      0t0  TCP 192.168.1.42:50001->142.250.80.47:443 (ESTABLISHED)\n" +
	"Google      400   user   23u  IPv4 0x1234567890abcdf2      0t0  UDP *:5353\n" +
	"ControlCe   512   user    9u  IPv4 0x2222222222222221      0t0  TCP *:7000 (LISTEN)\n" +
	"node        730   user   30u  IPv6 0x3333333333333333      0t0  TCP [2001:db8:1234:5678::42]:51000->[2606:4700:4700::1111]:443 (ESTABLISHED)\n" +
	"node        730   user   31u  IPv4 0x3333333333333334      0t0  TCP 192.168.1.42:51001->104.16.0.1:443 (CLOSE_WAIT)\n" +
	"ssh         820   user    3u  IPv4 0x7777777777777771      0t0  TCP 192.168.1.42:51022->203.0.113.9:22 (ESTABLISHED)\n" +
	"mDNSRespon  300   _mdns   8u  IPv4 0x8888888888888881      0t0  UDP 192.168.1.42:53001->192.168.1.1:53\n" +
	"com.apple.WebKit.Networking 610 user 20u IPv4 0x9999999999999991 0t0 TCP 192.168.1.42:51100->17.253.144.10:443 (SYN_SENT)\n"

const contractNetNetstat = "Active Internet connections (including servers)\n" +
	"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n" +
	"tcp4       0      0  192.168.1.42.50000     142.250.80.46.443      ESTABLISHED\n" +
	"tcp6       0      0  2001:db8::42.51000     2606:4700::1111.443    ESTABLISHED\n" +
	"tcp4       0      0  *.7000                 *.*                    LISTEN\n" +
	"tcp4       0      0  192.168.1.42.51001     104.16.0.1.443         CLOSE_WAIT\n" +
	"udp4       0      0  *.5353                 *.*\n" +
	"udp4       0      0  192.168.1.42.53001     192.168.1.1.53\n"

// contractNetNettop has more than ten active rows (the text table keeps
// ten), equal totals (sort.Slice ties) and an idle row.
const contractNetNettop = ",bytes_in,bytes_out,\nGoogle Chrome H.400,999999,999999,\n,bytes_in,bytes_out,\n" +
	"Google Chrome H.400,52000,4100,\nnode.730,700,300,\nssh.820,1000,0,\nmDNSResponder.300,0,1000,\napsd.376,0,0,\n" +
	"Slack Helper.901,2048,100,\nzoom.us.902,80000,90000,\nDropbox.903,10,10,\nOneDrive.904,20,0,\ncurl.905,300000,500,\n" +
	"Spotify Helper.906,4000,4000,\nMail.907,1,1,\nbad-row,1,2,\n"

const contractNetHosts = "##\n# Host Database\n##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\nfe80::1%lo0\tlocalhost\n" +
	"10.0.0.5        internal.corp.example.com # pinned\n192.168.50.10   dev-db.local devdb\n::ffff:127.0.0.1 localhost\n0:0:0:0:0:0:0:1 api.example.test\n"

const (
	contractNetListenCmd  = "lsof -i -P -n -sTCP:LISTEN"
	contractNetConnCmd    = "lsof -i -P -n"
	contractNetNettopCmd  = "nettop -P -L 2 -x -d -J bytes_in,bytes_out -t external"
	contractNetNetstatCmd = "netstat -an"
)

func contractNetDarwinAnswers() map[string]contractOut {
	return map[string]contractOut{
		"route -n get default": {out: contractNetRoute},
		"scutil --dns":         {out: contractNetDNS},
		"scutil --proxy":       {out: contractNetProxy},
		contractNetListenCmd:   {out: contractNetListen},
		"ifconfig":             {out: contractNetIfconfig},
		contractNetConnCmd:     {out: contractNetLsof},
		contractNetNettopCmd:   {out: contractNetNettop},
	}
}

// contractNetFailing answers every macOS command with a failure.
func contractNetFailing() map[string]contractOut {
	out := map[string]contractOut{}
	for line := range contractNetDarwinAnswers() {
		out[line] = contractOut{stderr: "boom\n", exit: 1}
	}
	out[contractNetNetstatCmd] = contractOut{stderr: "boom\n", exit: 1}
	return out
}

type netStateCase struct {
	name  string
	os    string
	cmds  map[string]contractOut
	files map[string]string
	env   map[string]string
}

func contractNetLinuxFiles() map[string]string {
	return map[string]string{
		"proc/net/route": "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
			"eth0\t0000FEA9\t00000000\t0001\t0\t0\t1000\t0000FFFF\t0\t0\t0\n" +
			"eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
		"etc/resolv.conf": "# Generated by NetworkManager\nsearch corp.example\nnameserver 127.0.0.53\nnameserver 1.1.1.1\nnameserver 127.0.0.53\noptions edns0\n",
		"etc/hosts": "127.0.0.1\tlocalhost\n127.0.1.1\tbuildbox\n::1     localhost ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff02::1 ip6-allnodes\n" +
			"ff02::2 ip6-allrouters corp-router\n10.1.2.3 registry.internal registry # mirror\n",
		"sys/class/net/eth0/operstate":       "up\n",
		"sys/class/net/lo/operstate":         "unknown\n",
		"sys/class/net/tailscale0/operstate": "unknown\n",
		"sys/class/net/wg0/operstate":        "up\n",
		"sys/class/net/tun9/operstate":       "down\n",
		"sys/class/net/ppp0/mtu":             "1500\n",
	}
}

func contractNetLinuxAnswers() map[string]contractOut {
	return map[string]contractOut{
		"ss -tlnp": {out: "State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n" +
			"LISTEN 0      128          0.0.0.0:22         0.0.0.0:*     users:((\"sshd\",pid=789,fd=3))\n" +
			"LISTEN 0      4096       127.0.0.53%lo:53     0.0.0.0:*     users:((\"systemd-resolve\",pid=600,fd=14))\n" +
			"LISTEN 0      511             [::]:443           [::]:*     users:((\"nginx\",pid=1011,fd=6),(\"nginx\",pid=1012,fd=6))\n" +
			"LISTEN 0      128                *:9100             *:*\n"},
		"ss -ulnp": {out: "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
			"UNCONN 0      0      127.0.0.53%lo:53      0.0.0.0:*    users:((\"systemd-resolve\",pid=600,fd=13))\n" +
			"UNCONN 0      0            0.0.0.0:5353    0.0.0.0:*\n"},
		"ss -tan": {out: "State  Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n" +
			"ESTAB 0 0 10.0.0.5:22 10.0.0.9:51000\nESTAB 0 0 10.0.0.5:51002 140.82.112.3:443\nTIME-WAIT 0 0 10.0.0.5:80 10.0.0.3:40000\n"},
	}
}

func contractNetStateCases() []netStateCase {
	linuxEnv := map[string]string{"HTTP_PROXY": "http://upper:3128", "http_proxy": "http://proxy.corp:3128", "HTTPS_PROXY": "http://secure.corp:3129", "ALL_PROXY": "socks5://socks.corp:1080"}
	netstat := contractNetDarwinAnswers()
	netstat[contractNetConnCmd] = contractOut{stderr: "lsof: boom\n", exit: 1}
	netstat[contractNetNetstatCmd] = contractOut{out: contractNetNetstat}
	netstat["scutil --proxy"] = contractOut{out: "<dictionary> {\n  HTTPEnable : 0\n}\n"}
	netstat["ifconfig"] = contractOut{out: "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n"}
	return []netStateCase{
		{name: "darwin", os: "darwin", cmds: contractNetDarwinAnswers(), files: map[string]string{"etc/hosts": contractNetHosts}},
		{name: "darwin-netstat", os: "darwin", cmds: netstat},
		{name: "darwin-failing", os: "darwin", cmds: contractNetFailing()},
		{name: "linux", os: "linux", cmds: contractNetLinuxAnswers(), files: contractNetLinuxFiles(), env: linuxEnv},
		{name: "linux-empty", os: "linux"},
	}
}

func contractNetKind(goos string) hostos.Kind {
	return map[string]hostos.Kind{"darwin": hostos.Darwin, "linux": hostos.Linux}[goos]
}

// contractNetRecord runs `spectra <args>` against the case's recorded host
// and writes (or checks) case.json, the root/ tree, calls.json and the
// outputs.
func contractNetRecord(t *testing.T, kind, name string, tc netStateCase, args []string) {
	t.Helper()
	defer hostos.SetForTest(contractNetKind(tc.os))()
	c := contracttest.New(t, kind, name)
	input := map[string]any{"args": args, "os": tc.os}
	if tc.env != nil {
		input["env"] = tc.env
	}
	c.Input(t, input)
	fake := proc.NewFake()
	contractInstall(fake, tc.cmds)
	rec := &contracttest.Recorder{Inner: fake}
	host := netstate.Host{Root: "/nonexistent-spectra-fixture", Getenv: func(k string) string { return tc.env[k] }}
	if tc.files != nil {
		host.Root = caseRoot(t, c, tc.files)
	}
	origHost, origRunner := networkHost, networkRunner
	defer func() { networkHost, networkRunner = origHost, origRunner }()
	networkHost, networkRunner = host, contractCmdRunner(rec)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	rec.Save(t, c)
}

// TestContractNetworkCases records `spectra network` (JSON and text) on
// recorded macOS commands and a /etc/hosts file, the netstat fallback,
// failing tools, Linux /proc, /sys, /etc and ss fixtures, and the flag
// errors. Replayed by crates/cli/tests/contract.rs.
func TestContractNetworkCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	for _, tc := range contractNetStateCases() {
		contractNetRecord(t, "network", "json-"+tc.name, tc, []string{"network", "--json"})
		contractNetRecord(t, "network", "text-"+tc.name, tc, []string{"network"})
	}
	none := netStateCase{os: "darwin"}
	for name, args := range map[string][]string{
		"flag-unknown":  {"network", "--nope"},
		"flag-help":     {"network", "-h"},
		"flag-bad-bool": {"network", "--json=maybe"},
	} {
		contractNetRecord(t, "network", name, none, args)
	}
}

// TestContractNetworkConnectionsCases records `spectra network connections`
// (JSON and text): every socket, protocol and state filters in any case,
// nothing matching, the netstat fallback, no source at all, and the flag
// errors.
func TestContractNetworkConnectionsCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	lsof := netStateCase{os: "darwin", cmds: map[string]contractOut{contractNetConnCmd: {out: contractNetLsof}}}
	netstat := netStateCase{os: "darwin", cmds: map[string]contractOut{
		contractNetConnCmd:    {stderr: "lsof: boom\n", exit: 1},
		contractNetNetstatCmd: {out: contractNetNetstat},
	}}
	none := netStateCase{os: "linux"}
	// A process name with bytes that are not UTF-8 (#863).
	nonUTF8 := netStateCase{os: "darwin", cmds: map[string]contractOut{contractNetConnCmd: {out: "COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\n" +
		"caf\xe9\xffd     440   user   13u  IPv4 0x1234567890abcdf9      0t0  TCP 192.168.1.42:50100->142.250.80.46:443 (ESTABLISHED)\n"}}}
	scenarios := []struct {
		name string
		tc   netStateCase
		args []string
	}{
		{"all", lsof, nil},
		{"tcp", lsof, []string{"--proto", "TCP"}},
		{"udp", lsof, []string{"--proto=udp"}},
		{"established", lsof, []string{"--state", "ESTABLISHED"}},
		{"tcp-close-wait", lsof, []string{"--proto", "tcp", "--state", "close_wait"}},
		{"none-match", lsof, []string{"--state", "fin_wait_2"}},
		{"netstat", netstat, nil},
		{"no-source", none, nil},
		{"non-utf8-name", nonUTF8, nil},
	}
	for _, s := range scenarios {
		for _, mode := range []string{"json", "text"} {
			args := append([]string{"network", "connections"}, s.args...)
			if mode == "json" {
				args = append(args, "--json")
			}
			contractNetRecord(t, "network-connections", mode+"-"+s.name, s.tc, args)
		}
	}
	for name, args := range map[string][]string{
		"flag-unknown": {"network", "connections", "--nope"},
		"flag-help":    {"network", "connections", "-h"},
	} {
		contractNetRecord(t, "network-connections", name, none, args)
	}
}

// --- network captive ----------------------------------------------------

type captiveCase struct {
	name string
	args []string
	resp *captiveportal.Response
	err  string
}

const contractCaptiveSuccess = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n"

func contractCaptiveCases() []captiveCase {
	r := func(resp captiveportal.Response) *captiveportal.Response { return &resp }
	scenarios := []captiveCase{
		{name: "clear", resp: r(captiveportal.Response{StatusCode: 200, Body: contractCaptiveSuccess, ElapsedMS: 42})},
		{name: "redirect", resp: r(captiveportal.Response{StatusCode: 302, Location: "https://portal.hotel.example/login?r=<x>&y=1", ElapsedMS: 7})},
		{name: "redirect-no-location", resp: r(captiveportal.Response{StatusCode: 307})},
		{name: "511", resp: r(captiveportal.Response{StatusCode: 511, Server: "nginx", ElapsedMS: 3})},
		{name: "login-page", resp: r(captiveportal.Response{StatusCode: 200, Body: "<html><head><TITLE>Success</TITLE></head><body>Sign in</body></html>", ElapsedMS: 19})},
		{name: "proxied-via", resp: r(captiveportal.Response{StatusCode: 200, Body: contractCaptiveSuccess, Via: "1.1 squid.corp (squid/5.7)", Server: "AkamaiGHost", ElapsedMS: 88})},
		{name: "proxied-server", resp: r(captiveportal.Response{StatusCode: 200, Body: "  " + contractCaptiveSuccess, Server: "Zscaler/6.2", ElapsedMS: 120})},
		{name: "portal-behind-proxy", resp: r(captiveportal.Response{StatusCode: 302, Location: "http://login.example/", Via: "1.1 gw", ElapsedMS: 5})},
		{name: "unexpected-status", resp: r(captiveportal.Response{StatusCode: 403, ElapsedMS: 11})},
		{name: "error", err: `Get "http://captive.apple.com/hotspot-detect.html": dial tcp: lookup captive.apple.com: no such host`},
	}
	var out []captiveCase
	for _, s := range scenarios {
		for _, mode := range []string{"json", "text"} {
			c := s
			c.name = mode + "-" + s.name
			if mode == "json" {
				c.args = []string{"--json"}
			}
			out = append(out, c)
		}
	}
	return append(out,
		captiveCase{name: "flag-extra-arg", args: []string{"extra"}},
		captiveCase{name: "flag-unknown", args: []string{"--nope"}},
		captiveCase{name: "flag-help", args: []string{"-h"}},
	)
}

// TestContractNetworkCaptiveCases records `spectra network captive` (JSON
// and text) on recorded probe responses: clear, redirect, 511, a login page
// carrying the success title, proxies by Via and Server, an unexpected
// status, a failed fetch, and the usage errors.
func TestContractNetworkCaptiveCases(t *testing.T) {
	for _, tc := range contractCaptiveCases() {
		c := contracttest.New(t, "network-captive", tc.name)
		input := map[string]any{"args": tc.args, "os": "darwin"}
		if tc.resp != nil {
			input["response"] = map[string]any{
				"status_code": tc.resp.StatusCode, "location": tc.resp.Location, "via": tc.resp.Via,
				"server": tc.resp.Server, "body": tc.resp.Body, "elapsed_ms": tc.resp.ElapsedMS,
			}
		}
		if tc.err != "" {
			input["error"] = tc.err
		}
		c.Input(t, input)
		fetch := func(context.Context, string) (captiveportal.Response, error) {
			switch {
			case tc.err != "":
				return captiveportal.Response{}, errors.New(tc.err)
			case tc.resp != nil:
				return *tc.resp, nil
			}
			t.Fatalf("%s: a usage error must not probe", tc.name)
			return captiveportal.Response{}, nil
		}
		var stdout, stderr bytes.Buffer
		code := runNetworkCaptiveWithIO(tc.args, &stdout, &stderr, fetch)
		c.Expect(t, stdout.Bytes(), code)
		expectStderr(t, c, stderr.Bytes())
	}
}

// --- network top --------------------------------------------------------

// contractTopFake answers `nettop` and `ss -tinpeH` from per-tool
// sequences (the last repeats), advancing the clock by what each run costs
// (nettop its -s delay, ss 40ms), and everything else from static.
type contractTopFake struct {
	clk    *clock.Fake
	seq    map[string][]contractOut
	calls  map[string]int
	static *proc.Fake
	err    error
}

func (f *contractTopFake) Run(ctx context.Context, cmd proc.Cmd) (proc.Result, error) {
	tool := cmd.Name
	if tool != "nettop" && (tool != "ss" || strings.Join(cmd.Args, " ") != "-tinpeH") {
		return f.static.Run(ctx, cmd)
	}
	if f.err != nil {
		return proc.Result{ExitCode: -1}, f.err
	}
	outs := f.seq[tool]
	o := outs[min(f.calls[tool], len(outs)-1)]
	f.calls[tool]++
	if tool == "ss" {
		f.clk.Advance(40 * time.Millisecond)
	} else {
		secs := 1
		for i, a := range cmd.Args {
			if a == "-s" && i+1 < len(cmd.Args) {
				secs, _ = strconv.Atoi(cmd.Args[i+1])
			}
		}
		f.clk.Advance(time.Duration(secs) * time.Second)
	}
	return o.resp().Result, nil
}

// contractNettop renders one `nettop -d -L 2` run: an open-flow block (bogus,
// so using it would show) and the interval's deltas.
func contractNettop(rows ...string) contractOut {
	var first []string
	for _, r := range rows {
		name, _, _ := strings.Cut(r, ",")
		first = append(first, name+",999999,999999,")
	}
	return contractOut{out: ",bytes_in,bytes_out,\n" + strings.Join(first, "\n") + "\n,bytes_in,bytes_out,\n" + strings.Join(rows, "\n") + "\n"}
}

func contractTopSS(lines ...string) contractOut {
	return contractOut{out: strings.Join(lines, "")}
}

func contractSSLine(cmd string, pid int, sk, local, remote string, out, in int64) string {
	ext := ""
	if sk != "" {
		ext = " uid:1000 ino:1 sk:" + sk + " <->"
	}
	return fmt.Sprintf("ESTAB 0 0 %s %s users:((%q,pid=%d,fd=5))%s\n\t cubic rto:204 bytes_acked:%d bytes_received:%d\n", local, remote, cmd, pid, ext, out, in)
}

const contractTopLsofCwd = "p400\nfcwd\nn/Users/user/my project\np730\nfcwd\nn/Users/user/tools\np710\nfcwd\nn/Users/user/app\n"

func contractTopDarwinRuns() []contractOut {
	return []contractOut{
		contractNettop("Google Chrome H.400,1048576,20000,", "node.730,3000,1000,", "java.710,500,100,", "apsd.376,0,0,"),
		contractNettop("Google Chrome H.400,2097152,10000,", "node.730,0,0,", "java.710,700,0,", "Google Chrome H.401,5000,5000,"),
	}
}

type topCase struct {
	name        string
	os          string
	args        []string
	runs        []contractOut // nettop or ss outputs in turn
	err         error         // every tool run fails to start with this
	interrupted bool
}

// contractTopEnv builds the deps runNetworkTopWithIO measures with: the real
// process, connection and cwd collectors over a recorder, and the scripted
// tool runs.
func contractTopEnv(t *testing.T, c contracttest.Case, tc topCase) (networkTopDeps, *contracttest.Recorder, map[string]any) {
	t.Helper()
	now := contractProcTime(t)
	clk := clock.NewFake(now)
	input := map[string]any{"args": tc.args, "os": tc.os, "now": contractProcNow, "tz_offset": contractProcTZ}
	if tc.interrupted {
		input["interrupted"] = true
	}
	fake := &contractTopFake{clk: clk, calls: map[string]int{}, err: tc.err}
	rec := &contracttest.Recorder{Inner: fake}
	deps := networkTopDeps{
		os: contractNetKind(tc.os), runner: rec, clock: clk,
		sleep: func(_ context.Context, d time.Duration) error { clk.Advance(d); return nil },
		conns: func() []netstate.Connection { return netstate.CollectConnections(contractCmdRunner(rec)) },
	}
	var opts process.CollectOptions
	if tc.os == "darwin" {
		listing, comm := contractProcPS(now, contractProcDarwinRows())
		fake.static = contractProcFake(listing, comm)
		fake.static.OnExact("lsof", []string{"-a", "-d", "cwd", "-Fpn"}, proc.Response{Result: proc.Result{Stdout: []byte(contractTopLsofCwd), ExitCode: 1}})
		fake.static.OnExact("lsof", []string{"-i", "-P", "-n"}, proc.Response{Result: proc.Result{Stdout: []byte(contractNetLsof)}})
		fake.seq = map[string][]contractOut{"nettop": tc.runs}
		opts = process.CollectOptions{OS: hostos.Darwin, Runner: rec, Now: clk.Now}
		deps.cwds = hostload.Host{OS: hostos.Darwin, Runner: rec}.Cwds
	} else {
		files, links := contractProcLinuxTree()
		root := caseRoot(t, c, files)
		links["proc/101/cwd"] = "/home/user/app"
		links["proc/102/cwd"] = "/home/user/my tools"
		contractProcLinks(t, root, links)
		fake.static = proc.NewFake()
		fake.static.OnExact("lsof", []string{"-i", "-P", "-n"}, proc.Response{Err: &exec.Error{Name: "lsof", Err: exec.ErrNotFound}})
		fake.static.OnExact("netstat", []string{"-an"}, proc.Response{Err: &exec.Error{Name: "netstat", Err: exec.ErrNotFound}})
		fake.seq = map[string][]contractOut{"ss": tc.runs}
		opts = process.CollectOptions{
			OS: hostos.Linux, Runner: rec, Now: clk.Now, ProcFS: filepath.Join(root, "proc"), PageSize: 4096,
			LookupUser: contractProcPasswd(filepath.Join(root, "etc", "passwd")),
		}
		input["page_size"] = 4096
		deps.cwds = hostload.Host{OS: hostos.Linux, Runner: rec, Readlink: func(p string) (string, error) { return os.Readlink(filepath.Join(root, p)) }}.Cwds
	}
	opts.MemoryBytes = func() uint64 { return 0 }
	opts.DetailCollector = func([]process.Info) map[int]process.Details { return nil }
	deps.procs = func(ctx context.Context) []process.Info { return process.CollectAll(ctx, opts) }
	return deps, rec, input
}

func contractTopRecord(t *testing.T, tc topCase) {
	t.Helper()
	c := contracttest.New(t, "network-top", tc.name)
	deps, rec, input := contractTopEnv(t, c, tc)
	c.Input(t, input)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if tc.interrupted {
		cancel()
	}
	var stdout, stderr bytes.Buffer
	code := runNetworkTopWithIO(ctx, tc.args, &stdout, &stderr, deps)
	c.Expect(t, stdout.Bytes(), code)
	expectStderr(t, c, stderr.Bytes())
	rec.Save(t, c)
}

func contractTopLinuxRuns() []contractOut {
	git := func(out, in int64) string {
		return contractSSLine("python3", 101, "3c", "10.0.0.5:51000", "140.82.112.3:443", out, in)
	}
	node := func(sk string, out, in int64) string {
		return contractSSLine("node", 102, sk, "[2001:db8::5]:40112", "[2606:4700::1]:443", out, in)
	}
	loop := contractSSLine("node", 102, "9f", "127.0.0.1:5432", "127.0.0.1:41000", 10, 20)
	noUsers := "ESTAB 0 0 10.0.0.5:5432 10.0.0.9:41000\n\t cubic bytes_acked:100 bytes_received:200\n"
	return []contractOut{
		contractTopSS(git(100, 1000), node("a1", 0, 0), loop, noUsers),
		contractTopSS(git(1100, 501000), node("a1", 50, 4096), loop, noUsers),
		contractTopSS(git(2100, 1201000), node("a2", 10, 100), contractSSLine("python3", 101, "", "10.0.0.5:51010", "151.101.1.69:443", 5, 9000)),
	}
}

func contractTopCases() []topCase {
	darwin, linux := contractTopDarwinRuns(), contractTopLinuxRuns()
	idle := []contractOut{{out: ",bytes_in,bytes_out,\n,bytes_in,bytes_out,\n"}}
	flaky := []contractOut{darwin[0], {stderr: "nettop: sysctl failed\n", exit: 1}, darwin[1]}
	failing := []contractOut{{stderr: "nettop: boom\n", exit: 1}}
	missing := &exec.Error{Name: "nettop", Err: exec.ErrNotFound}
	var out []topCase
	for _, mode := range []string{"json", "text"} {
		j := func(args ...string) []string {
			if mode == "json" {
				return append([]string{"--json"}, args...)
			}
			return args
		}
		out = append(out,
			topCase{name: mode + "-darwin", os: "darwin", args: j("--duration", "2s", "--interval", "1s", "--top", "3"), runs: darwin},
			topCase{name: mode + "-darwin-all", os: "darwin", args: j("--duration", "2s"), runs: darwin},
			topCase{name: mode + "-darwin-pid", os: "darwin", args: j("--duration", "2s", "--pid", "400"), runs: darwin},
			topCase{name: mode + "-darwin-rounded", os: "darwin", args: j("--interval", "500ms", "--duration", "1500ms"), runs: darwin},
			topCase{name: mode + "-darwin-idle", os: "darwin", args: j("--duration", "2s"), runs: idle},
			topCase{name: mode + "-darwin-flaky", os: "darwin", args: j("--duration", "3s"), runs: flaky},
			topCase{name: mode + "-darwin-interrupted", os: "darwin", args: j("--duration", "3s", "--pid", "700"), runs: darwin, interrupted: true},
			topCase{name: mode + "-linux", os: "linux", args: j("--duration", "2s"), runs: linux},
			topCase{name: mode + "-linux-pid", os: "linux", args: j("--duration", "2s", "--interval", "500ms", "--pid", "100"), runs: linux},
		)
	}
	return append(out,
		topCase{name: "darwin-failing", os: "darwin", args: []string{"--duration", "2s"}, runs: failing},
		topCase{name: "darwin-missing", os: "darwin", args: []string{"--duration", "5s"}, runs: darwin, err: missing},
		topCase{name: "linux-missing", os: "linux", args: []string{"--duration", "5s"}, runs: linux, err: &exec.Error{Name: "ss", Err: exec.ErrNotFound}},
		topCase{name: "linux-baseline-only", os: "linux", args: []string{"--duration", "3s"}, runs: []contractOut{linux[0], {stderr: "ss: boom\n", exit: 1}}},
		topCase{name: "pid-not-found", os: "darwin", args: []string{"--pid", "99999"}, runs: darwin},
		topCase{name: "flag-interval-short", os: "linux", args: []string{"--interval", "50ms"}, runs: linux},
		topCase{name: "flag-unexpected-arg", os: "darwin", args: []string{"extra"}, runs: darwin},
		topCase{name: "flag-duration-zero", os: "darwin", args: []string{"--duration", "0"}, runs: darwin},
		topCase{name: "flag-interval-negative", os: "darwin", args: []string{"--interval=-1s"}, runs: darwin},
		topCase{name: "flag-top-zero", os: "darwin", args: []string{"--top", "0"}, runs: darwin},
		topCase{name: "flag-pid-negative", os: "darwin", args: []string{"--pid", "-3"}, runs: darwin},
		topCase{name: "flag-unknown", os: "darwin", args: []string{"--bogus"}, runs: darwin},
		topCase{name: "flag-help", os: "darwin", args: []string{"-h"}, runs: darwin},
	)
}

// TestContractNetworkTopCases records `spectra network top` (JSON and text)
// on scripted nettop and ss runs over recorded process tables, cwd and
// connection listings: ranking, --top, --pid subtrees, interval rounding,
// an idle host, a failed interval, Ctrl-C before the first interval, the
// Linux socket diff, failing and missing tools, and every usage error.
func TestContractNetworkTopCases(t *testing.T) {
	orig := time.Local
	defer func() { time.Local = orig }()
	time.Local = time.FixedZone("TEST", contractProcTZ)
	for _, tc := range contractTopCases() {
		contractTopRecord(t, tc)
	}
}

// --- network capture summarize ------------------------------------------

type pcapBuilder struct {
	bytes.Buffer
	link uint32
}

func newPCAP(link uint32) *pcapBuilder {
	b := &pcapBuilder{link: link}
	b.Write([]byte{0xd4, 0xc3, 0xb2, 0xa1})
	for _, v := range []any{uint16(2), uint16(4), uint32(0), uint32(0), uint32(65535), link} {
		_ = binary.Write(b, binary.LittleEndian, v)
	}
	return b
}

func (b *pcapBuilder) packet(sec uint32, data []byte) *pcapBuilder {
	for _, v := range []uint32{sec, 0, uint32(len(data)), uint32(len(data))} { // #nosec G115 -- fixtures are small
		_ = binary.Write(b, binary.LittleEndian, v)
	}
	b.Write(data)
	return b
}

func pcapIPv4(proto byte, src, dst [4]byte, body []byte) []byte {
	p := make([]byte, 20+len(body))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p))) // #nosec G115 -- fixtures are small
	p[8], p[9] = 64, proto
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	copy(p[20:], body)
	return p
}

func pcapIPv6(next byte, src, dst string, body []byte) []byte {
	p := make([]byte, 40+len(body))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(len(body))) // #nosec G115 -- fixtures are small
	p[6], p[7] = next, 64
	copy(p[8:24], mustIP16(src))
	copy(p[24:40], mustIP16(dst))
	copy(p[40:], body)
	return p
}

func mustIP16(s string) []byte {
	var out [16]byte
	parts := strings.Split(s, ":")
	// Only the fixture's "2001:db8::N" form: head groups, then N at the end.
	for i, part := range parts[:2] {
		v, _ := strconv.ParseUint(part, 16, 16)
		binary.BigEndian.PutUint16(out[i*2:], uint16(v))
	}
	v, _ := strconv.ParseUint(parts[len(parts)-1], 16, 16)
	binary.BigEndian.PutUint16(out[14:], uint16(v))
	return out[:]
}

func pcapTCP(src, dst uint16, seq uint32, flags byte, payload []byte) []byte {
	s := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(s[:2], src)
	binary.BigEndian.PutUint16(s[2:4], dst)
	binary.BigEndian.PutUint32(s[4:8], seq)
	s[12], s[13] = 0x50, flags
	copy(s[20:], payload)
	return s
}

func pcapUDP(src, dst uint16, payload []byte) []byte {
	d := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(d[:2], src)
	binary.BigEndian.PutUint16(d[2:4], dst)
	binary.BigEndian.PutUint16(d[4:6], uint16(len(d))) // #nosec G115 -- fixtures are small
	copy(d[8:], payload)
	return d
}

func pcapEthernet(ip []byte, v6 bool) []byte {
	f := make([]byte, 14, 14+len(ip))
	if v6 {
		f[12], f[13] = 0x86, 0xdd
	} else {
		f[12] = 0x08
	}
	return append(f, ip...)
}

func pcapDNS(id uint16, flags uint16, an uint16, names ...string) []byte {
	var b bytes.Buffer
	for _, v := range []uint16{id, flags, uint16(len(names)), an, 0, 0} { // #nosec G115 -- fixtures are small
		_ = binary.Write(&b, binary.BigEndian, v)
	}
	for i, name := range names {
		for _, label := range strings.Split(name, ".") {
			b.WriteByte(byte(len(label)))
			b.WriteString(label)
		}
		b.WriteByte(0)
		qtype := []uint16{1, 28, 65}[i%3]
		_ = binary.Write(&b, binary.BigEndian, qtype)
		_ = binary.Write(&b, binary.BigEndian, uint16(1))
	}
	return b.Bytes()
}

func pcapClientHello(sni string, ech bool) []byte {
	var exts []byte
	if sni != "" {
		name := append([]byte{0, byte(len(sni) >> 8), byte(len(sni))}, sni...)
		list := append([]byte{0, byte(len(name))}, name...)
		exts = append(exts, append([]byte{0, 0, 0, byte(len(list))}, list...)...)
	}
	alpn := []byte{0, 12, 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	exts = append(exts, append([]byte{0, 16, 0, byte(len(alpn))}, alpn...)...)
	exts = append(exts, 0, 43, 0, 5, 4, 3, 4, 3, 3)
	if ech {
		exts = append(exts, 0xfe, 0x0d, 0, 4, 0, 1, 2, 3)
	}
	hello := append([]byte{3, 3}, bytes.Repeat([]byte{1}, 32)...)
	hello = append(hello, 0, 0, 2, 0x13, 0x01, 1, 0, byte(len(exts)>>8), byte(len(exts)))
	hello = append(hello, exts...)
	hs := append([]byte{1, byte(len(hello) >> 16), byte(len(hello) >> 8), byte(len(hello))}, hello...)
	return append([]byte{22, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

var (
	pcapClient = [4]byte{192, 168, 1, 42}
	pcapServer = [4]byte{93, 184, 216, 34}
	pcapDNSSrv = [4]byte{192, 168, 1, 1}
)

func contractPCAPMixed() string {
	split1 := []byte("GET /api/v1/items?q=a&b=<c> HTTP/1.1\r\nHost: api.exa")
	split2 := []byte("mple.com\r\nAuthorization: Bearer secret\r\nCookie: sid=1\r\nUser-Agent: fixture/1.0\r\n\r\n{\"body\":1}")
	ws := []byte("GET /socket HTTP/1.1\r\nHost: ws.example.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n")
	wsResp := []byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSet-Cookie: s=2\r\n\r\n")
	resp := []byte("HTTP/1.1 302 Found\nLocation: https://example.com/\n\nmoved")
	b := newPCAP(netcap.LinkTypeEthernet)
	b.packet(1, pcapEthernet(pcapIPv4(17, pcapClient, pcapDNSSrv, pcapUDP(53001, 53, pcapDNS(0x1234, 0x0100, 0, "api.example.com", "api.example.com", "www.example.com"))), false))
	b.packet(2, pcapEthernet(pcapIPv4(17, pcapDNSSrv, pcapClient, pcapUDP(53, 53001, pcapDNS(0x1234, 0x8183, 2, "nx.example.com"))), false))
	b.packet(3, pcapEthernet(pcapIPv4(6, pcapClient, pcapServer, pcapTCP(51000, 443, 999, 0x02, nil)), false))
	b.packet(4, pcapEthernet(pcapIPv4(6, pcapClient, pcapServer, pcapTCP(51000, 443, 1000, 0x18, pcapClientHello("example.com", false))), false))
	b.packet(5, pcapEthernet(pcapIPv4(6, pcapClient, pcapServer, pcapTCP(51001, 443, 1, 0x18, pcapClientHello("", true))), false))
	b.packet(6, pcapEthernet(pcapIPv4(6, pcapClient, pcapServer, pcapTCP(51002, 443, 1, 0x18, pcapClientHello("", false))), false))
	b.packet(7, pcapEthernet(pcapIPv4(6, pcapClient, pcapServer, pcapTCP(51003, 80, 5000, 0x18, split1)), false))
	b.packet(8, pcapEthernet(pcapIPv4(6, pcapClient, pcapServer, pcapTCP(51003, 80, 5000+uint32(len(split1)), 0x18, split2)), false)) // #nosec G115 -- fixtures are small
	b.packet(9, pcapEthernet(pcapIPv6(6, "2001:db8::1", "2001:db8::2", pcapTCP(52000, 8080, 1, 0x18, ws)), true))
	b.packet(10, pcapEthernet(pcapIPv6(6, "2001:db8::2", "2001:db8::1", pcapTCP(8080, 52000, 1, 0x18, wsResp)), true))
	b.packet(11, pcapEthernet(pcapIPv4(6, pcapServer, pcapClient, pcapTCP(80, 51003, 1, 0x18, resp)), false))
	b.packet(12, []byte{1, 2, 3})
	b.packet(13, pcapEthernet(pcapIPv4(1, pcapClient, pcapServer, []byte{8, 0, 0, 0}), false))
	return b.String()
}

func contractPCAPLinuxSLL() string {
	sll := func(ip []byte) []byte {
		p := make([]byte, 16, 16+len(ip))
		p[14] = 0x08
		return append(p, ip...)
	}
	b := newPCAP(netcap.LinkTypeLinuxSLL)
	b.packet(1, sll(pcapIPv4(17, pcapClient, pcapDNSSrv, pcapUDP(40000, 53, pcapDNS(7, 0x0100, 0, "registry.internal")))))
	b.packet(2, sll(pcapIPv4(6, pcapClient, pcapServer, pcapTCP(40001, 443, 1, 0x18, pcapClientHello("registry.internal", false)))))
	b.packet(3, []byte{0, 1})
	return b.String()
}

// contractPCAPOpen opens path under root, reporting errors with path as the
// user gave it.
func contractPCAPOpen(root string) func(string, int) (netcap.PCAPSummary, error) {
	return func(path string, limit int) (netcap.PCAPSummary, error) {
		f, err := os.Open(filepath.Join(root, path)) // #nosec G304 -- fixture under contract/cases
		if err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				pe.Path = path
			}
			return netcap.PCAPSummary{}, fmt.Errorf("open pcap: %w", err)
		}
		defer f.Close()
		return netcap.SummarizePCAP(f, limit)
	}
}

// TestContractNetworkCaptureCases records `spectra network capture
// summarize` (JSON and text) on pcap fixtures: DNS queries and responses,
// TLS ClientHellos with SNI, ECH and neither, a split and an out-of-order
// HTTP request with redacted headers, WebSocket upgrades over IPv6, decode
// errors, the event limit, a Linux cooked capture, unreadable files, and the
// usage errors of `network capture`.
func TestContractNetworkCaptureCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	files := map[string]string{
		"data/mixed.pcap": contractPCAPMixed(),
		"data/sll.pcap":   contractPCAPLinuxSLL(),
		"data/bad.pcap":   strings.Repeat("\x00", 24),
		"data/short.pcap": "\xd4\xc3\xb2\xa1\x02\x00",
		"data/trunc.pcap": newPCAP(netcap.LinkTypeRaw).String() + "\x01\x00\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x40\x00\x00\x00\x45",
	}
	scenarios := map[string][]string{
		"mixed":        {"summarize", "/data/mixed.pcap"},
		"mixed-limit":  {"summarize", "--limit", "2", "/data/mixed.pcap"},
		"mixed-alias":  {"summary", "--limit=0", "/data/mixed.pcap"},
		"sll":          {"summarize", "/data/sll.pcap"},
		"missing-file": {"summarize", "/data/missing.pcap"},
		"bad-magic":    {"summarize", "/data/bad.pcap"},
		"short-header": {"summarize", "/data/short.pcap"},
		"truncated":    {"summarize", "/data/trunc.pcap"},
	}
	record := func(name string, args []string) {
		c := contracttest.New(t, "network-capture", name)
		// Only the capture the case reads goes into its root/.
		mine := map[string]string{}
		for _, a := range args {
			if body, ok := files[strings.TrimPrefix(a, "/")]; ok {
				mine[strings.TrimPrefix(a, "/")] = body
			}
		}
		root := "/nonexistent-spectra-fixture"
		if len(mine) > 0 {
			root = caseRoot(t, c, mine)
		}
		c.Input(t, map[string]any{"args": append([]string{"network", "capture"}, args...), "os": "darwin"})
		orig := networkCaptureSummarize
		defer func() { networkCaptureSummarize = orig }()
		networkCaptureSummarize = contractPCAPOpen(root)
		var code int
		stdout, stderr := captureStdio(t, func() { code = dispatch(append([]string{"network", "capture"}, args...)) })
		c.Expect(t, stdout, code)
		expectStderr(t, c, stderr)
	}
	for name, args := range scenarios {
		record("json-"+name, append([]string{args[0], "--json"}, args[1:]...))
		record("text-"+name, args)
	}
	for name, args := range map[string][]string{
		"usage-no-subcommand": {},
		"usage-unknown":       {"replay"},
		"usage-no-path":       {"summarize"},
		"usage-two-paths":     {"summarize", "/data/a.pcap", "/data/b.pcap"},
		"flag-unknown":        {"summarize", "--nope", "/data/mixed.pcap"},
		"flag-limit-bad":      {"summarize", "--limit", "x", "/data/mixed.pcap"},
	} {
		record(name, args)
	}
}
