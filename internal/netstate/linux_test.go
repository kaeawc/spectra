package netstate

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

func TestParseProcNetRoute(t *testing.T) {
	// Gateway 0102A8C0 little-endian = 192.168.2.1; default row has
	// Destination 00000000. A non-default row precedes it.
	data := []byte("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"eth0\t0000FEA9\t00000000\t0001\t0\t0\t1000\t0000FFFF\n" +
		"eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\n")
	iface, gw := parseProcNetRoute(data)
	if iface != "eth0" {
		t.Errorf("iface = %q, want eth0", iface)
	}
	if gw != "192.168.2.1" {
		t.Errorf("gw = %q, want 192.168.2.1", gw)
	}
}

func TestParseResolvConf(t *testing.T) {
	dns := parseResolvConf([]byte("# comment\nnameserver 1.1.1.1\nsearch lan\nnameserver 8.8.8.8\nnameserver 1.1.1.1\n"))
	if len(dns) != 2 || dns[0] != "1.1.1.1" || dns[1] != "8.8.8.8" {
		t.Errorf("parseResolvConf = %v, want [1.1.1.1 8.8.8.8] (deduped)", dns)
	}
}

func TestParseSSListen(t *testing.T) {
	out := `State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=789,fd=3))
LISTEN 0      4096   [::]:443           [::]:*            users:(("nginx",pid=1011,fd=6))
`
	ports := parseSSListen(out, "tcp")
	if len(ports) != 2 {
		t.Fatalf("got %d ports, want 2: %+v", len(ports), ports)
	}
	if ports[0].Port != 22 || ports[0].Command != "sshd" || ports[0].PID != 789 {
		t.Errorf("port[0] = %+v, want :22 sshd pid 789", ports[0])
	}
	if ports[0].Proto != "tcp" {
		t.Errorf("proto = %q, want tcp", ports[0].Proto)
	}
	if ports[1].Port != 443 || ports[1].Command != "nginx" {
		t.Errorf("port[1] = %+v, want :443 nginx", ports[1])
	}
}

func TestCountSSEstablished(t *testing.T) {
	out := `State  Recv-Q Send-Q Local Address:Port Peer Address:Port
ESTAB  0      0      10.0.0.1:22        10.0.0.2:51000
LISTEN 0      128    0.0.0.0:22         0.0.0.0:*
ESTAB  0      0      10.0.0.1:443       10.0.0.9:51001
TIME-WAIT 0   0      10.0.0.1:80        10.0.0.3:40000
`
	if got := countSSEstablished(out); got != 2 {
		t.Errorf("countSSEstablished = %d, want 2", got)
	}
}

func TestLinuxVPNInterfaces(t *testing.T) {
	root := t.TempDir()
	// tailscale0 up, wg0 up (operstate unknown), eth0 (not a VPN), tun9 down.
	mk := func(name, state string) {
		d := filepath.Join(root, name)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "operstate"), []byte(state+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("tailscale0", "unknown")
	mk("wg0", "up")
	mk("eth0", "up")
	mk("tun9", "down")

	got := linuxVPNInterfaces(root)
	set := map[string]bool{}
	for _, n := range got {
		set[n] = true
	}
	if !set["tailscale0"] || !set["wg0"] {
		t.Errorf("got %v, want tailscale0 and wg0 active", got)
	}
	if set["eth0"] {
		t.Errorf("eth0 is not a VPN interface")
	}
	if set["tun9"] {
		t.Errorf("tun9 is down and should be excluded")
	}
}

func TestHostsDefaultsLinux(t *testing.T) {
	content := "127.0.0.1 localhost\n127.0.1.1 myhost\n::1 localhost ip6-localhost\nff02::1 ip6-allnodes\n10.1.2.3 corp.internal\n"
	path := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	entries := readHostsOverrides(path, hostsDefaultsLinux)
	if len(entries) != 1 || entries[0].IP != "10.1.2.3" {
		t.Errorf("entries = %+v, want only 10.1.2.3 (distro defaults filtered)", entries)
	}
}

func TestHostsDefaultsLinuxStockDebian(t *testing.T) {
	content := "127.0.0.1\tlocalhost\n127.0.1.1\tdebian.example\tdebian\n\n" +
		"# The following lines are desirable for IPv6 capable hosts\n" +
		"::1     localhost ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\n" +
		"ff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n"
	path := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if entries := readHostsOverrides(path, hostsDefaultsLinux); len(entries) != 0 {
		t.Errorf("entries = %+v, want none for a stock Debian/Ubuntu /etc/hosts", entries)
	}
}

// TestHostsOverridesStripInlineComments: a trailing "# ..." is a comment,
// not hostnames, so a commented stock entry stays stock and a commented
// override keeps only its real names.
func TestHostsOverridesStripInlineComments(t *testing.T) {
	content := "127.0.0.1 localhost # loopback\n::1 localhost ip6-localhost ip6-loopback # IPv6 loopback\n" +
		"fe00::0 ip6-localnet #local net\nff02::1 ip6-allnodes # IPv6 multicast\nff02::2 ip6-allrouters#routers\n" +
		"10.0.0.5 api.example.com # pinned during the outage\n   # indented comment\n"
	path := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	entries := readHostsOverrides(path, hostsDefaultsLinux)
	if len(entries) != 1 || entries[0].IP != "10.0.0.5" || len(entries[0].Names) != 1 || entries[0].Names[0] != "api.example.com" {
		t.Errorf("entries = %+v, want only 10.0.0.5 [api.example.com]", entries)
	}
}

// TestHostsDefaultsLinuxKeepsRealNameOnStockAddress: a well-known IPv6
// address is only stock with its stock alias; a real hostname on it is an
// override the snapshot must keep for the hosts_override rule.
func TestHostsDefaultsLinuxKeepsRealNameOnStockAddress(t *testing.T) {
	content := "127.0.0.1\tlocalhost\n::1     localhost ip6-localhost ip6-loopback\n" +
		"fe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n" +
		"ff02::3 api.example.com\nff02::1 ip6-allnodes corp.internal\n"
	path := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	entries := readHostsOverrides(path, hostsDefaultsLinux)
	if len(entries) != 2 || entries[0].IP != "ff02::3" || entries[0].Names[0] != "api.example.com" || entries[1].IP != "ff02::1" {
		t.Errorf("entries = %+v, want the ff02::3 api.example.com and ff02::1 corp.internal overrides", entries)
	}
}

func TestProxyFromEnv(t *testing.T) {
	// Clear every variant so ambient proxy settings on the host (CI sandboxes,
	// corporate machines) cannot shadow the values under test.
	for _, k := range []string{"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"} {
		t.Setenv(k, "")
	}
	t.Setenv("http_proxy", "http://proxy:3128")
	t.Setenv("HTTPS_PROXY", "http://sproxy:3129")
	t.Setenv("all_proxy", "socks5://sox:1080")
	pc := proxyFromEnv(os.Getenv)
	if pc.HTTP != "http://proxy:3128" || pc.HTTPS != "http://sproxy:3129" || pc.SOCKS != "socks5://sox:1080" {
		t.Errorf("proxyFromEnv = %+v", pc)
	}
}

func TestCollectLinuxUsesSS(t *testing.T) {
	// With OS pinned to Linux, Collect should route to the Linux backend,
	// which queries ss (not lsof/route/scutil).
	defer hostos.SetForTest(hostos.Linux)()
	var sawSS bool
	stub := func(name string, args ...string) ([]byte, error) {
		if name == "ss" {
			sawSS = true
		}
		if name == "route" || name == "scutil" || name == "nettop" {
			t.Errorf("Linux backend invoked macOS tool %q", name)
		}
		return nil, nil
	}
	_ = Collect(stub)
	if !sawSS {
		t.Error("Linux Collect should query ss")
	}
}

// ssTCPInfoFixture is `ss -tinpH` output: each socket line is followed by an
// indented tcp_info line. It covers IPv6, a socket without users: (another
// user's socket), a socket shared by two processes, and a socket that has not
// moved data yet (no bytes_* fields).
const ssTCPInfoFixture = `ESTAB 0      0      192.168.1.10:22      192.168.1.2:51514  users:(("sshd",pid=1234,fd=4),("sshd",pid=1200,fd=4))
	 cubic wscale:7,7 rto:204 rtt:0.523/0.12 ato:40 mss:1448 pmtu:1500 rcvmss:1072 advmss:1448 cwnd:10 bytes_sent:52341 bytes_acked:52341 bytes_received:8812 segs_out:210 segs_in:300 data_segs_out:200 data_segs_in:100 send 221Mbps lastsnd:4 lastrcv:4 lastack:4 pacing_rate 442Mbps delivery_rate 30.1Mbps delivered:201 app_limited busy:120ms rcv_space:14480 rcv_ssthresh:64088 minrtt:0.2
ESTAB 0      0      [2001:db8::5]:443    [2001:db8::9]:40112 users:(("Web Content",pid=900,fd=12))
	 cubic wscale:7,7 rto:212 rtt:10.2/3 mss:1428 cwnd:10 bytes_sent:1000 bytes_acked:999 bytes_received:4096 segs_out:9 segs_in:8 send 11.2Mbps
ESTAB 0      0      10.0.0.5:5432        10.0.0.9:41000
	 cubic wscale:7,7 rto:204 bytes_acked:100 bytes_received:200
SYN-SENT 0   1      10.0.0.5:39000       93.184.216.34:443   users:(("curl",pid=77,fd=5))
	 cubic rto:1000 mss:524 cwnd:1
`

func TestParseSSTCPInfo(t *testing.T) {
	socks := parseSSTCPInfo(ssTCPInfoFixture)
	if len(socks) != 3 {
		t.Fatalf("sockets = %d, want 3: %+v", len(socks), socks)
	}
	ssh := socks[0]
	if ssh.PID != 1200 || ssh.Command != "sshd" || ssh.BytesOut != 52341 || ssh.BytesIn != 8812 {
		t.Errorf("shared socket = %+v, want lowest pid 1200 with acked/received counters", ssh)
	}
	if ssh.LocalAddr != "192.168.1.10:22" || ssh.RemoteAddr != "192.168.1.2:51514" || ssh.State != "ESTAB" {
		t.Errorf("shared socket addrs = %+v", ssh)
	}
	v6 := socks[1]
	if v6.PID != 900 || v6.Command != "Web Content" || v6.RemoteAddr != "[2001:db8::9]:40112" || v6.BytesIn != 4096 || v6.BytesOut != 999 {
		t.Errorf("ipv6 socket = %+v", v6)
	}
	idle := socks[2]
	if idle.PID != 77 || idle.BytesIn != 0 || idle.BytesOut != 0 {
		t.Errorf("idle socket = %+v", idle)
	}
}

// ssTCPInfoExtFixture is `ss -tinpeH` output, constructed from iproute2's
// documented field order (not captured on a Linux host): after users:, -e
// adds uid:, ino:, sk:<cookie hex>, cgroup: when known, and the shutdown
// marker <->. It covers a cgroup path, an IPv6 socket, a command name
// containing " sk:" and a socket that ss printed without sk:.
const ssTCPInfoExtFixture = `ESTAB 0      0      192.168.1.10:51000   140.82.112.3:443    users:(("git-remote-http",pid=4242,fd=5)) uid:1000 ino:58925 sk:3c cgroup:/user.slice/user-1000.slice/session-2.scope <->
	 cubic wscale:7,7 rto:232 rtt:30.5/4.2 ato:40 mss:1448 pmtu:1500 rcvmss:1448 advmss:1448 cwnd:10 bytes_sent:1200 bytes_acked:1200 bytes_received:98000 segs_out:40 segs_in:80 data_segs_out:5 data_segs_in:75 send 3.8Mbps lastsnd:1200 lastrcv:1100 lastack:1100 pacing_rate 7.6Mbps delivery_rate 2.1Mbps delivered:6 app_limited busy:60ms rcv_space:14480 rcv_ssthresh:64088 minrtt:28.1
ESTAB 0      0      [2001:db8::5]:40112  [2606:4700::1]:443  users:(("curl",pid=70,fd=3)) uid:1000 ino:61002 sk:ffff9a3c41e2b2c0 <->
	 cubic wscale:7,7 rto:212 rtt:10.2/3 mss:1428 cwnd:10 bytes_sent:5 bytes_acked:5 bytes_received:7 segs_out:9 segs_in:8 send 11.2Mbps
ESTAB 0      0      10.0.0.5:52000       10.0.0.9:443        users:(("my sk:abc tool",pid=80,fd=7)) uid:1000 ino:61100 sk:1a2b cgroup:/system.slice/my.service <->
	 cubic rto:204 bytes_acked:10 bytes_received:20
ESTAB 0      0      10.0.0.5:52001       10.0.0.9:443        users:(("old",pid=81,fd=7))
	 cubic rto:204 bytes_acked:1 bytes_received:2
`

func TestParseSSTCPInfoExtended(t *testing.T) {
	socks := parseSSTCPInfo(ssTCPInfoExtFixture)
	if len(socks) != 4 {
		t.Fatalf("sockets = %d, want 4: %+v", len(socks), socks)
	}
	git := socks[0]
	if git.PID != 4242 || git.Command != "git-remote-http" || git.Cookie != "3c" || git.BytesIn != 98000 || git.BytesOut != 1200 ||
		git.LocalAddr != "192.168.1.10:51000" || git.RemoteAddr != "140.82.112.3:443" {
		t.Errorf("git socket = %+v", git)
	}
	if v6 := socks[1]; v6.PID != 70 || v6.Cookie != "ffff9a3c41e2b2c0" || v6.RemoteAddr != "[2606:4700::1]:443" || v6.BytesIn != 7 {
		t.Errorf("ipv6 socket = %+v", v6)
	}
	if odd := socks[2]; odd.Command != "my sk:abc tool" || odd.Cookie != "1a2b" || odd.BytesOut != 10 {
		t.Errorf("command with sk: = %+v, want the real cookie", odd)
	}
	if none := socks[3]; none.Cookie != "" || none.PID != 81 || none.BytesIn != 2 {
		t.Errorf("socket without sk: = %+v", none)
	}
}

func TestCollectSocketBytes(t *testing.T) {
	f := proc.NewFake().OnExact("ss", []string{"-tinpeH"}, proc.Response{Result: proc.Result{Stdout: []byte(ssTCPInfoFixture)}})
	socks, err := CollectSocketBytes(context.Background(), f)
	if err != nil || len(socks) != 3 {
		t.Fatalf("CollectSocketBytes = %d sockets, %v", len(socks), err)
	}
	failing := proc.NewFake().On(proc.MatchPrefix("ss"), proc.Response{Err: os.ErrNotExist})
	if _, err := CollectSocketBytes(context.Background(), failing); err == nil {
		t.Error("expected error when ss fails")
	}
}
