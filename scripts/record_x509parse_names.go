// Records the x509-parse contract cases for URI SANs and mailbox name constraints (#987)
// (san-uri-*, name-constraints-email-mailbox-*), with the DER assembly and rendering of the removed
// cmd/spectra/contract_x509parse_test.go. Run with Go 1.26 (its default urlstrictcolons=1 for
// http/https): go run scripts/record_x509parse_names.go contract/cases/x509-parse
//
// It minted the inputs (case.json). Since #1153 the expected files record the Rust parser
// (x509-cert), not Go: re-record them from crates/netcore/tests/x509_parse.rs, never from this script.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func ctDER(tag byte, content ...[]byte) []byte {
	var body []byte
	for _, c := range content {
		body = append(body, c...)
	}
	out := []byte{tag}
	n := len(body)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

func ctOID(arcs ...uint64) []byte {
	enc := func(v uint64) []byte {
		out := []byte{byte(v & 0x7f)}
		for v >>= 7; v > 0; v >>= 7 {
			out = append([]byte{byte(v&0x7f) | 0x80}, out...)
		}
		return out
	}
	body := enc(arcs[0]*40 + arcs[1])
	for _, a := range arcs[2:] {
		body = append(body, enc(a)...)
	}
	return ctDER(0x06, body)
}

func ctInt(content ...byte) []byte  { return ctDER(0x02, content) }
func ctBits(content []byte) []byte  { return ctDER(0x03, []byte{0}, content) }
func ctUTC(s string) []byte         { return ctDER(0x17, []byte(s)) }
func ctAlg(oid []byte, params ...[]byte) []byte {
	return ctDER(0x30, append([][]byte{oid}, params...)...)
}
func ctATV(oid []byte, tag byte, value []byte) []byte {
	return ctDER(0x30, oid, ctDER(tag, value))
}
func ctName(rdns ...[]byte) []byte {
	var sets [][]byte
	for _, r := range rdns {
		sets = append(sets, ctDER(0x31, r))
	}
	return ctDER(0x30, sets...)
}

var (
	ctOIDECDSASHA256 = ctOID(1, 2, 840, 10045, 4, 3, 2)
	ctOIDCommonName  = ctOID(2, 5, 4, 3)
)

func ctCN(v string) []byte { return ctName(ctATV(ctOIDCommonName, 0x0c, []byte(v))) }

func ctExt(oid []byte, critical []byte, value []byte) []byte {
	parts := [][]byte{oid}
	if critical != nil {
		parts = append(parts, critical)
	}
	return ctDER(0x30, append(parts, ctDER(0x04, value))...)
}

func ctExtensions(exts ...[]byte) []byte { return ctDER(0xa3, ctDER(0x30, exts...)) }

type ctX509Parts struct {
	Version, Serial, TBSAlg, OuterAlg, Issuer, Validity, Subject, SPKI, Tail, Signature []byte
}

func (p ctX509Parts) der() []byte {
	tbs := ctDER(0x30, p.Version, p.Serial, p.TBSAlg, p.Issuer, p.Validity, p.Subject, p.SPKI, p.Tail)
	body := append(append(append([]byte{}, tbs...), p.OuterAlg...), p.Signature...)
	return ctDER(0x30, body)
}

func ctX509Base(spki []byte) ctX509Parts {
	alg := ctAlg(ctOIDECDSASHA256)
	return ctX509Parts{
		Version:   []byte{0xa0, 0x03, 0x02, 0x01, 0x02},
		Serial:    ctInt(0x01),
		TBSAlg:    alg,
		OuterAlg:  alg,
		Issuer:    ctCN("Spectra Parse Issuer"),
		Validity:  ctDER(0x30, ctUTC("260101000000Z"), ctUTC("270101000000Z")),
		Subject:   ctCN("parse.example.test"),
		SPKI:      spki,
		Signature: ctBits([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
	}
}

func ctX509Describe(c *x509.Certificate) string {
	var b strings.Builder
	line := func(k string, v any) { fmt.Fprintf(&b, "%s: %v\n", k, v) }
	list := func(k string, items []string) { line(k, strings.Join(items, ",")) }
	line("version", c.Version)
	line("serial", c.SerialNumber)
	line("signature_algorithm", c.SignatureAlgorithm)
	line("issuer", c.Issuer)
	line("subject", c.Subject)
	line("not_before", c.NotBefore.Format(time.RFC3339))
	line("not_after", c.NotAfter.Format(time.RFC3339))
	switch pub := c.PublicKey.(type) {
	case nil:
		line("public_key", "none")
	default:
		kt, bits := ctKeyDetail(pub)
		line("public_key", fmt.Sprintf("%s %d", kt, bits))
	}
	line("basic_constraints", fmt.Sprintf("valid=%t ca=%t max_path_len=%d", c.BasicConstraintsValid, c.IsCA, c.MaxPathLen))
	line("key_usage", int(c.KeyUsage))
	var ekus []string
	for _, e := range c.ExtKeyUsage {
		ekus = append(ekus, fmt.Sprint(int(e)))
	}
	list("ext_key_usage", ekus)
	line("unknown_ext_key_usage", len(c.UnknownExtKeyUsage))
	line("subject_key_id", hex.EncodeToString(c.SubjectKeyId))
	line("authority_key_id", hex.EncodeToString(c.AuthorityKeyId))
	list("dns_names", c.DNSNames)
	var ips []string
	for _, ip := range c.IPAddresses {
		ips = append(ips, ip.String())
	}
	list("ip_addresses", ips)
	hasSAN, hasNC := false, false
	for _, e := range c.Extensions {
		switch e.Id.String() {
		case "2.5.29.17":
			hasSAN = true
		case "2.5.29.30":
			hasNC = true
		}
	}
	line("has_san", hasSAN)
	line("has_name_constraints", hasNC)
	line("unhandled_critical", len(c.UnhandledCriticalExtensions) > 0)
	list("permitted_dns", c.PermittedDNSDomains)
	list("excluded_dns", c.ExcludedDNSDomains)
	var pips, eips []string
	for _, n := range c.PermittedIPRanges {
		pips = append(pips, n.String())
	}
	for _, n := range c.ExcludedIPRanges {
		eips = append(eips, n.String())
	}
	list("permitted_ips", pips)
	list("excluded_ips", eips)
	return b.String()
}

func ctKeyDetail(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", len(k) * 8
	}
	return fmt.Sprintf("%T", pub), 0
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func write(dir, name string, content []byte) {
	must(os.MkdirAll(dir, 0o750))
	must(os.WriteFile(filepath.Join(dir, name), content, 0o644))
}

func main() {
	casesDir := os.Args[1]
	raw, err := os.ReadFile(filepath.Join(casesDir, "minimal-v3", "case.json"))
	must(err)
	var in struct{ Der string }
	must(json.Unmarshal(raw, &in))
	der, err := hex.DecodeString(in.Der)
	must(err)
	baseCert, err := x509.ParseCertificate(der)
	must(err)
	ec := baseCert.RawSubjectPublicKeyInfo

	oidSAN, oidNC := ctOID(2, 5, 29, 17), ctOID(2, 5, 29, 30)
	uriSAN := func(uri string) func(p *ctX509Parts) {
		return func(p *ctX509Parts) {
			p.Tail = ctExtensions(ctExt(oidSAN, nil, ctDER(0x30, ctDER(0x86, []byte(uri)))))
		}
	}
	mailboxNC := func(constraint string) func(p *ctX509Parts) {
		return func(p *ctX509Parts) {
			permitted := ctDER(0xa0, ctDER(0x30, ctDER(0x81, []byte(constraint))))
			p.Tail = ctExtensions(ctExt(oidNC, nil, ctDER(0x30, permitted)))
		}
	}
	type tc struct {
		name string
		make func(p *ctX509Parts)
	}
	cases := []tc{
		{"san-uri-ok", uriSAN("https://user:pw@example.test:8443/a%20b?q=%zz#frag")},
		{"san-uri-opaque-no-host", uriSAN("urn:example:spectra")},
		{"san-uri-ipv6-literal-zone", uriSAN("https://[fe80::1%25en0]:443/")},
		{"san-uri-control-char", uriSAN("http://example.test/\t")},
		{"san-uri-missing-scheme", uriSAN("://example.test")},
		{"san-uri-relative-colon", uriSAN("1a:b/c")},
		{"san-uri-path-bad-escape", uriSAN("http://example.test/%zz")},
		{"san-uri-fragment-bad-escape", uriSAN("http://example.test/#%z")},
		{"san-uri-host-ascii-escape", uriSAN("http://ex%41mple.test/")},
		{"san-uri-host-invalid-char", uriSAN("http://exa mple.test/")},
		{"san-uri-host-missing-bracket", uriSAN("http://[::1/")},
		{"san-uri-host-ipv4-literal", uriSAN("http://[192.0.2.1]/")},
		{"san-uri-host-ipv6-invalid", uriSAN("http://[::1::2]/")},
		{"san-uri-host-ipv6-non-ascii", uriSAN("http://[%C3]/")},
		{"san-uri-bad-port", uriSAN("http://example.test:80a/")},
		{"san-uri-http-colons-strict", uriSAN("http://a:1:2/")},
		{"san-uri-other-scheme-colons", uriSAN("mongodb://a:1,b:2/")},
		{"san-uri-bad-userinfo", uriSAN("http://a b@example.test/")},
		{"san-uri-invalid-domain", uriSAN("https://a..example.test/")},
		{"san-uri-host-non-ascii-escape", uriSAN("https://ex%C3%A9.test/")},
		{"name-constraints-email-mailbox-ok", mailboxNC("user.name+tag@example.test")},
		{"name-constraints-email-mailbox-quoted", mailboxNC("\"john \\\"q\\\" doe\"@example.test")},
		{"name-constraints-email-mailbox-quoted-unterminated", mailboxNC("\"john@example.test")},
		{"name-constraints-email-mailbox-escaped-atom", mailboxNC("a\\ b@example.test")},
		{"name-constraints-email-mailbox-leading-dot", mailboxNC(".user@example.test")},
		{"name-constraints-email-mailbox-empty-local", mailboxNC("@example.test")},
		{"name-constraints-email-mailbox-bad-domain", mailboxNC("user@example..test")},
		{"name-constraints-email-mailbox-empty-domain", mailboxNC("user@")},
		{"name-constraints-email-mailbox-two-ats", mailboxNC("a@b@example.test")},
	}
	for _, c := range cases {
		dir := filepath.Join(casesDir, c.name)
		if _, err := os.Stat(dir); err == nil {
			continue
		}
		parts := ctX509Base(ec)
		c.make(&parts)
		der := parts.der()
		cert, err := x509.ParseCertificate(der)
		out, code := "error: "+fmt.Sprint(err)+"\n", 1
		if err == nil {
			out, code = ctX509Describe(cert), 0
		}
		b, err := json.MarshalIndent(map[string]any{"der": hex.EncodeToString(der)}, "", "  ")
		must(err)
		write(dir, "case.json", append(b, '\n'))
		write(dir, "expected.stdout", []byte(out))
		write(dir, "expected.exit", []byte(strconv.Itoa(code)+"\n"))
		fmt.Printf("%-52s %s", c.name, strings.SplitN(out, "\n", 2)[0]+"\n")
	}
}
