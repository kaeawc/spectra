// Records the x509-verify-names contract cases (#987): Certificate.Verify over a root, an
// intermediate with email and URI name constraints, and a leaf with email and URI SANs. Keys are
// Ed25519 from fixed seeds (deterministic signatures), serials and times are fixed, and the
// leaf's subjectAltName is written by hand so it can hold what crypto/x509 would not emit.
// Run with Go 1.26: go run scripts/record_x509verify_names.go contract/cases/x509-verify-names
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

var (
	notBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter  = time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)
	now       = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func key(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func der(tag byte, body []byte) []byte {
	out := []byte{tag}
	switch n := len(body); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

// A subjectAltName of rfc822Name (e:), dNSName (d:) and URI (u:) entries.
func san(names ...string) pkix.Extension {
	tags := map[string]byte{"e:": 0x81, "d:": 0x82, "u:": 0x86}
	var body []byte
	for _, n := range names {
		body = append(body, der(tags[n[:2]], []byte(n[2:]))...)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: der(0x30, body)}
}

func create(tmpl, parent *x509.Certificate, pub ed25519.PublicKey, priv ed25519.PrivateKey) *x509.Certificate {
	raw, err := x509.CreateCertificate(bytes.NewReader(make([]byte, 1024)), tmpl, parent, pub, priv)
	must(err)
	c, err := x509.ParseCertificate(raw)
	must(err)
	return c
}

func caTemplate(serial int64, cn string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
}

type constraints struct {
	permittedDNS, permittedEmail, excludedEmail, permittedURI, excludedURI []string
}

type tc struct {
	name string
	nc   constraints
	sans []string
}

func main() {
	dir := os.Args[1]
	rootKey, interKey, leafKey := key(1), key(2), key(3)
	rootTmpl := caTemplate(1, "Spectra Verify Root")
	root := create(rootTmpl, rootTmpl, rootKey.Public().(ed25519.PublicKey), rootKey)

	mailbox := []string{"alice@example.test"}
	domain := []string{"example.test"}
	cases := []tc{
		{"email-permitted-mailbox-domain-case", constraints{permittedEmail: mailbox}, []string{"e:alice@EXAMPLE.test"}},
		{"email-permitted-mailbox-local-case", constraints{permittedEmail: mailbox}, []string{"e:Alice@example.test"}},
		{"email-permitted-domain", constraints{permittedEmail: domain}, []string{"e:bob@example.test"}},
		{"email-permitted-domain-subdomain", constraints{permittedEmail: domain}, []string{"e:bob@mail.example.test"}},
		{"email-permitted-dot-domain-apex", constraints{permittedEmail: []string{".example.test"}}, []string{"e:bob@example.test"}},
		{"email-permitted-dot-domain-sub", constraints{permittedEmail: []string{".example.test"}}, []string{"e:bob@mail.example.test"}},
		{"email-permitted-mismatch", constraints{permittedEmail: append([]string{"carol@other.test"}, domain...)}, []string{"e:bob@example.test", "e:eve@other.test"}},
		{"email-excluded-mailbox", constraints{excludedEmail: []string{"mallory@example.test"}}, []string{"e:mallory@Example.Test"}},
		{"email-excluded-domain", constraints{excludedEmail: []string{"blocked.test"}}, []string{"e:ok@example.test", "e:x@sub.blocked.test"}},
		{"email-excluded-quoted-local", constraints{excludedEmail: []string{`"j doe"@example.test`}}, []string{`e:"j doe"@example.test`}},
		{"email-san-unparseable", constraints{permittedEmail: domain}, []string{"e:not-an-email"}},
		{"uri-permitted-host", constraints{permittedURI: domain}, []string{"u:https://www.example.test/path"}},
		{"uri-permitted-host-port-case", constraints{permittedURI: domain}, []string{"u:HTTPS://WWW.Example.TEST:8443/x"}},
		{"uri-permitted-mismatch", constraints{permittedURI: domain}, []string{"u:HTTPS://Other.test/a?b#c"}},
		{"uri-ipv4-host", constraints{permittedURI: domain}, []string{"u:https://192.0.2.1/"}},
		{"uri-ipv6-host-port", constraints{permittedURI: domain}, []string{"u:https://[2001:db8::1]:443/"}},
		{"uri-ipv6-host", constraints{excludedURI: domain}, []string{"u:https://[2001:db8::1]/"}},
		{"uri-no-host", constraints{permittedURI: domain}, []string{"u:urn:example:spectra"}},
		{"uri-host-too-many-colons", constraints{permittedURI: domain}, []string{"u:ftp://a:1:2/"}},
		{"uri-excluded", constraints{excludedURI: []string{".blocked.test"}}, []string{"u:https://blocked.test/", "u:https://a.blocked.test/"}},
		{"mixed-dns-email", constraints{permittedDNS: domain, permittedEmail: domain}, []string{"d:www.example.test", "e:a@other.test"}},
		{"mixed-dns-only-uri-no-host", constraints{permittedDNS: domain}, []string{"d:www.example.test", "u:urn:example:spectra"}},
	}
	for i, c := range cases {
		it := caTemplate(int64(100+i), "Spectra Verify Intermediate")
		it.PermittedDNSDomains = c.nc.permittedDNS
		it.PermittedEmailAddresses = c.nc.permittedEmail
		it.ExcludedEmailAddresses = c.nc.excludedEmail
		it.PermittedURIDomains = c.nc.permittedURI
		it.ExcludedURIDomains = c.nc.excludedURI
		inter := create(it, root, interKey.Public().(ed25519.PublicKey), rootKey)
		lt := &x509.Certificate{
			SerialNumber:    big.NewInt(int64(1000 + i)),
			Subject:         pkix.Name{CommonName: "Spectra Verify Leaf"},
			NotBefore:       notBefore,
			NotAfter:        notAfter,
			KeyUsage:        x509.KeyUsageDigitalSignature,
			ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			ExtraExtensions: []pkix.Extension{san(c.sans...)},
		}
		leaf := create(lt, inter, leafKey.Public().(ed25519.PublicKey), interKey)

		roots, inters := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(root)
		inters.AddCert(inter)
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		stdout, exit := "ok\n", "0\n"
		if err != nil {
			stdout, exit = "error: "+err.Error()+"\n", "1\n"
		}
		in, err := json.MarshalIndent(map[string]any{
			"roots": []string{hex.EncodeToString(root.Raw)},
			"chain": []string{hex.EncodeToString(leaf.Raw), hex.EncodeToString(inter.Raw)},
			"now":   now.Format(time.RFC3339),
		}, "", "  ")
		must(err)
		caseDir := filepath.Join(dir, c.name)
		must(os.MkdirAll(caseDir, 0o755))
		must(os.WriteFile(filepath.Join(caseDir, "case.json"), append(in, '\n'), 0o644))
		must(os.WriteFile(filepath.Join(caseDir, "expected.stdout"), []byte(stdout), 0o644))
		must(os.WriteFile(filepath.Join(caseDir, "expected.exit"), []byte(exit), 0o644))
	}
}
