// Records the x509-verify-policies contract cases (#987): Certificate.Verify for server auth
// with no requested policies over chains whose certificates carry certificatePolicies,
// policyMappings, policyConstraints and inhibitAnyPolicy, so policiesValid decides the verdict.
// Keys are Ed25519 from fixed seeds (deterministic signatures), serials and times are fixed, and
// the extensions crypto/x509 does not emit are written by hand.
// Run with Go 1.26: go run scripts/record_x509verify_policies.go contract/cases/x509-verify-policies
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

// Policy names: any is anyPolicy, the rest are arcs under a private enterprise number.
var policyArcs = map[string][]uint64{
	"any": {2, 5, 29, 32, 0},
	"A":   {1, 3, 6, 1, 4, 1, 55555, 1, 1},
	"B":   {1, 3, 6, 1, 4, 1, 55555, 1, 2},
	"C":   {1, 3, 6, 1, 4, 1, 55555, 1, 3},
}

func policyOID(name string) x509.OID {
	oid, err := x509.OIDFromInts(policyArcs[name])
	must(err)
	return oid
}

func oidDER(name string) []byte {
	ints := make([]int, len(policyArcs[name]))
	for i, a := range policyArcs[name] {
		ints[i] = int(a)
	}
	b, err := asn1.Marshal(asn1.ObjectIdentifier(ints))
	must(err)
	return b
}

func smallInt(tag byte, v int) []byte { return der(tag, []byte{byte(v)}) }

// absent marks a constraint that is not written.
const absent = -1

// One certificate's policy extensions.
type spec struct {
	policies []string
	mappings [][2]string // issuerDomainPolicy, subjectDomainPolicy
	// requireExplicitPolicy, inhibitPolicyMapping, inhibitAnyPolicy; absent or 0..127.
	rep, ipm, iap int
	// The CA certificate is self-issued: the subject of its issuer, and its own key.
	selfIssued bool
	eku        []x509.ExtKeyUsage
}

func none() spec { return spec{rep: absent, ipm: absent, iap: absent} }

func (s spec) extensions() []pkix.Extension {
	var out []pkix.Extension
	if len(s.mappings) > 0 {
		var body []byte
		for _, m := range s.mappings {
			body = append(body, der(0x30, append(oidDER(m[0]), oidDER(m[1])...))...)
		}
		out = append(out, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 33}, Value: der(0x30, body)})
	}
	if s.rep != absent || s.ipm != absent {
		var body []byte
		if s.rep != absent {
			body = append(body, smallInt(0x80, s.rep)...)
		}
		if s.ipm != absent {
			body = append(body, smallInt(0x81, s.ipm)...)
		}
		out = append(out, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 36}, Value: der(0x30, body)})
	}
	if s.iap != absent {
		out = append(out, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 54}, Value: smallInt(0x02, s.iap)})
	}
	return out
}

func (s spec) template(serial int64, cn string, ca bool) *x509.Certificate {
	t := &x509.Certificate{
		SerialNumber:    big.NewInt(serial),
		Subject:         pkix.Name{CommonName: cn},
		NotBefore:       notBefore,
		NotAfter:        notAfter,
		ExtraExtensions: s.extensions(),
		ExtKeyUsage:     s.eku,
	}
	for _, p := range s.policies {
		t.Policies = append(t.Policies, policyOID(p))
	}
	if ca {
		t.IsCA, t.BasicConstraintsValid, t.KeyUsage = true, true, x509.KeyUsageCertSign
	} else {
		t.KeyUsage = x509.KeyUsageDigitalSignature
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	return t
}

func create(tmpl, parent *x509.Certificate, pub ed25519.PublicKey, priv ed25519.PrivateKey) *x509.Certificate {
	raw, err := x509.CreateCertificate(bytes.NewReader(make([]byte, 1024)), tmpl, parent, pub, priv)
	must(err)
	c, err := x509.ParseCertificate(raw)
	must(err)
	return c
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// A recorded case: the trusted roots and the presented chain, leaf first.
type tc struct {
	name  string
	roots []*x509.Certificate
	chain []*x509.Certificate
}

// linear builds root -> intermediates -> leaf from specs (root first, leaf last); serials
// start at base. The root's own extensions are never processed (it is the trust anchor).
func linear(name string, base int64, specs ...spec) tc {
	rootKey := key(1)
	rootTmpl := specs[0].template(base, "Spectra Policy Root", true)
	root := create(rootTmpl, rootTmpl, pub(rootKey), rootKey)
	parent, parentKey, parentCN := root, rootKey, "Spectra Policy Root"
	var inters []*x509.Certificate
	for i, s := range specs[1 : len(specs)-1] {
		k, cn := key(byte(2+i)), "Spectra Policy Intermediate "+string(rune('1'+i))
		if s.selfIssued {
			cn = parentCN
		}
		c := create(s.template(base+int64(1+i), cn, true), parent, pub(k), parentKey)
		inters = append([]*x509.Certificate{c}, inters...)
		parent, parentKey, parentCN = c, k, cn
	}
	leafKey := key(9)
	leaf := create(specs[len(specs)-1].template(base+99, "Spectra Policy Leaf", false), parent, pub(leafKey), parentKey)
	return tc{name, []*x509.Certificate{root}, append([]*x509.Certificate{leaf}, inters...)}
}

// twoPaths builds a leaf under one intermediate key certified twice, by two roots, with the
// specs a and b, so Verify builds two candidate chains.
func twoPaths(name string, base int64, a, b spec) tc {
	rootKeys := []ed25519.PrivateKey{key(1), key(5)}
	interKey, leafKey := key(2), key(9)
	var roots, inters []*x509.Certificate
	for i, s := range []spec{a, b} {
		rt := none().template(base+int64(i), "Spectra Policy Root "+string(rune('1'+i)), true)
		root := create(rt, rt, pub(rootKeys[i]), rootKeys[i])
		roots = append(roots, root)
		inters = append(inters, create(s.template(base+10+int64(i), "Spectra Policy Intermediate", true), root, pub(interKey), rootKeys[i]))
	}
	leaf := create(none().template(base+99, "Spectra Policy Leaf", false), inters[0], pub(leafKey), interKey)
	return tc{name, roots, append([]*x509.Certificate{leaf}, inters...)}
}

func with(f func(*spec)) spec {
	s := none()
	f(&s)
	return s
}

func pol(p ...string) spec { return with(func(s *spec) { s.policies = p }) }

func main() {
	dir := os.Args[1]
	n := none()
	cases := []tc{
		linear("no-policies", 100, n, n, n),
		linear("root-require-explicit-zero-ignored", 200, with(func(s *spec) { s.rep = 0 }), n, n),
		linear("inter-require-explicit-zero-no-policies", 300, n, with(func(s *spec) { s.rep = 0 }), n),
		linear("inter-require-explicit-zero-matching", 400, n, with(func(s *spec) { s.rep, s.policies = 0, []string{"A"} }), pol("A")),
		linear("inter-require-explicit-zero-leaf-none", 500, n, with(func(s *spec) { s.rep, s.policies = 0, []string{"A"} }), n),
		linear("inter-require-explicit-zero-mismatch", 600, n, with(func(s *spec) { s.rep, s.policies = 0, []string{"A"} }), pol("B")),
		linear("inter-require-explicit-zero-any", 700, n, with(func(s *spec) { s.rep, s.policies = 0, []string{"any"} }), pol("B")),
		linear("policies-mismatch-not-required", 800, n, pol("A"), pol("B")),
		linear("require-explicit-skip-2", 900, n, with(func(s *spec) { s.rep = 2 }), n, n),
		linear("require-explicit-skip-3", 1000, n, with(func(s *spec) { s.rep = 3 }), n, n),
		linear("require-explicit-skip-2-self-issued", 1100, n, with(func(s *spec) { s.rep = 2 }), with(func(s *spec) { s.selfIssued = true }), n),
		linear("leaf-require-explicit-zero", 1200, n, n, with(func(s *spec) { s.rep = 0 })),
		linear("leaf-require-explicit-zero-matching", 1300, n, pol("A"), with(func(s *spec) { s.rep, s.policies = 0, []string{"A"} })),
		linear("mapping-valid", 1400, n, with(func(s *spec) { s.rep, s.policies, s.mappings = 0, []string{"A"}, [][2]string{{"A", "B"}} }), pol("B")),
		linear("mapping-own-inhibit-zero-applies", 1500, n, with(func(s *spec) {
			s.rep, s.ipm, s.policies, s.mappings = 0, 0, []string{"A"}, [][2]string{{"A", "B"}}
		}), pol("B")),
		linear("mapping-inhibited", 1600, n, with(func(s *spec) { s.rep, s.ipm, s.policies = 0, 0, []string{"A"} }),
			with(func(s *spec) { s.policies, s.mappings = []string{"A"}, [][2]string{{"A", "B"}} }), pol("B")),
		linear("mapping-allowed-two-inters", 1700, n, with(func(s *spec) { s.rep, s.policies = 0, []string{"A"} }),
			with(func(s *spec) { s.policies, s.mappings = []string{"A"}, [][2]string{{"A", "B"}} }), pol("B")),
		linear("mapping-from-any", 1800, n, with(func(s *spec) { s.policies, s.mappings = []string{"A"}, [][2]string{{"any", "B"}} }), n),
		linear("mapping-to-any", 1900, n, with(func(s *spec) { s.policies, s.mappings = []string{"A"}, [][2]string{{"A", "any"}} }), n),
		linear("mapping-from-any-inhibited", 2000, n, with(func(s *spec) { s.ipm, s.policies = 0, []string{"A"} }),
			with(func(s *spec) { s.policies, s.mappings = []string{"A"}, [][2]string{{"any", "B"}} }), n),
		linear("mapping-on-leaf-ignored", 2100, n, pol("A"), with(func(s *spec) { s.policies, s.mappings = []string{"A"}, [][2]string{{"any", "B"}} })),
		linear("inhibit-any-zero-inter-any", 2200, n, with(func(s *spec) { s.rep, s.iap, s.policies = 0, 0, []string{"any"} }), pol("any"), pol("B")),
		linear("inhibit-any-zero-self-issued-any", 2300, n, with(func(s *spec) { s.rep, s.iap, s.policies = 0, 0, []string{"any"} }),
			with(func(s *spec) { s.selfIssued, s.policies = true, []string{"any"} }), pol("B")),
		linear("inhibit-any-zero-leaf-any", 2400, n, with(func(s *spec) { s.rep, s.iap, s.policies = 0, 0, []string{"any"} }), pol("any")),
		linear("inhibit-any-one-leaf-any", 2500, n, with(func(s *spec) { s.rep, s.iap, s.policies = 0, 1, []string{"any"} }), pol("any")),
		twoPaths("two-paths-one-fails", 2600, with(func(s *spec) { s.rep = 0 }), n),
		twoPaths("two-paths-both-fail", 2700, with(func(s *spec) { s.rep = 0 }), with(func(s *spec) { s.rep = 0 })),
		twoPaths("two-paths-policy-and-key-usage", 2800, with(func(s *spec) { s.rep = 0 }),
			with(func(s *spec) { s.eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })),
	}
	for _, c := range cases {
		roots, inters := x509.NewCertPool(), x509.NewCertPool()
		var rootHex, chainHex []string
		for _, r := range c.roots {
			roots.AddCert(r)
			rootHex = append(rootHex, hex.EncodeToString(r.Raw))
		}
		for i, ch := range c.chain {
			if i > 0 {
				inters.AddCert(ch)
			}
			chainHex = append(chainHex, hex.EncodeToString(ch.Raw))
		}
		_, err := c.chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		stdout, exit := "ok\n", "0\n"
		if err != nil {
			stdout, exit = "error: "+err.Error()+"\n", "1\n"
		}
		in, err := json.MarshalIndent(map[string]any{"roots": rootHex, "chain": chainHex, "now": now.Format(time.RFC3339)}, "", "  ")
		must(err)
		caseDir := filepath.Join(dir, c.name)
		must(os.MkdirAll(caseDir, 0o755))
		must(os.WriteFile(filepath.Join(caseDir, "case.json"), append(in, '\n'), 0o644))
		must(os.WriteFile(filepath.Join(caseDir, "expected.stdout"), []byte(stdout), 0o644))
		must(os.WriteFile(filepath.Join(caseDir, "expected.exit"), []byte(exit), 0o644))
	}
}
