package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
)

// The x509-parse cases record what Go's x509.ParseCertificate accepts and rejects (and the
// text of the error), over certificates assembled from DER parts so a case can break exactly one
// of them. The signature is never checked at parse time, so the parts carry placeholder bytes.
// network diagnose cannot record a certificate Go fails to parse (ctNetDiagParse stops the
// test), so the parser's strictness is pinned here. Replayed by crates/host/tests/x509_parse.rs.

// ctDER is one DER element with the minimal length encoding.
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

// ctOID is an OBJECT IDENTIFIER element.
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

func ctBool(v bool) []byte {
	if v {
		return ctDER(0x01, []byte{0xff})
	}
	return ctDER(0x01, []byte{0x00})
}

func ctInt(content ...byte) []byte { return ctDER(0x02, content) }

// ctBits is a BIT STRING with no unused bits.
func ctBits(content []byte) []byte { return ctDER(0x03, []byte{0}, content) }

func ctUTF8(s string) []byte { return ctDER(0x0c, []byte(s)) }

var (
	ctOIDECDSASHA256 = ctOID(1, 2, 840, 10045, 4, 3, 2)
	ctOIDCommonName  = ctOID(2, 5, 4, 3)
)

// ctAlg is an AlgorithmIdentifier SEQUENCE.
func ctAlg(oid []byte, params ...[]byte) []byte {
	return ctDER(0x30, append([][]byte{oid}, params...)...)
}

// ctATV is one attribute of a name: type, string tag and value.
func ctATV(oid []byte, tag byte, value []byte) []byte {
	return ctDER(0x30, oid, ctDER(tag, value))
}

// ctName is a Name with one single-attribute RDN per value.
func ctName(rdns ...[]byte) []byte {
	var sets [][]byte
	for _, r := range rdns {
		sets = append(sets, ctDER(0x31, r))
	}
	return ctDER(0x30, sets...)
}

func ctCN(v string) []byte { return ctName(ctATV(ctOIDCommonName, 0x0c, []byte(v))) }

func ctExt(oid []byte, critical []byte, value []byte) []byte {
	parts := [][]byte{oid}
	if critical != nil {
		parts = append(parts, critical)
	}
	return ctDER(0x30, append(parts, ctDER(0x04, value))...)
}

// ctExtensions is the [3] container of the extensions.
func ctExtensions(exts ...[]byte) []byte { return ctDER(0xa3, ctDER(0x30, exts...)) }

// ctX509Parts are the pieces of a certificate, each a whole DER element.
type ctX509Parts struct {
	Version    []byte
	Serial     []byte
	TBSAlg     []byte
	OuterAlg   []byte
	Issuer     []byte
	Validity   []byte
	Subject    []byte
	SPKI       []byte
	Tail       []byte
	Signature  []byte
	Trailing   []byte
	TBSExtra   []byte // after the tbs sequence's contents, inside it, after Tail
	OuterTag   byte   // the outermost tag when it is not SEQUENCE
	LengthForm string // "", "indefinite", "long0"
}

func (p ctX509Parts) der() []byte {
	tbs := ctDER(0x30, p.Version, p.Serial, p.TBSAlg, p.Issuer, p.Validity, p.Subject, p.SPKI, p.Tail, p.TBSExtra)
	body := append(append(append([]byte{}, tbs...), p.OuterAlg...), p.Signature...)
	switch p.LengthForm {
	case "indefinite":
		return append(append([]byte{0x30, 0x80}, body...), 0, 0)
	case "long0":
		return append([]byte{0x30, 0x82, 0x00, byte(len(body))}, body...)
	}
	tag := byte(0x30)
	if p.OuterTag != 0 {
		tag = p.OuterTag
	}
	return append(ctDER(tag, body), p.Trailing...)
}

func ctUTC(s string) []byte { return ctDER(0x17, []byte(s)) }
func ctGen(s string) []byte { return ctDER(0x18, []byte(s)) }

// ctX509Base is a valid version 3 certificate without extensions around key spki.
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

// ctX509Describe is the accepted certificate's fields as the case records them.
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
	// A DSA key: Go parses it and keeps it, but nothing here can use it.
	return fmt.Sprintf("%T", pub), 0
}

// TestContractX509ParseCases records x509.ParseCertificate over hand-assembled certificates:
// structure, versions, serials, algorithm identifiers, names, the time encodings, public keys
// and every extension the parser reads.
func TestContractX509ParseCases(t *testing.T) {
	ec := ctNetDiagParse(t, "wrongkey").RawSubjectPublicKeyInfo
	rsaSPKI := ctNetDiagParse(t, "issuing").RawSubjectPublicKeyInfo
	point := ec[len(ec)-65:]
	ecSPKI := func(curveOID []byte, pt []byte) []byte {
		return ctDER(0x30, ctAlg(ctOID(1, 2, 840, 10045, 2, 1), curveOID), ctBits(pt))
	}
	p256 := ctOID(1, 2, 840, 10045, 3, 1, 7)
	rsaKeyDER := rsaSPKI[19:] // after the SEQUENCE header and the 15-byte rsaEncryption algorithm: the BIT STRING

	base := func() ctX509Parts { return ctX509Base(ec) }
	ext := func(p *ctX509Parts, exts ...[]byte) { p.Tail = ctExtensions(exts...) }
	dnsSAN := func(names ...string) []byte {
		var gns [][]byte
		for _, n := range names {
			gns = append(gns, ctDER(0x82, []byte(n)))
		}
		return ctDER(0x30, gns...)
	}
	oidSAN, oidBC, oidKU, oidEKU, oidSKID, oidAKID, oidNC := ctOID(2, 5, 29, 17), ctOID(2, 5, 29, 19), ctOID(2, 5, 29, 15), ctOID(2, 5, 29, 37), ctOID(2, 5, 29, 14), ctOID(2, 5, 29, 35), ctOID(2, 5, 29, 30)
	crit := ctBool(true)

	type tc struct {
		name string
		make func(p *ctX509Parts)
	}
	cases := []tc{
		{"minimal-v3", func(p *ctX509Parts) {}},
		{"extensions-all", func(p *ctX509Parts) {
			ext(p,
				ctExt(oidBC, crit, ctDER(0x30, ctBool(true), ctInt(0x02))),
				ctExt(oidKU, crit, ctDER(0x03, []byte{1, 0x86})),
				ctExt(oidEKU, nil, ctDER(0x30, ctOID(1, 3, 6, 1, 5, 5, 7, 3, 1), ctOID(1, 3, 6, 1, 5, 5, 7, 3, 2), ctOID(1, 2, 3, 4))),
				ctExt(oidSAN, nil, ctDER(0x30, ctDER(0x82, []byte("a.example.test")), ctDER(0x87, []byte{192, 0, 2, 1}), ctDER(0x87, make([]byte, 16)), ctDER(0x81, []byte("x@example.test")), ctDER(0x86, []byte("https://example.test/")))),
				ctExt(oidSKID, nil, ctDER(0x04, []byte{1, 2, 3})),
				ctExt(oidAKID, nil, ctDER(0x30, ctDER(0x80, []byte{4, 5, 6}))),
				ctExt(ctOID(1, 3, 6, 1, 5, 5, 7, 1, 1), nil, ctDER(0x30, ctDER(0x30, ctOID(1, 3, 6, 1, 5, 5, 7, 48, 1), ctDER(0x86, []byte("http://ocsp.example.test"))))),
				ctExt(ctOID(2, 5, 29, 31), nil, ctDER(0x30, ctDER(0x30, ctDER(0xa0, ctDER(0xa0, ctDER(0x86, []byte("http://crl.example.test"))))))),
				ctExt(ctOID(2, 5, 29, 32), nil, ctDER(0x30, ctDER(0x30, ctOID(2, 23, 140, 1, 2, 1)))),
			)
		}},
		{"trailing-data", func(p *ctX509Parts) { p.Trailing = []byte{0} }},
		{"outer-not-a-sequence", func(p *ctX509Parts) { p.OuterTag = 0x31 }},
		{"indefinite-length", func(p *ctX509Parts) { p.LengthForm = "indefinite" }},
		{"length-long-form-for-short-value", func(p *ctX509Parts) { p.Serial = []byte{0x02, 0x81, 0x01, 0x01} }},
		{"leading-zero-length", func(p *ctX509Parts) { p.LengthForm = "long0" }},
		{"version-4", func(p *ctX509Parts) { p.Version = []byte{0xa0, 0x03, 0x02, 0x01, 0x03} }},
		{"version-negative", func(p *ctX509Parts) { p.Version = []byte{0xa0, 0x03, 0x02, 0x01, 0xff} }},
		{"version-trailing-bytes", func(p *ctX509Parts) { p.Version = []byte{0xa0, 0x05, 0x02, 0x01, 0x02, 0x05, 0x00} }},
		{"version-not-integer", func(p *ctX509Parts) { p.Version = []byte{0xa0, 0x03, 0x04, 0x01, 0x02} }},
		{"version-1-implicit-ignores-extensions", func(p *ctX509Parts) {
			p.Version = nil
			ext(p, ctExt(oidBC, nil, ctDER(0x30, ctBool(true))))
		}},
		{"version-2-ignores-extensions", func(p *ctX509Parts) {
			p.Version = []byte{0xa0, 0x03, 0x02, 0x01, 0x01}
			ext(p, ctExt(oidBC, nil, ctDER(0x30, ctBool(true))))
		}},
		{"serial-negative", func(p *ctX509Parts) { p.Serial = ctInt(0x80) }},
		{"serial-nonminimal", func(p *ctX509Parts) { p.Serial = ctInt(0x00, 0x01) }},
		{"serial-empty", func(p *ctX509Parts) { p.Serial = ctInt() }},
		{"serial-zero", func(p *ctX509Parts) { p.Serial = ctInt(0x00) }},
		{"serial-large", func(p *ctX509Parts) {
			p.Serial = ctInt(0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
		}},
		{"serial-not-integer", func(p *ctX509Parts) { p.Serial = ctDER(0x04, []byte{1}) }},
		{"algorithm-mismatch", func(p *ctX509Parts) { p.OuterAlg = ctAlg(ctOID(1, 2, 840, 10045, 4, 3, 3)) }},
		{"algorithm-unknown", func(p *ctX509Parts) { p.TBSAlg = ctAlg(ctOID(1, 2, 3, 4)); p.OuterAlg = p.TBSAlg }},
		{"algorithm-ecdsa-null-params", func(p *ctX509Parts) {
			p.TBSAlg = ctAlg(ctOIDECDSASHA256, []byte{0x05, 0x00})
			p.OuterAlg = p.TBSAlg
		}},
		{"algorithm-ed25519-with-params", func(p *ctX509Parts) {
			p.TBSAlg = ctAlg(ctOID(1, 3, 101, 112), []byte{0x05, 0x00})
			p.OuterAlg = p.TBSAlg
		}},
		{"algorithm-md5-rsa", func(p *ctX509Parts) {
			p.TBSAlg = ctAlg(ctOID(1, 2, 840, 113549, 1, 1, 4), []byte{0x05, 0x00})
			p.OuterAlg = p.TBSAlg
		}},
		{"algorithm-oid-malformed", func(p *ctX509Parts) { p.TBSAlg = ctDER(0x30, ctDER(0x06, []byte{0x80, 0x01})); p.OuterAlg = p.TBSAlg }},
		{"algorithm-not-sequence", func(p *ctX509Parts) { p.TBSAlg = ctDER(0x31, ctOIDECDSASHA256) }},
		{"algorithm-params-truncated", func(p *ctX509Parts) {
			p.TBSAlg = ctDER(0x30, ctOIDECDSASHA256, []byte{0x04, 0x05, 0x01})
			p.OuterAlg = p.TBSAlg
		}},
		{"issuer-not-sequence", func(p *ctX509Parts) { p.Issuer = ctDER(0x31) }},
		{"issuer-empty", func(p *ctX509Parts) { p.Issuer = ctDER(0x30) }},
		{"issuer-set-not-set", func(p *ctX509Parts) { p.Issuer = ctDER(0x30, ctDER(0x30)) }},
		{"issuer-attribute-not-sequence", func(p *ctX509Parts) { p.Issuer = ctDER(0x30, ctDER(0x31, ctDER(0x04))) }},
		{"issuer-attribute-type-malformed", func(p *ctX509Parts) {
			p.Issuer = ctDER(0x30, ctDER(0x31, ctDER(0x30, ctDER(0x04, []byte{1}), ctUTF8("x"))))
		}},
		{"issuer-attribute-value-missing", func(p *ctX509Parts) { p.Issuer = ctDER(0x30, ctDER(0x31, ctDER(0x30, ctOIDCommonName))) }},
		{"issuer-universal-string", func(p *ctX509Parts) { p.Issuer = ctName(ctATV(ctOIDCommonName, 0x1c, []byte{0, 0, 0, 'a'})) }},
		{"issuer-visible-string", func(p *ctX509Parts) { p.Issuer = ctName(ctATV(ctOIDCommonName, 0x1a, []byte("abc"))) }},
		{"issuer-printable-at-sign", func(p *ctX509Parts) { p.Issuer = ctName(ctATV(ctOIDCommonName, 0x13, []byte("a@b"))) }},
		{"issuer-printable-star-ampersand", func(p *ctX509Parts) { p.Issuer = ctName(ctATV(ctOIDCommonName, 0x13, []byte("*.a&b"))) }},
		{"issuer-utf8-invalid", func(p *ctX509Parts) { p.Issuer = ctName(ctATV(ctOIDCommonName, 0x0c, []byte{0xff, 0xfe})) }},
		{"issuer-t61-latin1", func(p *ctX509Parts) { p.Issuer = ctName(ctATV(ctOIDCommonName, 0x14, []byte{'c', 'a', 'f', 0xe9})) }},
		{"issuer-bmp", func(p *ctX509Parts) { p.Issuer = ctName(ctATV(ctOIDCommonName, 0x1e, []byte{0, 'h', 0, 'i', 0, 0})) }},
		{"issuer-bmp-odd", func(p *ctX509Parts) { p.Issuer = ctName(ctATV(ctOIDCommonName, 0x1e, []byte{0, 'h', 0})) }},
		{"issuer-bmp-surrogate", func(p *ctX509Parts) { p.Issuer = ctName(ctATV(ctOIDCommonName, 0x1e, []byte{0xd8, 0x00})) }},
		{"issuer-ia5-non-ascii", func(p *ctX509Parts) { p.Issuer = ctName(ctATV(ctOIDCommonName, 0x16, []byte{0xc3, 0xa9})) }},
		{"issuer-numeric-letters", func(p *ctX509Parts) { p.Issuer = ctName(ctATV(ctOIDCommonName, 0x12, []byte("12a"))) }},
		{"issuer-empty-rdn-and-multivalued", func(p *ctX509Parts) {
			p.Issuer = ctDER(0x30, ctDER(0x31), ctDER(0x31, ctATV(ctOIDCommonName, 0x0c, []byte("a")), ctATV(ctOID(2, 5, 4, 10), 0x0c, []byte("b"))), ctDER(0x31, ctATV(ctOID(1, 2, 3, 4), 0x0c, []byte("odd"))))
		}},
		{"validity-not-sequence", func(p *ctX509Parts) { p.Validity = ctDER(0x31) }},
		{"validity-time-wrong-tag", func(p *ctX509Parts) {
			p.Validity = ctDER(0x30, ctDER(0x16, []byte("260101000000Z")), ctUTC("270101000000Z"))
		}},
		{"validity-leftover-ignored", func(p *ctX509Parts) {
			p.Validity = ctDER(0x30, ctUTC("260101000000Z"), ctUTC("270101000000Z"), ctInt(0x01))
		}},
		{"utc-no-seconds", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("2601010000Z"), ctUTC("2701010000Z")) }},
		{"utc-offset-plus-0100", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("260101000000+0100"), ctUTC("270101000000-0530")) }},
		{"utc-offset-zero-spelled", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("260101000000+0000"), ctUTC("270101000000Z")) }},
		{"utc-offset-minutes-60", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("260101000000+0160"), ctUTC("270101000000Z")) }},
		{"utc-offset-24h", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("260101000000+2400"), ctUTC("270101000000Z")) }},
		{"utc-lowercase-z", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("260101000000z"), ctUTC("270101000000Z")) }},
		{"utc-no-zone", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("260101000000"), ctUTC("270101000000Z")) }},
		{"utc-year-49-and-50", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("491231235959Z"), ctUTC("500101000000Z")) }},
		{"utc-year-68-and-69", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("681231235959Z"), ctUTC("690101000000Z")) }},
		{"utc-month-13", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("261301000000Z"), ctUTC("270101000000Z")) }},
		{"utc-feb-30", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("260230000000Z"), ctUTC("270101000000Z")) }},
		{"utc-feb-29-leap", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("280229000000Z"), ctUTC("270101000000Z")) }},
		{"utc-second-60", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("260101000060Z"), ctUTC("270101000000Z")) }},
		{"utc-hour-24", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("260101240000Z"), ctUTC("270101000000Z")) }},
		{"utc-fraction", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("260101000000.5Z"), ctUTC("270101000000Z")) }},
		{"utc-sign-in-field", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctUTC("26-101000000Z"), ctUTC("270101000000Z")) }},
		{"generalized-ok", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctGen("20260101000000Z"), ctGen("99991231235959Z")) }},
		{"generalized-no-seconds", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctGen("202601010000Z"), ctGen("20270101000000Z")) }},
		{"generalized-offset", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctGen("20260101000000+0200"), ctGen("20270101000000Z")) }},
		{"generalized-fraction", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctGen("20260101000000.0Z"), ctGen("20270101000000Z")) }},
		{"generalized-year-0000", func(p *ctX509Parts) { p.Validity = ctDER(0x30, ctGen("00000101000000Z"), ctGen("20270101000000Z")) }},
		{"subject-not-sequence", func(p *ctX509Parts) { p.Subject = ctDER(0x31) }},
		{"spki-not-sequence", func(p *ctX509Parts) { p.SPKI = ctDER(0x31) }},
		{"spki-algorithm-not-sequence", func(p *ctX509Parts) { p.SPKI = ctDER(0x30, ctDER(0x31), ctBits(point)) }},
		{"spki-key-not-bitstring", func(p *ctX509Parts) {
			p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 2, 840, 10045, 2, 1), p256), ctDER(0x04, point))
		}},
		{"spki-key-unused-bits", func(p *ctX509Parts) {
			p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 2, 840, 10045, 2, 1), p256), ctDER(0x03, []byte{3}, point))
		}},
		{"spki-rsa", func(p *ctX509Parts) { p.SPKI = rsaSPKI }},
		{"spki-rsa-no-null", func(p *ctX509Parts) {
			p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 2, 840, 113549, 1, 1, 1)), rsaKeyDER)
		}},
		{"spki-rsa-modulus-zero", func(p *ctX509Parts) {
			p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 2, 840, 113549, 1, 1, 1), []byte{5, 0}), ctBits(ctDER(0x30, ctInt(0x00), ctInt(0x03))))
		}},
		{"spki-rsa-modulus-negative", func(p *ctX509Parts) {
			p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 2, 840, 113549, 1, 1, 1), []byte{5, 0}), ctBits(ctDER(0x30, ctInt(0x80, 0x01), ctInt(0x03))))
		}},
		{"spki-rsa-exponent-zero", func(p *ctX509Parts) {
			p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 2, 840, 113549, 1, 1, 1), []byte{5, 0}), ctBits(ctDER(0x30, ctInt(0x00, 0x80), ctInt(0x00))))
		}},
		{"spki-rsa-not-sequence", func(p *ctX509Parts) {
			p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 2, 840, 113549, 1, 1, 1), []byte{5, 0}), ctBits(ctInt(0x01)))
		}},
		{"spki-ecdsa-p256", func(p *ctX509Parts) {}},
		{"spki-ecdsa-off-curve", func(p *ctX509Parts) {
			bad := append([]byte{}, point...)
			bad[len(bad)-1] ^= 1
			p.SPKI = ecSPKI(p256, bad)
		}},
		{"spki-ecdsa-compressed", func(p *ctX509Parts) { p.SPKI = ecSPKI(p256, append([]byte{2}, point[1:33]...)) }},
		{"spki-ecdsa-short", func(p *ctX509Parts) { p.SPKI = ecSPKI(p256, point[:40]) }},
		{"spki-ecdsa-coordinate-over-prime", func(p *ctX509Parts) {
			// P-384, whose error text does not depend on Go's assembly P-256.
			big := append([]byte{4}, make([]byte, 96)...)
			for i := 1; i < 97; i++ {
				big[i] = 0xff
			}
			p.SPKI = ecSPKI(ctOID(1, 3, 132, 0, 34), big)
		}},
		{"spki-ecdsa-unsupported-curve", func(p *ctX509Parts) { p.SPKI = ecSPKI(ctOID(1, 3, 132, 0, 10), point) }},
		{"spki-ecdsa-no-curve", func(p *ctX509Parts) { p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 2, 840, 10045, 2, 1)), ctBits(point)) }},
		{"spki-ed25519", func(p *ctX509Parts) { p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 3, 101, 112)), ctBits(make([]byte, 32))) }},
		{"spki-ed25519-short", func(p *ctX509Parts) { p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 3, 101, 112)), ctBits(make([]byte, 31))) }},
		{"spki-ed25519-params", func(p *ctX509Parts) {
			p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 3, 101, 112), []byte{5, 0}), ctBits(make([]byte, 32)))
		}},
		{"spki-x25519", func(p *ctX509Parts) { p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 3, 101, 110)), ctBits(make([]byte, 32))) }},
		{"spki-dsa", func(p *ctX509Parts) {
			p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 2, 840, 10040, 4, 1), ctDER(0x30, ctInt(0x07), ctInt(0x03), ctInt(0x02))), ctBits(ctInt(0x05)))
		}},
		{"spki-dsa-zero-parameter", func(p *ctX509Parts) {
			p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 2, 840, 10040, 4, 1), ctDER(0x30, ctInt(0x07), ctInt(0x03), ctInt(0x00))), ctBits(ctInt(0x05)))
		}},
		{"spki-unknown-algorithm", func(p *ctX509Parts) { p.SPKI = ctDER(0x30, ctAlg(ctOID(1, 2, 3, 4, 5)), ctBits([]byte{1})) }},
		{"unique-ids-v3", func(p *ctX509Parts) {
			p.Tail = append(append(ctDER(0x81, []byte{0, 1}), ctDER(0x82, []byte{0, 2})...), ctExtensions(ctExt(oidBC, nil, ctDER(0x30, ctBool(true))))...)
		}},
		{"unique-id-malformed", func(p *ctX509Parts) { p.Tail = []byte{0x81, 0x05, 0x00} }},
		{"extensions-empty", func(p *ctX509Parts) { ext(p) }},
		{"extensions-not-sequence", func(p *ctX509Parts) { p.Tail = ctDER(0xa3, ctDER(0x31)) }},
		{"extensions-truncated-entry", func(p *ctX509Parts) { p.Tail = ctDER(0xa3, ctDER(0x30, []byte{0x30, 0x09, 0x06})) }},
		{"extension-duplicate", func(p *ctX509Parts) {
			ext(p, ctExt(oidBC, nil, ctDER(0x30)), ctExt(oidBC, nil, ctDER(0x30)))
		}},
		{"extension-oid-malformed", func(p *ctX509Parts) { ext(p, ctDER(0x30, ctDER(0x04, []byte{1}), ctDER(0x04))) }},
		{"extension-critical-not-der", func(p *ctX509Parts) { ext(p, ctExt(oidBC, ctDER(0x01, []byte{0x01}), ctDER(0x30))) }},
		{"extension-value-not-octets", func(p *ctX509Parts) { ext(p, ctDER(0x30, oidBC, ctInt(0x01))) }},
		{"extension-unknown-critical", func(p *ctX509Parts) { ext(p, ctExt(ctOID(1, 2, 3, 4), crit, ctDER(0x05))) }},
		{"extension-unknown-noncritical", func(p *ctX509Parts) { ext(p, ctExt(ctOID(1, 2, 3, 4), nil, ctDER(0x05))) }},
		{"extension-id-ce-unknown-critical", func(p *ctX509Parts) { ext(p, ctExt(ctOID(2, 5, 29, 99), crit, ctDER(0x05))) }},
		{"basic-constraints-ca-no-pathlen", func(p *ctX509Parts) { ext(p, ctExt(oidBC, crit, ctDER(0x30, ctBool(true)))) }},
		{"basic-constraints-empty", func(p *ctX509Parts) { ext(p, ctExt(oidBC, nil, ctDER(0x30))) }},
		{"basic-constraints-pathlen-zero", func(p *ctX509Parts) { ext(p, ctExt(oidBC, nil, ctDER(0x30, ctBool(true), ctInt(0x00)))) }},
		{"basic-constraints-pathlen-negative", func(p *ctX509Parts) { ext(p, ctExt(oidBC, nil, ctDER(0x30, ctBool(true), ctInt(0xff)))) }},
		{"basic-constraints-bool-not-der", func(p *ctX509Parts) { ext(p, ctExt(oidBC, nil, ctDER(0x30, ctDER(0x01, []byte{0x01})))) }},
		{"basic-constraints-not-sequence", func(p *ctX509Parts) { ext(p, ctExt(oidBC, nil, ctBool(true))) }},
		{"key-usage-empty", func(p *ctX509Parts) { ext(p, ctExt(oidKU, nil, ctDER(0x03))) }},
		{"key-usage-short-bits", func(p *ctX509Parts) { ext(p, ctExt(oidKU, nil, ctDER(0x03, []byte{7, 0x80}))) }},
		{"key-usage-padding-set", func(p *ctX509Parts) { ext(p, ctExt(oidKU, nil, ctDER(0x03, []byte{1, 0x01}))) }},
		{"key-usage-nine-bits", func(p *ctX509Parts) { ext(p, ctExt(oidKU, nil, ctDER(0x03, []byte{7, 0xff, 0x80}))) }},
		{"eku-not-sequence", func(p *ctX509Parts) { ext(p, ctExt(oidEKU, nil, ctOID(1, 3, 6, 1, 5, 5, 7, 3, 1))) }},
		{"eku-element-not-oid", func(p *ctX509Parts) { ext(p, ctExt(oidEKU, nil, ctDER(0x30, ctInt(0x01)))) }},
		{"eku-any-and-unknown", func(p *ctX509Parts) {
			ext(p, ctExt(oidEKU, nil, ctDER(0x30, ctOID(2, 5, 29, 37, 0), ctOID(1, 3, 6, 1, 4, 1, 311, 10, 3, 3), ctOID(9, 9))))
		}},
		{"san-dns-non-ascii", func(p *ctX509Parts) { ext(p, ctExt(oidSAN, nil, ctDER(0x30, ctDER(0x82, []byte{0xc3, 0xa9})))) }},
		{"san-email-non-ascii", func(p *ctX509Parts) { ext(p, ctExt(oidSAN, nil, ctDER(0x30, ctDER(0x81, []byte{0xc3, 0xa9})))) }},
		{"san-uri-non-ascii", func(p *ctX509Parts) { ext(p, ctExt(oidSAN, nil, ctDER(0x30, ctDER(0x86, []byte{0xc3, 0xa9})))) }},
		{"san-ip-length-5", func(p *ctX509Parts) { ext(p, ctExt(oidSAN, nil, ctDER(0x30, ctDER(0x87, []byte{1, 2, 3, 4, 5})))) }},
		{"san-element-truncated", func(p *ctX509Parts) { ext(p, ctExt(oidSAN, nil, ctDER(0x30, []byte{0x82, 0x05, 0x61}))) }},
		{"san-not-sequence", func(p *ctX509Parts) { ext(p, ctExt(oidSAN, nil, ctDER(0x04))) }},
		{"san-empty-critical", func(p *ctX509Parts) { ext(p, ctExt(oidSAN, crit, ctDER(0x30))) }},
		{"san-empty-noncritical", func(p *ctX509Parts) { ext(p, ctExt(oidSAN, nil, ctDER(0x30))) }},
		{"san-only-other-names-critical", func(p *ctX509Parts) { ext(p, ctExt(oidSAN, crit, ctDER(0x30, ctDER(0x88, []byte{1})))) }},
		{"san-dns-trailing-dot", func(p *ctX509Parts) { ext(p, ctExt(oidSAN, nil, dnsSAN("a.example.test."))) }},
		{"skid-critical", func(p *ctX509Parts) { ext(p, ctExt(oidSKID, crit, ctDER(0x04, []byte{1}))) }},
		{"skid-not-octets", func(p *ctX509Parts) { ext(p, ctExt(oidSKID, nil, ctInt(0x01))) }},
		{"akid-critical", func(p *ctX509Parts) { ext(p, ctExt(oidAKID, crit, ctDER(0x30, ctDER(0x80, []byte{1})))) }},
		{"akid-without-key-id", func(p *ctX509Parts) { ext(p, ctExt(oidAKID, nil, ctDER(0x30, ctDER(0x82, []byte{1})))) }},
		{"akid-not-sequence", func(p *ctX509Parts) { ext(p, ctExt(oidAKID, nil, ctDER(0x04))) }},
		{"aia-critical", func(p *ctX509Parts) { ext(p, ctExt(ctOID(1, 3, 6, 1, 5, 5, 7, 1, 1), crit, ctDER(0x30))) }},
		{"aia-bad-entry", func(p *ctX509Parts) { ext(p, ctExt(ctOID(1, 3, 6, 1, 5, 5, 7, 1, 1), nil, ctDER(0x30, ctInt(0x01)))) }},
		{"crl-distribution-bad", func(p *ctX509Parts) { ext(p, ctExt(ctOID(2, 5, 29, 31), nil, ctDER(0x30, ctInt(0x01)))) }},
		{"policies-duplicate", func(p *ctX509Parts) {
			ext(p, ctExt(ctOID(2, 5, 29, 32), nil, ctDER(0x30, ctDER(0x30, ctOID(2, 23, 140, 1, 2, 1)), ctDER(0x30, ctOID(2, 23, 140, 1, 2, 1)))))
		}},
		{"policies-not-sequence-entry", func(p *ctX509Parts) { ext(p, ctExt(ctOID(2, 5, 29, 32), nil, ctDER(0x30, ctInt(0x01)))) }},
		{"policy-mappings-bad", func(p *ctX509Parts) { ext(p, ctExt(ctOID(2, 5, 29, 33), nil, ctDER(0x30, ctDER(0x30, ctOID(1, 2))))) }},
		{"policy-constraints-ok", func(p *ctX509Parts) { ext(p, ctExt(ctOID(2, 5, 29, 36), nil, ctDER(0x30, ctDER(0x80, []byte{0x01})))) }},
		{"policy-constraints-bad", func(p *ctX509Parts) {
			ext(p, ctExt(ctOID(2, 5, 29, 36), nil, ctDER(0x30, ctDER(0x80, []byte{0x00, 0x01}))))
		}},
		{"inhibit-any-policy-bad", func(p *ctX509Parts) { ext(p, ctExt(ctOID(2, 5, 29, 54), nil, ctDER(0x04))) }},
		{"name-constraints-ok", func(p *ctX509Parts) {
			permitted := ctDER(0xa0, ctDER(0x30, ctDER(0x82, []byte("example.test"))), ctDER(0x30, ctDER(0x87, []byte{10, 0, 0, 0, 255, 0, 0, 0})))
			excluded := ctDER(0xa1, ctDER(0x30, ctDER(0x82, []byte(".blocked.example.test"))), ctDER(0x30, ctDER(0x81, []byte("mail.example.test"))), ctDER(0x30, ctDER(0x86, []byte("uri.example.test"))))
			ext(p, ctExt(oidNC, crit, ctDER(0x30, permitted, excluded)))
		}},
		{"name-constraints-empty", func(p *ctX509Parts) { ext(p, ctExt(oidNC, nil, ctDER(0x30))) }},
		{"name-constraints-trailing", func(p *ctX509Parts) {
			ext(p, ctExt(oidNC, nil, ctDER(0x30, ctDER(0xa0, ctDER(0x30, ctDER(0x82, []byte("a")))), ctInt(0x01))))
		}},
		{"name-constraints-bad-subtree", func(p *ctX509Parts) { ext(p, ctExt(oidNC, nil, ctDER(0x30, ctDER(0xa0, ctInt(0x01))))) }},
		{"name-constraints-ip-length", func(p *ctX509Parts) {
			ext(p, ctExt(oidNC, nil, ctDER(0x30, ctDER(0xa0, ctDER(0x30, ctDER(0x87, []byte{10, 0, 0, 0, 255}))))))
		}},
		{"name-constraints-ip-mask", func(p *ctX509Parts) {
			ext(p, ctExt(oidNC, nil, ctDER(0x30, ctDER(0xa0, ctDER(0x30, ctDER(0x87, []byte{10, 0, 0, 0, 255, 0, 255, 0}))))))
		}},
		{"name-constraints-dns-non-ascii", func(p *ctX509Parts) {
			ext(p, ctExt(oidNC, nil, ctDER(0x30, ctDER(0xa0, ctDER(0x30, ctDER(0x82, []byte{0xc3, 0xa9}))))))
		}},
		{"name-constraints-dns-trailing-dot", func(p *ctX509Parts) {
			ext(p, ctExt(oidNC, nil, ctDER(0x30, ctDER(0xa0, ctDER(0x30, ctDER(0x82, []byte("a.test.")))))))
		}},
		{"name-constraints-uri-ip", func(p *ctX509Parts) {
			ext(p, ctExt(oidNC, nil, ctDER(0x30, ctDER(0xa0, ctDER(0x30, ctDER(0x86, []byte("192.0.2.1")))))))
		}},
		{"name-constraints-directory-critical", func(p *ctX509Parts) {
			ext(p, ctExt(oidNC, crit, ctDER(0x30, ctDER(0xa0, ctDER(0x30, ctDER(0xa4, ctDER(0x30)))))))
		}},
		{"name-constraints-directory-noncritical", func(p *ctX509Parts) {
			ext(p, ctExt(oidNC, nil, ctDER(0x30, ctDER(0xa0, ctDER(0x30, ctDER(0xa4, ctDER(0x30)))))))
		}},
	}
	for _, c := range cases {
		parts := base()
		c.make(&parts)
		der := parts.der()
		cert, err := x509.ParseCertificate(der)
		out, code := "error: "+fmt.Sprint(err)+"\n", 1
		if err == nil {
			out, code = ctX509Describe(cert), 0
		}
		k := contracttest.New(t, "x509-parse", c.name)
		k.Input(t, map[string]any{"der": hex.EncodeToString(der)})
		k.Expect(t, []byte(out), code)
	}
}
