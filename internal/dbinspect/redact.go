package dbinspect

import (
	"net/url"
	"strings"
)

const redacted = "[redacted]"

// RedactDSN masks the password in a database URL or key/value DSN so the
// string is safe to log or return in reports. Unparseable input is fully
// redacted rather than passed through.
func RedactDSN(dsn string) string {
	if dsn == "" {
		return ""
	}
	if out, ok := redactMySQLDSN(dsn); ok {
		return out
	}
	if hasURLScheme(dsn) {
		return redactURLDSN(dsn)
	}
	if strings.Contains(dsn, "=") {
		return redactKeywordDSN(dsn)
	}
	return redacted
}

// hasURLScheme reports whether s starts with a URL scheme and "://". A keyword
// DSN that merely contains "://" in a value (application_name=svc://x) does
// not, so it takes the keyword path instead of being read as a path-only URL.
func hasURLScheme(s string) bool {
	scheme, _, ok := strings.Cut(s, "://")
	if !ok || scheme == "" {
		return false
	}
	for i, r := range scheme {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && (r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.'):
		default:
			return false
		}
	}
	return true
}

// redactMySQLDSN masks the password of go-sql-driver's native DSN,
// "user:password@tcp(host:3306)/db?params", which has no URL scheme. It reports
// false when dsn is not that form or carries no password. The split follows
// the driver's ParseDSN: the last "/" ends the address, the last "@" before it
// ends the credentials, and the first ":" in them starts the password, so a
// password may itself hold "@", ":" or "/". Without a "/" the driver rejects
// the DSN as missing the slash, but the error still names it, so the last "@"
// of the whole text ends the credentials. Everything else is kept as written.
// The driver has no password query parameter (an unknown one becomes a session
// variable), so the params are left alone.
//
// Two shapes share this punctuation and are left to their own redactors unless
// the text names a driver network ("@tcp(" or "@unix("), which neither a URL
// nor a libpq DSN has: "postgres://u@db/x" and "host=db user=a@b dbname=a/b".
// A native DSN that parses as a URL ("app://s3cret@tcp(db)/o", password
// "//s3cret") is then read as native; a keyword-looking one ("a=b:pw@tcp(db)/o",
// user "a=b") has its keyword secrets masked first.
func redactMySQLDSN(dsn string) (string, bool) {
	native := strings.Contains(dsn, "@tcp(") || strings.Contains(dsn, "@unix(")
	keyword := opensWithKeyword(dsn)
	if !native && (keyword || hasURLScheme(dsn)) {
		return "", false
	}
	if keyword {
		dsn = redactKeywordDSN(dsn)
	}
	head := dsn
	if slash := strings.LastIndexByte(dsn, '/'); slash == 0 {
		return "", false
	} else if slash > 0 {
		head = dsn[:slash]
	}
	at := strings.LastIndexByte(head, '@')
	if at < 0 {
		return "", false
	}
	colon := strings.IndexByte(head[:at], ':')
	if colon < 0 {
		return "", false
	}
	return dsn[:colon+1] + redacted + dsn[at:], true
}

// opensWithKeyword reports whether dsn starts with "key=" where key is a libpq
// keyword (letters, digits and underscores). A native MySQL DSN cannot: its
// first "=" comes after the ":" or "@" of the credentials or the "/" of the
// database, except for a user name that itself contains "=".
func opensWithKeyword(dsn string) bool {
	key, _, ok := strings.Cut(strings.TrimLeftFunc(dsn, isKeywordSpace), "=")
	key = strings.TrimRightFunc(key, isKeywordSpace)
	if !ok || key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func redactURLDSN(dsn string) string {
	// The query is cut off before parsing and never handed to url.Parse: the
	// MongoDB driver has no fragment handling, so a "#" in it belongs to a value
	// or key, and url.Parse would split it off and print it back unmasked.
	head, query, hasQuery := strings.Cut(dsn, "?")
	u, err := url.Parse(head)
	if err != nil {
		return redacted
	}
	if u.User != nil {
		if _, hasPassword := u.User.Password(); hasPassword {
			u.User = url.UserPassword(u.User.Username(), redacted)
		}
	}
	// url.UserPassword escapes the placeholder's brackets; undo that so the
	// output reads as [redacted] rather than %5Bredacted%5D.
	out := strings.Replace(u.String(), url.QueryEscape(redacted), redacted, 1)
	if !hasQuery {
		return out
	}
	// url.Parse rejects control characters anywhere in the string.
	if strings.IndexFunc(query, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return redacted
	}
	q, ok := redactQuery(query)
	if !ok {
		return redacted
	}
	return out + "?" + q
}

// secretKeywords are the libpq keywords whose values are masked.
var secretKeywords = []string{"password", "sslpassword"}

// secretQueryKeys are the URL query parameters whose values are masked: the
// libpq URI form's password and sslpassword (Connector/J and redis-py style
// URLs spell the first the same way), plus the two spellings the MongoDB
// driver accepts for the client key file's passphrase. go-redis and the MySQL
// driver take no password from the query, so nothing more is listed for them.
var secretQueryKeys = []string{"password", "sslpassword", "tlscertificatekeyfilepassword", "sslclientcertificatekeypassword"}

// redactQuery masks the value of each secret parameter in a raw URL query,
// keeping every other parameter, the order and the separators as written.
// Parameters are separated by "&" or ";" (the MongoDB driver splits on both),
// and keys are percent-decoded and compared with Unicode case folding, which
// covers the lower-casing the MongoDB driver applies (the Kelvin sign U+212A
// reads as "k"). A "#" is not a separator: a secret value runs to the next
// separator or the end, "#" included, and a key after "#" is still checked.
// It reports false when a key is not valid percent-encoding, so the caller
// redacts the whole DSN.
func redactQuery(query string) (string, bool) {
	var b strings.Builder
	for query != "" {
		end := strings.IndexAny(query, "&;")
		if end < 0 {
			end = len(query)
		}
		param := query[:end]
		if rawKey, _, hasValue := strings.Cut(param, "="); hasValue {
			key, err := url.PathUnescape(rawKey)
			if err != nil {
				return "", false
			}
			if isSecretQueryKey(key) {
				param = rawKey + "=" + redacted
			}
		}
		b.WriteString(param)
		if end < len(query) {
			b.WriteByte(query[end])
			end++
		}
		query = query[end:]
	}
	return b.String(), true
}

func isSecretQueryKey(key string) bool {
	for _, k := range secretQueryKeys {
		if strings.EqualFold(key, k) {
			return true
		}
	}
	return false
}

// redactKeywordDSN handles libpq keyword form: "host=x password=y dbname=z".
// Values follow libpq's rules: whitespace may surround "=", a value is bare
// (ending at whitespace) or single-quoted, and a backslash escapes the next
// character. Pairs are rejoined with single spaces; a bare word with no "="
// is kept as written.
func redactKeywordDSN(dsn string) string {
	var out []string
	for rest := strings.TrimLeftFunc(dsn, isKeywordSpace); rest != ""; rest = strings.TrimLeftFunc(rest, isKeywordSpace) {
		keyEnd := strings.IndexFunc(rest, func(r rune) bool { return r == '=' || isKeywordSpace(r) })
		if keyEnd < 0 {
			out = append(out, rest)
			break
		}
		key := rest[:keyEnd]
		afterKey := strings.TrimLeftFunc(rest[keyEnd:], isKeywordSpace)
		if !strings.HasPrefix(afterKey, "=") {
			out = append(out, key)
			rest = rest[keyEnd:]
			continue
		}
		valueStart := strings.TrimLeftFunc(afterKey[1:], isKeywordSpace)
		value, tail := splitKeywordValue(valueStart)
		if isSecretKeyword(key) {
			value = redacted
		}
		out = append(out, key+"="+value)
		rest = tail
	}
	return strings.Join(out, " ")
}

// isKeywordSpace is libpq's isspace: ASCII whitespace only.
func isKeywordSpace(r rune) bool {
	return r == ' ' || (r >= '\t' && r <= '\r')
}

func isSecretKeyword(key string) bool {
	for _, k := range secretKeywords {
		if strings.EqualFold(key, k) {
			return true
		}
	}
	return false
}

// splitKeywordValue cuts one keyword value off the front of s and returns it
// as written, quotes included, with the text after it. An unterminated quote
// runs to the end of the string.
func splitKeywordValue(s string) (value, tail string) {
	quoted := strings.HasPrefix(s, "'")
	i := 0
	if quoted {
		i = 1
	}
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			i += 2
			continue
		case quoted && c == '\'':
			return s[:i+1], s[i+1:]
		case !quoted && isKeywordSpace(rune(c)):
			return s[:i], s[i:]
		}
		i++
	}
	return s, ""
}
