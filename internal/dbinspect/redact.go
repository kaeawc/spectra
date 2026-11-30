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

func redactURLDSN(dsn string) string {
	u, err := url.Parse(dsn)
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
	return strings.Replace(u.String(), url.QueryEscape(redacted), redacted, 1)
}

// secretKeywords are the libpq keywords whose values are masked.
var secretKeywords = []string{"password", "sslpassword"}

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
