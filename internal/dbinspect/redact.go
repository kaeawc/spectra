package dbinspect

import (
	"net/url"
	"strings"
)

const redacted = "[redacted]"

// RedactDSN masks the password in a database URL, key/value DSN or
// go-sql-driver native DSN so the string is safe to log or return in reports.
// It does not choose one form: every redactor whose pattern appears runs, each
// leaves "[redacted]" alone, and a secret it cannot confidently bound redacts
// the whole DSN.
//
//   - a "jdbc:" prefix: the rest is redacted as its own DSN, and the
//     ";key=value" properties some JDBC drivers use are masked too;
//   - a "scheme://" prefix: the URL userinfo password and the secret query keys;
//   - any "password=" or "sslpassword=" pair, whatever the first key is;
//   - the native "user:password@net(addr)/db" split.
//
// Unparseable input is fully redacted rather than passed through. A final
// safety net redacts the whole DSN when the result still holds a credential
// separator or secret-looking key that no redactor masked (see holdsCredential).
func RedactDSN(dsn string) string {
	out := redactDSN(dsn)
	if holdsCredential(out) {
		return redacted
	}
	return out
}

func redactDSN(dsn string) string {
	if dsn == "" {
		return ""
	}
	if rest, ok := cutJDBCPrefix(dsn); ok {
		return dsn[:len(dsn)-len(rest)] + redactJDBCRest(rest)
	}
	schemed := hasURLScheme(dsn)
	native := schemed && nativeURL(dsn)
	out := dsn
	if schemed && !native {
		var ok bool
		if out, ok = redactAsURL(dsn); !ok {
			return redacted
		}
	}
	out, _ = redactKeywordSecrets(out)
	if schemed && !native {
		return out
	}
	return redactNativeOrKeyword(dsn, out, native)
}

// redactAsURL redacts a "scheme://" DSN read as a URL. It reports false when
// the credentials cannot be bounded or the URL cannot be parsed.
func redactAsURL(dsn string) (string, bool) {
	if nativeMarkerInURLPath(dsn) {
		return "", false
	}
	bound, ok := bindUserinfo(dsn)
	if !ok {
		return "", false
	}
	return redactURLDSN(bound)
}

// redactNativeOrKeyword finishes a DSN that is not read as a URL: out is dsn
// with its keyword secrets already masked, and native says a "scheme://" text
// is really a native DSN.
func redactNativeOrKeyword(dsn, out string, native bool) string {
	if native {
		// The URL redactor skipped this text, so its "?key=value" tail gets
		// the secret keys masked here.
		var ok bool
		if out, ok = redactTrailingQuery(out); !ok {
			return redacted
		}
	}
	masked, status := maskMySQLDSN(out)
	switch status {
	case mysqlFailClosed:
		return redacted
	case mysqlMasked:
		return masked
	}
	switch {
	case native:
		return out
	case strings.Contains(dsn, "="):
		return redactKeywordDSN(out)
	}
	return redacted
}

// cutJDBCPrefix reports the text after a case-insensitive "jdbc:" prefix.
func cutJDBCPrefix(s string) (string, bool) {
	if len(s) >= len("jdbc:") && strings.EqualFold(s[:len("jdbc:")], "jdbc:") {
		return s[len("jdbc:"):], true
	}
	return "", false
}

// redactJDBCRest redacts the text after a "jdbc:" prefix as its own DSN. Some
// JDBC URLs append ";key=value" properties to the host
// ("sqlserver://h:1433;databaseName=x;password=s3cret"): the text before the
// first ";" (when no "?" query has started) is redacted as a DSN and the
// properties get their secret keys masked. An "@" among the properties could belong to a password holding ";",
// so that redacts the whole text, as does a key that is not valid
// percent-encoding.
func redactJDBCRest(rest string) string {
	head, props, hasProps := strings.Cut(rest, ";")
	if !hasProps || strings.Contains(head, "?") {
		// Without a ";" or inside a query, where ";" is a parameter separator that redactQuery reads.
		return redactDSN(rest)
	}
	if strings.Contains(props, "@") {
		return redacted
	}
	masked, ok := redactQuery(props)
	if !ok {
		return redacted
	}
	return redactDSN(head) + ";" + masked
}

// redactTrailingQuery masks the secret keys of the "?key=value&..." tail of a
// "scheme://" text that is not read as a URL. It reports false for a key that is not valid
// percent-encoding.
func redactTrailingQuery(s string) (string, bool) {
	i := strings.IndexByte(s, '?')
	if i < 0 {
		return s, true
	}
	query, ok := redactQuery(s[i+1:])
	if !ok {
		return "", false
	}
	return s[:i+1] + query, true
}

// bindUserinfo reads the userinfo of a "scheme://" DSN as libpq does, with "#"
// and "?" as ordinary characters, where url.Parse would end the authority at
// either. libpq stops at the first "@"; this runs to the last one before the
// first "/", which masks at least as much. A password such as
// "2024#s3cret" or "?s3cret" is then masked instead of being read as a port
// plus a fragment or query. When the user name itself holds "#" or "?", or
// there is no password to mask ("mysql://a?x=b@tcp(db)/o"), the credentials
// cannot be bounded and it reports false, as it does when the text after that
// "@" is not just a host.
func bindUserinfo(dsn string) (string, bool) {
	_, rest, _ := strings.Cut(dsn, "://")
	span := rest
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		span = rest[:i]
	}
	at := strings.LastIndexByte(span, '@')
	if at < 0 || !strings.ContainsAny(span[:at], "?#") {
		return dsn, true
	}
	user, _, hasPassword := strings.Cut(span[:at], ":")
	if !hasPassword || strings.ContainsAny(user, "?#") {
		return "", false
	}
	// Past the "@" only a host may follow. Query parameters there are a query the
	// "@" was found inside ("h:5432?application_name=a@b&password=s3cret"), which
	// libpq reads as a query, so the credentials cannot be bounded.
	if strings.ContainsAny(span[at+1:], "?#&;=") {
		return "", false
	}
	return dsn[:len(dsn)-len(rest)] + user + ":" + redacted + rest[at:], true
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

// nativeMarkers are the driver networks go-sql-driver's DSN names after the
// credentials. Neither a URL nor a libpq DSN has "@tcp(" or "@unix(".
var nativeMarkers = []string{"@tcp(", "@unix("}

// lastNativeMarker is the index of the "@" of the last native marker in s, or -1.
func lastNativeMarker(s string) int {
	at := -1
	for _, m := range nativeMarkers {
		if i := strings.LastIndex(s, m); i > at {
			at = i
		}
	}
	return at
}

// nativeURL reports whether a "scheme://" text is really a native DSN whose
// user name is the scheme and whose password starts with "//"
// ("app://s3cret@tcp(db)/o"): it names a driver network, and either the scheme
// is no database scheme or the URL host holds a "(", which no host does.
func nativeURL(dsn string) bool {
	if lastNativeMarker(dsn) < 0 {
		return false
	}
	scheme, rest, _ := strings.Cut(dsn, "://")
	if !isDatabaseScheme(scheme) {
		return true
	}
	authority := rest[:authorityEnd(rest)]
	host := authority[strings.LastIndexByte(authority, '@')+1:]
	return strings.Contains(host, "(")
}

// isDatabaseScheme reports whether scheme names a database URL, with or without
// a SQLAlchemy style driver suffix ("postgresql+psycopg", "mysql+pymysql").
func isDatabaseScheme(scheme string) bool {
	base, _, _ := strings.Cut(strings.ToLower(scheme), "+")
	switch base {
	case "postgres", "postgresql", "mysql", "sqlite", "file", "mongodb", "redis", "rediss":
		return true
	}
	return false
}

// authorityEnd is where the URL authority in rest (the text after "://") ends.
func authorityEnd(rest string) int {
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		return i
	}
	return len(rest)
}

// nativeMarkerInURLPath reports whether a database URL names a driver network
// where only a credential could: past the authority and outside a query
// parameter that has a key ("?application_name=a@tcp(b)" is a value, while
// "/cret@tcp(db)/o" is the tail of a native DSN whose password holds a "/").
// RedactDSN redacts such a DSN whole.
func nativeMarkerInURLPath(dsn string) bool {
	if lastNativeMarker(dsn) < 0 {
		return false
	}
	_, rest, _ := strings.Cut(dsn, "://")
	base := len(dsn) - len(rest)
	end := base + authorityEnd(rest)
	query := strings.IndexByte(dsn, '?')
	for _, m := range nativeMarkers {
		for from := 0; ; {
			i := strings.Index(dsn[from:], m)
			if i < 0 {
				break
			}
			at := from + i
			from = at + 1
			switch {
			case at < end:
			case query < 0 || at < query:
				return true
			case !strings.Contains(dsn[strings.LastIndexAny(dsn[:at], "?&;")+1:at], "="):
				return true
			}
		}
	}
	return false
}

type mysqlStatus int

const (
	// mysqlSkip: the text is not a native DSN, or has no password in it.
	mysqlSkip mysqlStatus = iota
	mysqlMasked
	// mysqlFailClosed: it names a driver network but the credentials cannot be bounded.
	mysqlFailClosed
)

// maskMySQLDSN masks the password of go-sql-driver's native DSN,
// "user:password@tcp(host:3306)/db?params", which has no URL scheme. The split
// follows the driver's ParseDSN: the last "/" ends the address, the last "@"
// before it ends the credentials, and the first ":" in them starts the
// password, so a password may itself hold "@", ":" or "/". Without a "/" the
// driver rejects the DSN as missing the slash, but the error still names it,
// so the last "@" of the whole text ends the credentials. Everything else is
// kept as written. The driver has no password query parameter (an unknown one
// becomes a session variable), so RedactDSN masks the params on its own.
//
// A text that names a driver network ("@tcp(" or "@unix(") is native whatever
// else it looks like; the driver and the last network must then agree on where
// the credentials end ("app:s3/cret@tcp(db)?x=1" does not: the driver would cut
// inside the password), or it fails closed. Any other text is native when a
// ":" comes before the "@" that ends the credentials. That also masks a user
// name holding "=" ("a=b:s3cret@/db") and the credentials of a DSN that also
// has a "password=" pair ("app:s3cret@/db password=x"); a libpq DSN with a
// ":" before an "@" in a value is masked from there, which hides more, never
// less.
func maskMySQLDSN(dsn string) (string, mysqlStatus) {
	marker := lastNativeMarker(dsn)
	head := dsn
	if slash := strings.LastIndexByte(dsn, '/'); slash >= 0 {
		head = dsn[:slash]
	}
	at := strings.LastIndexByte(head, '@')
	if at < 0 || at < marker {
		if marker >= 0 {
			return redacted, mysqlFailClosed
		}
		return dsn, mysqlSkip
	}
	colon := strings.IndexByte(head[:at], ':')
	if colon < 0 {
		return dsn, mysqlSkip
	}
	if marker < 0 && strings.IndexFunc(head[colon:at], isKeywordSpace) >= 0 && keywordShaped(dsn) {
		return dsn, mysqlSkip
	}
	return dsn[:colon+1] + redacted + dsn[at:], mysqlMasked
}

// keywordShaped reports whether every word of dsn is "key=value" with a key that
// holds none of the characters of a native DSN's credentials.
func keywordShaped(dsn string) bool {
	words := scanKeywords(dsn)
	for _, w := range words {
		if !w.hasValue || strings.ContainsAny(w.key, ":@/") {
			return false
		}
	}
	return len(words) > 0
}

// redactURLDSN masks the userinfo password and the secret query keys of a
// "scheme://" DSN. It reports false when the URL cannot be parsed.
func redactURLDSN(dsn string) (string, bool) {
	// The query is cut off before parsing and never handed to url.Parse: the
	// MongoDB driver has no fragment handling, so a "#" in it belongs to a value
	// or key, and url.Parse would split it off and print it back unmasked.
	head, query, hasQuery := strings.Cut(dsn, "?")
	u, err := url.Parse(maskedPasswordPlaceholder(head))
	if err != nil {
		return "", false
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
		return out, true
	}
	// url.Parse rejects control characters anywhere in the string.
	if strings.IndexFunc(query, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", false
	}
	q, ok := redactQuery(query)
	if !ok {
		return "", false
	}
	return out + "?" + q, true
}

// maskedPasswordPlaceholder swaps a userinfo password that is already
// "[redacted]" for one url.Parse accepts, since its brackets are invalid in
// userinfo, so that redacting a redacted DSN gives it back unchanged.
func maskedPasswordPlaceholder(head string) string {
	_, rest, _ := strings.Cut(head, "://")
	authority := rest[:authorityEnd(rest)]
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return head
	}
	user, password, hasPassword := strings.Cut(authority[:at], ":")
	if !hasPassword || password != redacted {
		return head
	}
	start := len(head) - len(rest) + len(user) + 1
	return head[:start] + "x" + head[start+len(redacted):]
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
	// afterSecret: the previous parameter was a secret and ended at ";".
	afterSecret := false
	for query != "" {
		end := strings.IndexAny(query, "&;")
		if end < 0 {
			end = len(query)
		}
		param := query[:end]
		// "password=a;b": the part after a ";" with no "=" of its own may be the
		// rest of the secret ("{s3;cret}" in SQL Server style properties).
		if afterSecret && param != "" && !strings.Contains(param, "=") {
			return "", false
		}
		afterSecret = false
		if rawKey, _, hasValue := strings.Cut(param, "="); hasValue {
			key, err := url.PathUnescape(rawKey)
			if err != nil {
				return "", false
			}
			if isSecretQueryKey(key) {
				param = rawKey + "=" + redacted
				afterSecret = end < len(query) && query[end] == ';'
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

// kwWord is one word of a libpq keyword DSN: the value spans dsn[valStart:valEnd]
// as written, quotes included. A bare word with no "=" has no value.
type kwWord struct {
	key              string
	hasValue         bool
	valStart, valEnd int
}

// scanKeywords reads the words of a libpq keyword DSN. Values follow libpq's
// rules: whitespace may surround "=", a value is bare (ending at whitespace) or
// single-quoted, and a backslash escapes the next character.
func scanKeywords(dsn string) []kwWord {
	var out []kwWord
	for rest := strings.TrimLeftFunc(dsn, isKeywordSpace); rest != ""; rest = strings.TrimLeftFunc(rest, isKeywordSpace) {
		keyEnd := strings.IndexFunc(rest, func(r rune) bool { return r == '=' || isKeywordSpace(r) })
		if keyEnd < 0 {
			out = append(out, kwWord{key: rest})
			break
		}
		key := rest[:keyEnd]
		afterKey := strings.TrimLeftFunc(rest[keyEnd:], isKeywordSpace)
		if !strings.HasPrefix(afterKey, "=") {
			out = append(out, kwWord{key: key})
			rest = rest[keyEnd:]
			continue
		}
		valueStart := strings.TrimLeftFunc(afterKey[1:], isKeywordSpace)
		value, tail := splitKeywordValue(valueStart)
		start := len(dsn) - len(valueStart)
		out = append(out, kwWord{key: key, hasValue: true, valStart: start, valEnd: start + len(value)})
		rest = tail
	}
	return out
}

// redactKeywordDSN handles libpq keyword form: "host=x password=y dbname=z".
// Pairs are rejoined with single spaces; a bare word with no "=" is kept as
// written.
func redactKeywordDSN(dsn string) string {
	var out []string
	for _, w := range scanKeywords(dsn) {
		if !w.hasValue {
			out = append(out, w.key)
			continue
		}
		value := dsn[w.valStart:w.valEnd]
		if isSecretKeyword(w.key) {
			value = redacted
		}
		out = append(out, w.key+"="+value)
	}
	return strings.Join(out, " ")
}

// redactKeywordSecrets masks the value of every "password=" or "sslpassword="
// pair in dsn, whatever the other words are, and keeps the rest as written. It
// reports whether it found one.
func redactKeywordSecrets(dsn string) (string, bool) {
	var b strings.Builder
	last, found := 0, false
	for _, w := range scanKeywords(dsn) {
		if w.hasValue && isSecretKeyword(w.key) {
			found = true
			b.WriteString(dsn[last:w.valStart])
			b.WriteString(redacted)
			last = w.valEnd
		}
	}
	if !found {
		return dsn, false
	}
	b.WriteString(dsn[last:])
	return b.String(), true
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

// holdsCredential is the safety net behind RedactDSN: whatever redactors ran,
// a result that still holds a credential separator or a secret-looking key
// that was not masked redacts the whole DSN. It trades diagnostics for safety,
// so a DSN such as "host=db:5432 user=a@b.c" is hidden whole.
func holdsCredential(s string) bool {
	return unmaskedSeparator(s) || unmaskedSecretKey(s)
}

// unmaskedSeparator reports an "@" with a ":" before it (after any "scheme://")
// that is not right after "[redacted]": a user with no password has no ":", and
// a masked password ends in the mask.
func unmaskedSeparator(s string) bool {
	_, after, ok := strings.Cut(s, "://")
	if !ok {
		after = s
	}
	for i := 0; i < len(after); i++ {
		if after[i] == '@' && !strings.HasSuffix(after[:i], redacted) && strings.IndexByte(after[:i], ':') >= 0 {
			return true
		}
	}
	return false
}

// secretKeyWords mark a key whose value must be masked, whatever the form.
var secretKeyWords = []string{"password", "passwd", "pwd", "secret", "token"}

// unmaskedSecretKey reports a secret-looking key, at the start of the text or
// after a delimiter, followed by "=" or ":" and a value that is not "[redacted]".
func unmaskedSecretKey(s string) bool {
	for i := 0; i < len(s); {
		if !isKeyChar(s[i]) || i > 0 && !isKeyDelimiter(s[i-1]) {
			i++
			continue
		}
		end := i
		for end < len(s) && isKeyChar(s[end]) {
			end++
		}
		if hasSecretKeyWord(s[i:end]) {
			rest := strings.TrimLeft(s[end:], " \t")
			if rest != "" && (rest[0] == '=' || rest[0] == ':') {
				value := strings.TrimLeft(rest[1:], " \t")
				if !maskedValue(value) {
					return true
				}
			}
		}
		i = end
	}
	return false
}

func maskedValue(value string) bool {
	rest, ok := strings.CutPrefix(value, redacted)
	return ok && (rest == "" || isKeyDelimiter(rest[0]))
}

func isKeyChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'
}

func isKeyDelimiter(c byte) bool {
	return strings.IndexByte(" \t\r\n?&;,(){}'\"", c) >= 0
}

func hasSecretKeyWord(key string) bool {
	lower := make([]byte, len(key))
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		lower[i] = c
	}
	for _, w := range secretKeyWords {
		if strings.Contains(string(lower), w) {
			return true
		}
	}
	return false
}
