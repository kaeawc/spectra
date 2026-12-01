package dbinspect

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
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
	masked, ok := redactQuery(props, true)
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
	query, ok := redactQuery(s[i+1:], false)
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
	q, ok := redactQuery(query, false)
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
// In a URL query parameters are separated by "&" or ";" (the MongoDB driver
// splits on both); in JDBC ";" properties only ";" separates them and an "&" is
// part of the value, as the SQL Server and DB2 drivers read it. Keys are
// percent-decoded and compared with Unicode case folding, which covers the
// lower-casing the MongoDB driver applies (the Kelvin sign U+212A reads as
// "k"). A "#" is not a separator: a secret value runs to the next
// separator or the end, "#" included, and a key after "#" is still checked.
// It reports false when a key is not valid percent-encoding, so the caller
// redacts the whole DSN.
//
// In a URL query (props false) pgx and libpq split at "&" only, so any
// parameter after a ";" that ends a secret value may be the rest of it
// ("password=s3;cret=x") and the list fails closed. In JDBC ";" properties
// (props true) only a braced SQL Server value can hold ";": a secret value
// that opens "{" and is not closed before the ";" fails closed, as does a
// part after a secret's ";" with no "=" of its own.
func redactQuery(query string, props bool) (string, bool) {
	var b strings.Builder
	// afterSecret: the previous parameter was a secret and ended at ";".
	afterSecret := false
	seps := "&;"
	if props {
		seps = ";"
	}
	for query != "" {
		end := strings.IndexAny(query, seps)
		if end < 0 {
			end = len(query)
		}
		param := query[:end]
		if afterSecret && param != "" && (!props || !strings.Contains(param, "=")) {
			return "", false
		}
		masked, armed, ok := maskQueryParam(param, props)
		if !ok {
			return "", false
		}
		afterSecret = armed && end < len(query) && query[end] == ';'
		b.WriteString(masked)
		if end < len(query) {
			b.WriteByte(query[end])
			end++
		}
		query = query[end:]
	}
	return b.String(), true
}

// maskQueryParam masks one "key=value" parameter when its key is secret.
// armed reports a secret whose value was not already the mask, so a ";" after
// it may cut the value short. It reports false for a key that is not valid
// percent-encoding or an unclosed braced secret in JDBC properties.
func maskQueryParam(param string, props bool) (masked string, armed, ok bool) {
	rawKey, value, hasValue := strings.Cut(param, "=")
	if !hasValue {
		return param, false, true
	}
	key, err := url.PathUnescape(rawKey)
	if err != nil {
		return "", false, false
	}
	if !isSecretQueryKey(key) {
		return param, false, true
	}
	if props && strings.HasPrefix(value, "{") && !closedBrace(value) {
		return "", false, false
	}
	return rawKey + "=" + redacted, value != redacted, true
}

// closedBrace reports whether v, which opens "{", is one SQL Server braced
// value: it ends at its first "}" that is not part of an escaped "}}".
func closedBrace(v string) bool {
	for i := 1; i < len(v); i++ {
		if v[i] != '}' {
			continue
		}
		if i+1 < len(v) && v[i+1] == '}' {
			i++
			continue
		}
		return i == len(v)-1
	}
	return false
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

// holdsCredential is the safety net behind RedactDSN. It percent-decodes the
// redactors' output leniently, lowercases it (see foldRune), and fails closed
// on any secret word that is not followed in s by "=[redacted]" or
// ":[redacted]", or on any "@" (or fullwidth "＠") not preceded in s by
// "[redacted]". There is no delimiter or key-shape condition: drivers split
// keys and values in too many ways for one to be safe, so a host, user or
// database name holding one of these words is hidden whole too.
func holdsCredential(s string) bool {
	norm, start, end := foldDecoded(s)
	for _, w := range secretKeyWords {
		for from := 0; ; {
			i := strings.Index(norm[from:], w)
			if i < 0 {
				break
			}
			i += from
			after := s[end[i+len(w)-1]:]
			if !strings.HasPrefix(after, "="+redacted) && !strings.HasPrefix(after, ":"+redacted) {
				return true
			}
			from = i + 1
		}
	}
	for _, at := range []string{"@", "\uff20"} {
		for from := 0; ; {
			i := strings.Index(norm[from:], at)
			if i < 0 {
				break
			}
			i += from
			if !strings.HasSuffix(s[:start[i]], redacted) {
				return true
			}
			from = i + 1
		}
	}
	return false
}

// secretKeyWords mark text whose value must be masked, whatever the form.
var secretKeyWords = []string{"password", "passwd", "pwd", "secret", "token"}

// foldDecoded percent-decodes s, leaving invalid escapes as written, and
// lowercases the result rune by rune. start[j] and end[j] are the offsets in s
// where the text behind byte j of norm begins and ends.
func foldDecoded(s string) (norm string, start, end []int) {
	dec := make([]byte, 0, len(s))
	decStart := make([]int, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			dec = append(dec, unhex(s[i+1])<<4|unhex(s[i+2]))
			decStart = append(decStart, i)
			i += 3
			continue
		}
		dec = append(dec, s[i])
		decStart = append(decStart, i)
		i++
	}
	decStart = append(decStart, len(s))
	var b strings.Builder
	for j := 0; j < len(dec); {
		r, n := utf8.DecodeRune(dec[j:])
		piece := string(foldRune(r))
		if r == utf8.RuneError && n == 1 {
			piece = string(dec[j : j+1])
		}
		b.WriteString(piece)
		for range len(piece) {
			start = append(start, decStart[j])
			end = append(end, decStart[j+n])
		}
		j += n
	}
	return b.String(), start, end
}

// foldRune is the full Unicode lowercase plus the folds that reach ASCII
// letters: U+0130 (İ) to "i", U+212A (Kelvin) to "k" and U+017F (long s) to
// "s". Rust's char::to_lowercase maps U+0130 to "i\u0307", so it is pinned
// here to keep both builds identical.
func foldRune(r rune) rune {
	switch r {
	case '\u0130':
		return 'i'
	case '\u212a':
		return 'k'
	case '\u017f':
		return 's'
	}
	return unicode.ToLower(r)
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}
