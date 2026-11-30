package rules

// The Go side of the Rust rules-engine cross-check (crates/rules). These tests
// record what this package does into crates/rules — the CEL standard library
// the Rust type checker resolves against, cel-go's compile errors and result
// types for a set of expressions, the load errors of invalid rule files, and
// the findings every built-in rule and every rule file produces for a set of
// snapshots — and the Rust tests replay them. Rewrite with -contract-update;
// otherwise a recorded file that no longer matches the Go build fails.

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"cel.dev/cel-go/common/stdlib"
	"cel.dev/cel-go/common/types"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/fsutil"
	"github.com/kaeawc/spectra/internal/snapshot"
)

func ccRepoRoot(t *testing.T) string {
	t.Helper()
	return filepath.Dir(filepath.Dir(contracttest.CasesDir(t)))
}

func ccCrateDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(ccRepoRoot(t), "crates", "rules")
}

func ccFixtureDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(ccCrateDir(t), "tests", "fixtures", "crosscheck")
}

// ccWrite writes path with -contract-update and otherwise checks it.
func ccWrite(t *testing.T, path string, v any) {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	if *contracttest.Update {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := fsutil.WriteFileAtomic(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v (write it with -contract-update)", path, err)
	}
	if !bytes.Equal(got, buf.Bytes()) {
		t.Fatalf("%s no longer matches the Go build; rewrite it with -contract-update and port the change to Rust", path)
	}
}

type ccType struct {
	Kind   string    `json:"kind"`
	Name   string    `json:"name,omitempty"`
	Params []*ccType `json:"params,omitempty"`
}

var ccKinds = map[types.Kind]string{
	types.DynKind: "dyn", types.AnyKind: "any", types.BoolKind: "bool", types.BytesKind: "bytes",
	types.DoubleKind: "double", types.DurationKind: "duration", types.ErrorKind: "error", types.IntKind: "int",
	types.ListKind: "list", types.MapKind: "map", types.NullTypeKind: "null", types.OpaqueKind: "opaque",
	types.StringKind: "string", types.StructKind: "struct", types.TimestampKind: "timestamp", types.TypeKind: "type",
	types.TypeParamKind: "param", types.UintKind: "uint", types.UnknownKind: "unknown",
}

func ccTypeOf(t *types.Type) *ccType {
	out := &ccType{Kind: ccKinds[t.Kind()], Name: t.TypeName()}
	for _, p := range t.Parameters() {
		out.Params = append(out.Params, ccTypeOf(p))
	}
	return out
}

type ccOverload struct {
	ID         string    `json:"id"`
	Member     bool      `json:"member"`
	Args       []*ccType `json:"args"`
	Result     *ccType   `json:"result"`
	TypeParams []string  `json:"type_params,omitempty"`
}

type ccFunction struct {
	Name      string       `json:"name"`
	Overloads []ccOverload `json:"overloads"`
}

type ccIdent struct {
	Name string  `json:"name"`
	Type *ccType `json:"type"`
}

type ccStdlib struct {
	Functions []ccFunction `json:"functions"`
	Idents    []ccIdent    `json:"idents"`
	Variables []ccIdent    `json:"variables"`
	Macros    []string     `json:"macros"`
}

// TestCrosscheckCELStdlib records the functions, overloads, type identifiers,
// variables and macros of NewCELEnv: the Rust checker's declarations and its
// "did you mean" catalog.
func TestCrosscheckCELStdlib(t *testing.T) {
	env, err := NewCELEnv()
	if err != nil {
		t.Fatal(err)
	}
	var out ccStdlib
	for name, fn := range env.Functions() {
		f := ccFunction{Name: name}
		for _, o := range fn.OverloadDecls() {
			// TypeParams comes from a map; cel-go instantiates them in that
			// (random) order, which only renames the _varN in a message.
			params := o.TypeParams()
			sort.Strings(params)
			ov := ccOverload{ID: o.ID(), Member: o.IsMemberFunction(), Result: ccTypeOf(o.ResultType()), TypeParams: params}
			for _, a := range o.ArgTypes() {
				ov.Args = append(ov.Args, ccTypeOf(a))
			}
			f.Overloads = append(f.Overloads, ov)
		}
		out.Functions = append(out.Functions, f)
	}
	sort.Slice(out.Functions, func(i, j int) bool { return out.Functions[i].Name < out.Functions[j].Name })
	for _, v := range stdlib.Types() {
		out.Idents = append(out.Idents, ccIdent{Name: v.Name(), Type: ccTypeOf(v.Type())})
	}
	for _, v := range env.Variables() {
		out.Variables = append(out.Variables, ccIdent{Name: v.Name(), Type: ccTypeOf(v.Type())})
	}
	for _, m := range env.Macros() {
		out.Macros = append(out.Macros, m.Function())
	}
	ccWrite(t, filepath.Join(ccCrateDir(t), "src", "rules", "cel_stdlib.json"), out)
}

type ccCELCase struct {
	Expr  string `json:"expr"`
	Error string `json:"error,omitempty"`
	Type  string `json:"type,omitempty"`
	// Eval is what evalCELBool made of the expression against
	// snapshots/jvm-rules.json with item set to its first JVM: "true",
	// "false", or "none" for an error or a non-bool result.
	Eval string `json:"eval,omitempty"`
}

// ccCELExprs exercises the checker: undeclared references (with and without
// suggestions), unknown functions, mismatched literal and inferred types,
// macros, parse errors, and valid expressions with their result types.
var ccCELExprs = []string{
	// valid
	`true`, `item.version_major < 11`, `host.ram_mb < 8192u`, `size(apps) > 0`, `apps.exists(a, a.team_id == "")`,
	`jvms.all(j, j.version_major >= 17)`, `processes.exists_one(p, p.command == "launchd")`, `jvms.map(j, j.pid)`,
	`jvms.filter(j, j.pid > 1)`, `[1, 2].map(x, x * 2)`, `[1, 2, 3].map(x, x > 1, x + 1)`, `has(item.gc)`, `has(host.nope)`,
	`item.gc.old_gen_used_pct > 90.0 && item.history.rising_old_gen`, `percent(host.ram_bytes, 2) > 50.0`,
	`bytesGB(host.ram_bytes) >= 8.0`, `semverCompare(item.jdk_version, "17") < 0`, `"a".matches("a+")`, `matches("a", "b")`,
	`"abc".startsWith("a") && "abc".endsWith("c") && "abc".contains("b")`, `size("abc") == 3`, `"abc".size() == 3`,
	`int("12") + 1`, `uint(1) + 2u`, `double(1) / 2.0`, `string(1) + "x"`, `bool("true")`, `bytes("a")`, `dyn(1) + 1`,
	`type(1) == int`, `type(item) == map`, `1 in [1, 2]`, `"a" in {"a": 1}`, `[1, "a"]`, `{"a": 1, 2: "b"}`, `[]`, `{}`,
	`[1, "a"][0] + 1`, `item ? 1 : 2`, `true ? 1 : 2`, `-1`, `!true`, `1 % 2`, `1u % 2u`, `"a" < "b"`, `b"a" + b"b"`,
	`null == null`, `item == null`, `[1] + [2]`, `item.listening_ports.exists(p, p == 22)`, `sysctls["kern.maxfiles"] == "1"`,
	`toolchains.jdks.exists(j, j.version_major == 8)`, `apps.map(a, a.path).size()`, `[[1], [2]].exists(l, l.exists(x, x == 1))`,
	`{"k": [1]}["k"][0] == 1`, `item.a.b.c`, `timestamp("2020-01-01T00:00:00Z") < timestamp("2021-01-01T00:00:00Z")`,
	`duration("1s") < duration("2s")`, `int(1.5)`, `1.0 == 1.0`, `0x10 == 16`, `1e3 > 1.0`, `'single' + "double"`,
	`r"raw\d" == "raw\\d"`, `"""triple""" == "triple"`, `null`, `[null, 1]`, `{1: null}`, `apps`,
	// undeclared references and unknown functions
	`foo`, `hots.x`, `hostt`, `fd_limit.soft`, `x.y.z`, `item.version_major < 11 && foo`, `foo(1)`, `sise(apps)`,
	`"a".lowerAscii()`, `x.lowerAscii()`, `item.a.b.c(1)`, `percentt(1, 2)`, `apps.exists(x)`, `semver(1)`, `itme`,
	`jvms.exists(j, k.pid == 1)`, `[1,2].map(x, y, x)`,
	// mismatched types
	`1 + "a"`, `item.x + 1 + "a"`, `"a" + 1 + 2`, `1 < 2u`, `1 == 1.0`, `null == 1`, `[1] + ["a"]`, `{"a":1}["a"] + "b"`,
	`size("a") + "b"`, `int(1.5) + 1u`, `"a" in [1]`, `percent(host.ram_bytes, 2) > 50`, `bytesGB(1) == 1`,
	`semverCompare(1, "a")`, `semverCompare("1", "2") == 1.0`, `apps.exists_one(x, true) + 1`, `apps.filter(x, 1)`,
	`apps.exists(x, x + 1)`, `apps.all(x, 1)`, `1.exists(x, true)`, `1.a`, `has(1.a)`, `"a"[0]`, `true ? 1 : "a"`, `!1`,
	`-"a"`, `1 && true`, `true || "a"`, `"a".contains(1)`, `{}.size() + "a"`, `"abc".startsWith("a") && 1`,
	`(1 + 2) * "x"`, `[].size() + "a"`, `[] && true`, `{} || false`, `size(1)`, `duration("1s") + 1`, `"é" + 1`,
	`"a" + 1 == 2 + "b"`, `[1, 2].map(x, x + "a")`, `{"a": 1}.a + "x"`, `b"a" + "b"`, `1.0 + 1`, `true + true`,
	`1 / 2.0`, `matches(1, "a")`, `"a".startsWith(1)`, `[1][0] + "a"`, `{1: "a"}[1] + 1`,
	// parse errors
	`1 +`, `)`, `item.`, `"unterminated`, `a b`, `1 + * 2`, `{1:}`, `has(x)`, `@x`, `0x`, `1.2.3`, `'\q'`, ``, `(`,
	`[1, 2`, `apps.exists(1, true)`, `a.b(`, `1 ? 2`,
}

// TestCrosscheckCELErrors records cel-go's compile error text (or result type
// and evaluation) for each expression in ccCELExprs.
func TestCrosscheckCELErrors(t *testing.T) {
	env, err := NewCELEnv()
	if err != nil {
		t.Fatal(err)
	}
	act := SnapshotActivation(ccLoadSnapshot(t, ccSnapshotRef{Label: "jvm-rules", File: "snapshots/jvm-rules.json"}))
	act["item"] = act["jvms"].([]any)[0]
	out := make([]ccCELCase, 0, len(ccCELExprs))
	for _, e := range ccCELExprs {
		c := ccCELCase{Expr: e}
		ast, iss := env.Compile(e)
		if iss != nil && iss.Err() != nil {
			c.Error = iss.Err().Error()
			out = append(out, c)
			continue
		}
		c.Type = ast.OutputType().String()
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("%s: %v", e, err)
		}
		c.Eval = "none"
		if ok, err := evalCELBool(prg, act); err == nil {
			c.Eval = map[bool]string{true: "true", false: "false"}[ok]
		}
		out = append(out, c)
	}
	ccWrite(t, filepath.Join(ccFixtureDir(t), "cel_cases.json"), out)
}

type ccInvalid struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// TestCrosscheckInvalidRuleFiles records LoadYAMLRules' error for every file
// under invalid/, with the fixture directory stripped from the text.
func TestCrosscheckInvalidRuleFiles(t *testing.T) {
	dir := ccFixtureDir(t)
	paths, err := filepath.Glob(filepath.Join(dir, "invalid", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var out []ccInvalid
	for _, p := range paths {
		rel, _ := filepath.Rel(dir, p)
		_, err := LoadYAMLRules([]string{p})
		if err == nil {
			t.Fatalf("%s loaded; every invalid/ file must fail", rel)
		}
		out = append(out, ccInvalid{File: rel, Error: strings.ReplaceAll(err.Error(), dir+string(filepath.Separator), "")})
	}
	ccWrite(t, filepath.Join(dir, "invalid_rule_files.json"), out)
}

// ccRootedFS serves absolute paths from root, the crosscheck tree/.
type ccRootedFS struct{ root string }

func (f ccRootedFS) path(p string) string { return filepath.Join(f.root, filepath.Clean("/"+p)) }

func (f ccRootedFS) ReadFile(path string, maxBytes int64) ([]byte, error) {
	fh, err := os.Open(f.path(path))
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	return io.ReadAll(io.LimitReader(fh, maxBytes+1))
}

func (f ccRootedFS) ReadDir(path string) ([]dirEntry, error) {
	ents, err := os.ReadDir(f.path(path))
	if err != nil {
		return nil, err
	}
	out := make([]dirEntry, 0, len(ents))
	for _, e := range ents {
		out = append(out, dirEntry{Name: e.Name(), IsDir: e.IsDir()})
	}
	return out, nil
}

// ccHome is the user's home the crosscheck built-ins fall back to.
const ccHome = "/Users/placeholder"

// ccBuiltins is V1Catalog with the project scan reading tree/ instead of the
// host. login-item-dangling stats the real filesystem; the fixtures name only
// paths that exist on every host ("/") or on none.
func ccBuiltins(t *testing.T) []Rule {
	t.Helper()
	catalog := V1Catalog()
	for i, r := range catalog {
		if r.ID == "build-daemon-jdk-mismatch" {
			catalog[i] = ruleBuildDaemonJDKMismatch(ccRootedFS{root: filepath.Join(ccFixtureDir(t), "tree")}, ccHome)
		}
	}
	return catalog
}

type ccSnapshotRef struct {
	Label string `json:"label"`
	// File is a fixture under snapshots/, or Case and ID name a contract
	// case's seeded snapshot blob.
	File     string               `json:"file,omitempty"`
	Case     string               `json:"case,omitempty"`
	ID       string               `json:"id,omitempty"`
	Findings map[string][]Finding `json:"findings"`
}

type ccFindings struct {
	RuleFiles []string        `json:"rule_files"`
	Snapshots []ccSnapshotRef `json:"snapshots"`
	// Fired lists every built-in rule ID that fired at least once.
	Fired []string `json:"fired"`
}

// ccContractBlobs is every distinct seeded snapshot blob in contract/cases,
// keyed by its first case:id in sorted order.
func ccContractBlobs(t *testing.T) []ccSnapshotRef {
	t.Helper()
	cases := contracttest.CasesDir(t)
	files, err := filepath.Glob(filepath.Join(cases, "*", "*", "case.json"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	seen := map[string]bool{}
	var out []ccSnapshotRef
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Seed struct {
				Snapshots []struct {
					ID   string `json:"id"`
					Blob string `json:"snapshot_json"`
				} `json:"snapshots"`
			} `json:"seed"`
		}
		if json.Unmarshal(b, &doc) != nil {
			continue
		}
		rel, _ := filepath.Rel(cases, filepath.Dir(f))
		for _, s := range doc.Seed.Snapshots {
			if !strings.HasPrefix(s.Blob, "{") || seen[s.Blob] {
				continue
			}
			// Cases that exercise a stored blob with a wrongly typed field hold
			// one the loaders reject; it is not a snapshot to evaluate.
			if json.Unmarshal([]byte(s.Blob), new(snapshot.Snapshot)) != nil {
				continue
			}
			seen[s.Blob] = true
			out = append(out, ccSnapshotRef{Label: rel + ":" + s.ID, Case: filepath.ToSlash(rel), ID: s.ID})
		}
	}
	return out
}

func ccLoadSnapshot(t *testing.T, ref ccSnapshotRef) snapshot.Snapshot {
	t.Helper()
	var raw []byte
	if ref.File != "" {
		b, err := os.ReadFile(filepath.Join(ccFixtureDir(t), ref.File))
		if err != nil {
			t.Fatal(err)
		}
		// storagestate.SnapshotKind and SpotlightStatus marshal as their
		// names but have no UnmarshalJSON, so Go reads only the iota; the
		// Rust model reads the names Go writes. The fixtures hold the names.
		raw = bytes.ReplaceAll(b, []byte(`"kind": "msu_prepare"`), []byte(`"kind": 2`))
		raw = bytes.ReplaceAll(raw, []byte(`"status": "enabled"`), []byte(`"status": 1`))
	} else {
		b, err := os.ReadFile(filepath.Join(contracttest.CasesDir(t), ref.Case, "case.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Seed struct {
				Snapshots []struct {
					ID   string `json:"id"`
					Blob string `json:"snapshot_json"`
				} `json:"snapshots"`
			} `json:"seed"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		for _, s := range doc.Seed.Snapshots {
			if s.ID == ref.ID {
				raw = []byte(s.Blob)
				break
			}
		}
	}
	var snap snapshot.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("%s: %v", ref.Label, err)
	}
	return snap
}

// TestCrosscheckFindings records the findings of the built-in catalog and of
// each rule file under rules/ for every fixture snapshot and every distinct
// contract snapshot blob, and requires every built-in rule to fire somewhere.
func TestCrosscheckFindings(t *testing.T) {
	dir := ccFixtureDir(t)
	builtins := ccBuiltins(t)
	ruleFiles, err := filepath.Glob(filepath.Join(dir, "rules", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	out := ccFindings{}
	catalogs := map[string][]Rule{"built-in": builtins}
	for _, p := range ruleFiles {
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		catalog, err := LoadYAMLRules([]string{p})
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		out.RuleFiles = append(out.RuleFiles, rel)
		catalogs[rel] = catalog
	}
	snaps, err := filepath.Glob(filepath.Join(dir, "snapshots", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	var refs []ccSnapshotRef
	for _, p := range snaps {
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		refs = append(refs, ccSnapshotRef{Label: rel, File: rel})
	}
	refs = append(refs, ccContractBlobs(t)...)
	fired := map[string]bool{}
	for _, ref := range refs {
		snap := ccLoadSnapshot(t, ref)
		ref.Findings = map[string][]Finding{}
		for name, catalog := range catalogs {
			findings := Evaluate(snap, catalog)
			if findings == nil {
				findings = []Finding{}
			}
			ref.Findings[name] = findings
			if name == "built-in" {
				for _, f := range findings {
					fired[f.RuleID] = true
				}
			}
		}
		out.Snapshots = append(out.Snapshots, ref)
	}
	for _, r := range builtins {
		if !fired[r.ID] {
			t.Errorf("built-in rule %s fires for no crosscheck snapshot; add a fixture under %s", r.ID, filepath.Join(dir, "snapshots"))
			continue
		}
		out.Fired = append(out.Fired, r.ID)
	}
	sort.Strings(out.Fired)
	ccWrite(t, filepath.Join(dir, "findings.json"), out)
}
