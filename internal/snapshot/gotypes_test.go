package snapshot

import (
	"bytes"
	"encoding"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"strings"
	"testing"
)

var updateGoTypes = flag.Bool("update-go-types", false, "rewrite crates/store/src/snapshot/go_types.json from the Snapshot type")

const goTypesPath = "../../crates/store/src/snapshot/go_types.json"

// goType is one Go type reachable from Snapshot as encoding/json decodes into
// it. The Rust snapshot loader walks a stored blob against these to report a
// wrongly typed value with Go's UnmarshalTypeError text.
type goType struct {
	// Go is reflect.Type.String(), the type an UnmarshalTypeError names.
	Go string `json:"go"`
	// Kind is bool, int, uint, float, string, slice, array, map, struct,
	// pointer, interface, unmarshaler (json.Unmarshaler) or text_unmarshaler.
	Kind string `json:"kind"`
	// Bits is the size of an int, uint or float.
	Bits int `json:"bits,omitempty"`
	// Name is a struct's reflect.Type.Name(), the struct an error names.
	Name string `json:"name,omitempty"`
	// Methods is an interface's method count: only `any` takes every value.
	Methods int `json:"methods,omitempty"`
	// Elem and Key index Types.
	Elem   *int      `json:"elem,omitempty"`
	Key    *int      `json:"key,omitempty"`
	Fields []goField `json:"fields,omitempty"`
}

// goField is a struct field as encoding/json resolves it: its JSON name, its
// type and the embedded struct fields it is promoted through.
type goField struct {
	JSON string   `json:"json"`
	Type int      `json:"type"`
	Via  []string `json:"via,omitempty"`
}

type goTypeTable struct {
	byType map[reflect.Type]int
	types  []goType
}

var (
	jsonUnmarshaler = reflect.TypeFor[json.Unmarshaler]()
	textUnmarshaler = reflect.TypeFor[encoding.TextUnmarshaler]()
)

func implements(t, iface reflect.Type) bool {
	return t.Implements(iface) || reflect.PointerTo(t).Implements(iface)
}

func (g *goTypeTable) index(t *testing.T, rt reflect.Type) int {
	if i, ok := g.byType[rt]; ok {
		return i
	}
	i := len(g.types)
	g.byType[rt] = i
	g.types = append(g.types, goType{Go: rt.String()})
	gt := goType{Go: rt.String()}
	switch {
	case rt.Kind() != reflect.Pointer && implements(rt, jsonUnmarshaler):
		gt.Kind = "unmarshaler"
	case rt.Kind() != reflect.Pointer && implements(rt, textUnmarshaler):
		gt.Kind = "text_unmarshaler"
	default:
		g.describe(t, rt, &gt)
	}
	g.types[i] = gt
	return i
}

func (g *goTypeTable) describe(t *testing.T, rt reflect.Type, gt *goType) {
	ref := func(r reflect.Type) *int { i := g.index(t, r); return &i }
	switch rt.Kind() {
	case reflect.Bool:
		gt.Kind = "bool"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		gt.Kind, gt.Bits = "int", rt.Bits()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		gt.Kind, gt.Bits = "uint", rt.Bits()
	case reflect.Float32, reflect.Float64:
		gt.Kind, gt.Bits = "float", rt.Bits()
	case reflect.String:
		gt.Kind = "string"
	case reflect.Slice:
		gt.Kind, gt.Elem = "slice", ref(rt.Elem())
	case reflect.Array:
		gt.Kind, gt.Elem = "array", ref(rt.Elem())
	case reflect.Map:
		gt.Kind, gt.Key, gt.Elem = "map", ref(rt.Key()), ref(rt.Elem())
	case reflect.Pointer:
		gt.Kind, gt.Elem = "pointer", ref(rt.Elem())
	case reflect.Interface:
		gt.Kind, gt.Methods = "interface", rt.NumMethod()
	case reflect.Struct:
		gt.Kind, gt.Name = "struct", rt.Name()
		gt.Fields = g.fields(t, rt, nil)
	default:
		t.Fatalf("%v: encoding/json cannot decode a %v", rt, rt.Kind())
	}
}

// fields lists rt's JSON fields in declaration order, embedded structs'
// fields promoted in place. It fails on the name conflicts encoding/json
// resolves by depth, which no snapshot type has.
func (g *goTypeTable) fields(t *testing.T, rt reflect.Type, via []string) []goField {
	var out []goField
	for i := range rt.NumField() {
		f := rt.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if strings.Contains(","+opts+",", ",string,") {
			t.Fatalf("%v.%s: the ,string option is not modelled", rt, f.Name)
		}
		ft := f.Type
		if f.Anonymous {
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if !f.IsExported() && ft.Kind() != reflect.Struct {
				continue
			}
			if name == "" && ft.Kind() == reflect.Struct {
				if f.Type.Kind() == reflect.Pointer {
					t.Fatalf("%v.%s: embedded struct pointers are not modelled", rt, f.Name)
				}
				out = append(out, g.fields(t, ft, append(append([]string(nil), via...), f.Name))...)
				continue
			}
		} else if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out = append(out, goField{JSON: name, Type: g.index(t, f.Type), Via: via})
	}
	if via == nil {
		seen := map[string]bool{}
		for _, f := range out {
			if seen[f.JSON] {
				t.Fatalf("%v: field %q is promoted twice; encoding/json's dominance rule is not modelled", rt, f.JSON)
			}
			seen[f.JSON] = true
		}
	}
	return out
}

// TestGoTypesUpToDate keeps the Rust loader's copy of Snapshot's decode
// shape in step with the Go types. Regenerate with
// `go test ./internal/snapshot -run TestGoTypesUpToDate -update-go-types`.
func TestGoTypesUpToDate(t *testing.T) {
	g := &goTypeTable{byType: map[reflect.Type]int{}}
	g.index(t, reflect.TypeFor[Snapshot]())
	var buf bytes.Buffer
	buf.WriteString("[\n")
	for i, gt := range g.types {
		line, err := json.Marshal(gt)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(line)
		if i < len(g.types)-1 {
			buf.WriteByte(',')
		}
		buf.WriteByte('\n')
	}
	buf.WriteString("]\n")
	if *updateGoTypes {
		if err := os.WriteFile(goTypesPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(goTypesPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, buf.Bytes()) {
		t.Errorf("%s is stale: rerun with -update-go-types", goTypesPath)
	}
}

var updateDecodeErrors = flag.Bool("update-decode-errors", false, "rewrite crates/store/src/snapshot/go_decode_errors.json")

const decodeErrorsPath = "../../crates/store/src/snapshot/go_decode_errors.json"

// decodeErrorCase is a stored blob and the error json.Unmarshal into a
// Snapshot returns for it ("" when it decodes). The Rust loader's walk over
// go_types.json must produce the same text.
type decodeErrorCase struct {
	In  string `json:"in"`
	Err string `json:"err"`
}

var decodeErrorInputs = []string{
	`null`, `{}`, `{"unknown":5,"host":null,"apps":null}`,
	``, `{`, `nul`, `[1,2]`, `5`, `"x"`, `true`, `{"id":"a"} x`,
	`{"id":5}`, `{"ID":5}`, `{"id":true}`, `{"id":[]}`, `{"id":{}}`,
	`{"kind":5}`, `{"tag":1.5}`,
	`{"id":5,"kind":6}`, `{"kind":6,"id":5}`,
	`{"host":"x"}`, `{"host":[]}`, `{"host":{"cpu_cores":"12"}}`, `{"host":{"cpu_cores":1.5}}`,
	`{"host":{"cpu_cores":1e3}}`, `{"host":{"cpu_cores":99999999999999999999}}`,
	`{"host":{"ram_bytes":-1}}`, `{"host":{"ram_bytes":18446744073709551616}}`, `{"host":{"ram_bytes":-0}}`,
	`{"host":{"memory":{"swap":{"used_bytes":"1"}}}}`,
	`{"host_facts":{"uptime":"1s"}}`, `{"host_facts":{"load_averages":{"one_minute":"x"}}}`,
	`{"host_facts":{"load_averages":{"one_minute":1e400}}}`,
	`{"host_facts":{"recent_reboots":[{"previous_shutdown_cause":"5"}]}}`,
	`{"apps":5}`, `{"apps":{}}`, `{"apps":[5]}`, `{"apps":[null,{"Path":5}]}`, `{"apps":[{"path":true}]}`,
	`{"apps":[{"ObjC":{"PrincipalClass":5}}]}`, `{"apps":[{"ObjC":"x"}]}`,
	`{"processes":[{"pid":"x"}]}`, `{"processes":[{"pid":1},{"pid":2.5}]}`,
	`{"sysctls":5}`, `{"sysctls":{"a":5}}`, `{"sysctls":{"a":"b","c":[]}}`,
	`{"warnings":"x"}`, `{"warnings":[1]}`,
	`{"heap_dumps":[{"size_bytes":"x"}]}`, `{"heap_dumps":[{"pid":"1","size_bytes":"x"}]}`,
	`{"taken_at":5}`, `{"taken_at":null}`, `{"taken_at":"2026-11-20T09:00:00Z"}`, `{"taken_at":{}}`,
	`{"id":5,"taken_at":5}`, `{"id":5,"taken_at":"2026-11-20T09:00:00Z"}`,
	`{"taken_at":"2026-11-20T09:00:00\u005A"}`, `{"taken_at":"\u0032026-11-20T09:00:00Z"}`,
	`{"taken_at":"2026-11-20T09:00:00z"}`, `{"taken_at":"2026-11-20T09:00:00.5z"}`,
	`{"id":5,"taken_at":"2026-11-20T09:00:00\u005A"}`, `{"id":5,"taken_at":"2026-11-20T09:00:00z"}`,
	`{"storage":{"volumes":[{"snapshots":[{"kind":true}]}]}}`,
	`{"storage":{"volumes":[{"snapshots":[{"kind":"tm_local"},{"kind":3}]}]}}`,
	`{"storage":{"volumes":[{"snapshots":[{"kind":1.5}]}]}}`,
	`{"id":5,"storage":{"volumes":[{"snapshots":[{"kind":{}}]}]}}`,
	`{"storage":{"spotlight":[{"status":[]}]}}`,
	`{"jvms":[{"pid":"1"}]}`, `{"runtime_telemetry":[{"pid":"1"}]}`,
	`{"jvm_history":[{"pid":"1"}]}`, `{"fd_history":{}}`,
}

func TestGoDecodeErrorsUpToDate(t *testing.T) {
	cases := make([]decodeErrorCase, 0, len(decodeErrorInputs))
	for _, in := range decodeErrorInputs {
		var s Snapshot
		c := decodeErrorCase{In: in}
		if err := json.Unmarshal([]byte(in), &s); err != nil {
			c.Err = err.Error()
		}
		cases = append(cases, c)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cases); err != nil {
		t.Fatal(err)
	}
	if *updateDecodeErrors {
		if err := os.WriteFile(decodeErrorsPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(decodeErrorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, buf.Bytes()) {
		t.Errorf("%s is stale: rerun with -update-decode-errors", decodeErrorsPath)
	}
}
