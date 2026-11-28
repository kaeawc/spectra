package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

// ctHeapHost is one recorded machine for the w6.2 JVM memory commands: files
// under root/ (the working directory while the command runs, so arguments
// are relative paths) and recorded jcmd answers.
type ctHeapHost struct {
	os      hostos.Kind
	files   map[string]string
	answers map[string]proc.Response
}

// ctHeapRecord runs `spectra <args>` against h from inside the case's root/
// and writes case kind/name. HOME points at a temp dir so nothing can reach
// the owner's spectra store, and the blob cache and artifact manifest are off.
func ctHeapRecord(t *testing.T, kind, name string, h ctHeapHost, args []string) {
	t.Helper()
	c := contracttest.New(t, kind, name)
	root := t.TempDir()
	if len(h.files) > 0 {
		root = caseRoot(t, c, h.files)
	}
	fake := proc.NewFake()
	for k, r := range h.answers {
		parts := strings.Split(k, "\x00")
		fake.OnExact(parts[0], parts[1:], r)
	}
	rec := &contracttest.Recorder{Inner: fake}
	run := ctJVMRunner(rec)
	now := contractProcTime(t)

	origEnv, origNMT := defaultJVMReadEnv, defaultNMTEnv
	origCache, origArtifacts, origLocal := cacheStores, artifactRecorder, time.Local
	defer func() {
		defaultJVMReadEnv, defaultNMTEnv = origEnv, origNMT
		cacheStores, artifactRecorder, time.Local = origCache, origArtifacts, origLocal
	}()
	cacheStores, artifactRecorder = nil, nil
	time.Local = time.FixedZone("TEST", contractProcTZ)
	defaultJVMReadEnv = func() jvmReadEnv {
		return jvmReadEnv{stdout: os.Stdout, stderr: os.Stderr, run: run, now: func() time.Time { return now.In(time.Local) }}
	}
	defaultNMTEnv = func() nmtEnv {
		return nmtEnv{stdout: os.Stdout, stderr: os.Stderr, run: run, readFile: os.ReadFile}
	}
	restore := hostos.SetForTest(h.os)
	defer restore()
	env := map[string]string{"HOME": "/Users/user", "PATH": "/usr/bin:/bin"}
	c.Input(t, map[string]any{"args": args, "os": h.os.String(), "env": env, "now": contractProcNow, "tz_offset": contractProcTZ})
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	var code int
	stdout, stderr := captureStdio(t, func() {
		if err := os.Chdir(root); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chdir(wd) }()
		code = dispatch(args)
	})
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	rec.SaveSorted(t, c)
}

// ctHeapHPROF builds an .hprof stream: STRING/LOAD_CLASS records up front and
// one HEAP DUMP SEGMENT of class dumps, instances, arrays and roots.
type ctHeapHPROF struct {
	idSize  int
	head    bytes.Buffer
	seg     bytes.Buffer
	nextStr uint64
}

func newCtHeapHPROF(idSize int) *ctHeapHPROF {
	d := &ctHeapHPROF{idSize: idSize, nextStr: 500}
	d.head.WriteString("JAVA PROFILE 1.0.2\x00")
	_ = binary.Write(&d.head, binary.BigEndian, uint32(idSize))
	_ = binary.Write(&d.head, binary.BigEndian, uint64(0))
	return d
}

func (d *ctHeapHPROF) id(w *bytes.Buffer, v uint64) {
	if d.idSize == 4 {
		_ = binary.Write(w, binary.BigEndian, uint32(v)) // #nosec G115 -- fixture ids fit
		return
	}
	_ = binary.Write(w, binary.BigEndian, v)
}

func (d *ctHeapHPROF) u4(w *bytes.Buffer, v uint32) { _ = binary.Write(w, binary.BigEndian, v) }

func (d *ctHeapHPROF) record(tag byte, body []byte) {
	d.head.WriteByte(tag)
	d.u4(&d.head, 0)
	d.u4(&d.head, uint32(len(body))) // #nosec G115 -- fixtures are small
	d.head.Write(body)
}

// class declares class id named name (slash form) with instance layout
// [int, object, object], object statics after one int static, and a sticky
// root, as the internal/heap tests' synthDump does.
func (d *ctHeapHPROF) class(id uint64, name string, instSize uint32, statics ...uint64) {
	d.nextStr++
	var s bytes.Buffer
	d.id(&s, d.nextStr)
	s.WriteString(name)
	d.record(0x01, s.Bytes())
	var lc bytes.Buffer
	d.u4(&lc, uint32(id)) // #nosec G115 -- fixture ids fit
	d.id(&lc, id)
	d.u4(&lc, 0)
	d.id(&lc, d.nextStr)
	d.record(0x02, lc.Bytes())
	d.seg.WriteByte(0x20)
	d.id(&d.seg, id)
	d.u4(&d.seg, 0)
	for i := 0; i < 6; i++ {
		d.id(&d.seg, 0)
	}
	d.u4(&d.seg, instSize)
	_ = binary.Write(&d.seg, binary.BigEndian, uint16(0))
	_ = binary.Write(&d.seg, binary.BigEndian, uint16(len(statics)+1)) // #nosec G115 -- small
	d.id(&d.seg, 0)
	d.seg.WriteByte(10) // int
	d.u4(&d.seg, 42)
	for _, ref := range statics {
		d.id(&d.seg, 0)
		d.seg.WriteByte(2) // object
		d.id(&d.seg, ref)
	}
	_ = binary.Write(&d.seg, binary.BigEndian, uint16(3))
	for _, ft := range []byte{10, 2, 2} {
		d.id(&d.seg, 0)
		d.seg.WriteByte(ft)
	}
	d.root(0x05, id)
}

// obj is an instance of class with up to two references.
func (d *ctHeapHPROF) obj(id, class uint64, refs ...uint64) {
	var data bytes.Buffer
	data.Write([]byte{0, 0, 0, 7})
	for i := 0; i < 2; i++ {
		var ref uint64
		if i < len(refs) {
			ref = refs[i]
		}
		d.id(&data, ref)
	}
	d.inst(id, class, data.Bytes())
}

func (d *ctHeapHPROF) inst(id, class uint64, data []byte) {
	d.seg.WriteByte(0x21)
	d.id(&d.seg, id)
	d.u4(&d.seg, 0)
	d.id(&d.seg, class)
	d.u4(&d.seg, uint32(len(data))) // #nosec G115 -- small
	d.seg.Write(data)
}

func (d *ctHeapHPROF) array(id, class uint64, elems ...uint64) {
	d.seg.WriteByte(0x22)
	d.id(&d.seg, id)
	d.u4(&d.seg, 0)
	d.u4(&d.seg, uint32(len(elems))) // #nosec G115 -- small
	d.id(&d.seg, class)
	for _, e := range elems {
		d.id(&d.seg, e)
	}
}

func (d *ctHeapHPROF) prim(id uint64, n uint32, typ byte, size int) {
	d.seg.WriteByte(0x23)
	d.id(&d.seg, id)
	d.u4(&d.seg, 0)
	d.u4(&d.seg, n)
	d.seg.WriteByte(typ)
	d.seg.Write(make([]byte, int(n)*size))
}

// root writes a ROOT_* sub-record: the object id, then its u4 fields (a JNI
// global gets its extra ref id).
func (d *ctHeapHPROF) root(tag byte, id uint64, u4s ...uint32) {
	d.seg.WriteByte(tag)
	d.id(&d.seg, id)
	if tag == 0x01 {
		d.id(&d.seg, 0)
	}
	for _, v := range u4s {
		d.u4(&d.seg, v)
	}
}

func (d *ctHeapHPROF) String() string {
	d.record(0x1C, d.seg.Bytes())
	d.record(0x2C, nil)
	return d.head.String()
}

// ctHeapCache is internal/heap's static-cache leak: class Cache --static-->
// map -> Entry[50] -> entry -> byte[1000], plus 20 rooted noise objects.
func ctHeapCache(idSize int) string {
	d := newCtHeapHPROF(idSize)
	d.class(1, "com/acme/Cache", 0, 100)
	d.class(2, "com/acme/Map", 24)
	d.class(3, "com/acme/Entry", 16)
	d.class(4, "[Lcom/acme/Entry;", 0)
	d.class(5, "com/acme/Noise", 8)
	d.obj(100, 2, 101)
	var entries []uint64
	for i := uint64(0); i < 50; i++ {
		entries = append(entries, 200+i)
		d.obj(200+i, 3, 300+i)
		d.prim(300+i, 1000, 8, 1)
	}
	d.array(101, 4, entries...)
	for i := uint64(0); i < 20; i++ {
		d.obj(500+i, 5)
		d.root(0x01, 500+i)
	}
	return d.String()
}

// ctHeapSessions is 30 separately rooted sessions each holding a 1000-byte
// buffer: no one reaches the threshold, together they are a class suspect.
func ctHeapSessions() string {
	d := newCtHeapHPROF(8)
	d.class(1, "com/acme/Session", 32)
	d.class(2, "com/acme/Small", 8)
	for i := uint64(0); i < 30; i++ {
		d.obj(100+i, 1, 200+i)
		d.prim(200+i, 1000, 8, 1)
		d.root(0x01, 100+i)
	}
	d.obj(400, 2)
	d.root(0x01, 400)
	return d.String()
}

// ctHeapRoots (4-byte ids) exercises root kinds, thread attribution, a
// shorter frame path and a longer static path to one target, equal-size
// ties, and one instance of a class with no class dump.
func ctHeapRoots() string {
	d := newCtHeapHPROF(4)
	for i, name := range []string{"A", "B", "C", "D", "E"} {
		d.class(uint64(i+1), "com/acme/"+name, 16)
	}
	d.class(9, "com/acme/Holder", 0, 20)
	d.obj(20, 1, 21)
	d.obj(21, 2, 22)
	d.obj(22, 3, 23)
	d.obj(23, 4)
	d.obj(30, 5, 23)
	d.obj(50, 2)
	d.obj(60, 1)
	d.obj(61, 1)
	d.root(0x03, 30, 7, 0) // java frame of thread serial 7
	d.root(0x08, 50, 7, 1) // thread object, serial 7
	d.root(0x04, 60, 7)    // native stack
	d.root(0x02, 61, 9, 0) // JNI local of an unknown thread
	d.root(0x07, 61)       // monitor used
	d.inst(70, 99, []byte{0, 0, 0, 0})
	d.root(0x01, 70)
	return d.String()
}

func ctHeapEmpty() string {
	d := newCtHeapHPROF(8)
	d.head.WriteByte(0x2C)
	d.u4(&d.head, 0)
	d.u4(&d.head, 0)
	return d.head.String()
}

func ctHeapTruncated() string {
	d := newCtHeapHPROF(8)
	d.head.WriteByte(0x1C)
	d.u4(&d.head, 0)
	d.u4(&d.head, 64)
	d.head.WriteByte(0x05)
	d.id(&d.head, 1)
	return d.head.String()
}

func ctHeapReadFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- a test temp file
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// ctHeapFiles is the dump and histogram tree every heap case reads from.
func ctHeapFiles(t *testing.T) map[string]string {
	return map[string]string{
		"dumps/widget5.hprof":   ctHeapReadFile(t, writeHPROF(t, "w5.hprof", 5)),
		"dumps/widget105.hprof": ctHeapReadFile(t, writeHPROF(t, "w105.hprof", 105)),
		"dumps/leak.hprof":      ctHeapReadFile(t, writeLeakHPROF(t)),
		"dumps/cache.hprof":     ctHeapCache(8),
		"dumps/cache4.hprof":    ctHeapCache(4),
		"dumps/sessions.hprof":  ctHeapSessions(),
		"dumps/roots.hprof":     ctHeapRoots(),
		"dumps/empty.hprof":     ctHeapEmpty(),
		"dumps/truncated.hprof": ctHeapTruncated(),
		"dumps/bad.hprof":       "not an hprof file",
		"hist/before.txt":       histBefore,
		"hist/after.txt":        histAfter,
		"hist/bad.txt":          " num     #instances         #bytes  class name\n   1:  x  64  a.B\n",
		"hist/empty.txt":        "nothing here\n",
		"subdir/README.txt":     "a directory\n",
	}
}

const ctHeapHistogram = `4012:
 num     #instances         #bytes  class name (module)
-------------------------------------------------------
   1:          3210        1048576  [B (java.base@21.0.6)
   2:           120          40960  java.lang.String (java.base@21.0.6)
   3:            70          20480  com.example.Cache$Entry
   4:            70          20480  com.example.Session
   5:             1             16  java.lang.Object (java.base@21.0.6)
Total          3471        1130512
`

func ctHeapLive() ctHeapHost {
	return ctHeapHost{
		os: hostos.Darwin,
		answers: map[string]proc.Response{
			ctJVMKey("jcmd", "4012", "GC.class_histogram"): ctJVMOut(ctHeapHistogram),
			ctJVMKey("jcmd", "4013", "GC.class_histogram"): ctJVMOut("4013:\n   1:  2  64  a.B\n   2:  x  64  a.C\n"),
			ctJVMKey("jcmd", "4014", "GC.class_histogram"): ctJVMOut("4014:\n"),
			ctJVMKey("jcmd", "999", "GC.class_histogram"):  ctJVMExit(1, "999:\nNo such process\n"),
			ctJVMKey("jcmd", "998", "GC.class_histogram"):  ctJVMNotFound("jcmd"),
		},
	}
}

// TestContractJVMHeapHistogramCases records `spectra jvm heap-histogram`: the
// raw capture, JSON, ranked suspects, failing and missing jcmd, an unparsable
// row, compare over saved text and .hprof captures, and flag errors.
func TestContractJVMHeapHistogramCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("HOME", t.TempDir())
	files := ctHeapHost{os: hostos.Darwin, files: ctHeapFiles(t)}
	for name, tc := range map[string]struct {
		h    ctHeapHost
		args []string
	}{
		"raw":                  {ctHeapLive(), []string{"4012"}},
		"json":                 {ctHeapLive(), []string{"--json", "4012"}},
		"json-suspects":        {ctHeapLive(), []string{"--json", "--suspects", "2", "4012"}},
		"text-suspects":        {ctHeapLive(), []string{"--suspects", "3", "4012"}},
		"json-empty":           {ctHeapLive(), []string{"--json", "4014"}},
		"json-bad-row":         {ctHeapLive(), []string{"--json", "4013"}},
		"raw-gone":             {ctHeapLive(), []string{"999"}},
		"json-gone":            {ctHeapLive(), []string{"--json", "999"}},
		"raw-no-jcmd":          {ctHeapLive(), []string{"998"}},
		"text-suspects-gone":   {ctHeapLive(), []string{"--suspects", "1", "999"}},
		"flag-help":            {ctHeapLive(), []string{"-h"}},
		"flag-unknown":         {ctHeapLive(), []string{"--nope", "4012"}},
		"flag-no-pid":          {ctHeapLive(), nil},
		"flag-two-pids":        {ctHeapLive(), []string{"1", "2"}},
		"flag-bad-pid":         {ctHeapLive(), []string{"x1"}},
		"flag-bad-suspects":    {ctHeapLive(), []string{"--suspects", "many", "1"}},
		"compare-text":         {files, []string{"compare", "hist/before.txt", "hist/after.txt"}},
		"compare-json":         {files, []string{"compare", "--json", "hist/before.txt", "hist/after.txt"}},
		"compare-suspects-1":   {files, []string{"compare", "--suspects", "1", "hist/before.txt", "hist/after.txt"}},
		"compare-suspects-0":   {files, []string{"compare", "--json", "--suspects", "0", "hist/before.txt", "hist/after.txt"}},
		"compare-shrink":       {files, []string{"compare", "hist/after.txt", "hist/before.txt"}},
		"compare-hprof":        {files, []string{"compare", "--json", "dumps/widget5.hprof", "dumps/widget105.hprof"}},
		"compare-mixed":        {files, []string{"compare", "hist/before.txt", "dumps/widget105.hprof"}},
		"compare-empty":        {files, []string{"compare", "--json", "hist/empty.txt", "hist/empty.txt"}},
		"compare-bad-row":      {files, []string{"compare", "hist/bad.txt", "hist/after.txt"}},
		"compare-bad-hprof":    {files, []string{"compare", "hist/before.txt", "dumps/truncated.hprof"}},
		"compare-missing":      {files, []string{"compare", "hist/before.txt", "hist/nope.txt"}},
		"compare-directory":    {files, []string{"compare", "subdir", "hist/after.txt"}},
		"compare-flag-one":     {files, []string{"compare", "hist/before.txt"}},
		"compare-flag-help":    {files, []string{"compare", "-h"}},
		"compare-flag-unknown": {files, []string{"compare", "--top", "1", "a", "b"}},
	} {
		ctHeapRecord(t, "jvm-heap-histogram", name, tc.h, append([]string{"jvm", "heap-histogram"}, tc.args...))
	}
}

// TestContractJVMHeapHPROFCases records `spectra jvm heap-hprof`: class
// histograms and compares of saved dumps, retained sizes, leak suspects
// (object and class suspects, thresholds), paths to GC roots by id and
// class, an unresolved-instance note, parse errors, and every flag rule.
func TestContractJVMHeapHPROFCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("HOME", t.TempDir())
	h := ctHeapHost{os: hostos.Darwin, files: ctHeapFiles(t)}
	cases := map[string][]string{
		"text":                      {"dumps/widget5.hprof"},
		"json":                      {"--json", "dumps/cache.hprof"},
		"text-suspects-2":           {"--suspects", "2", "dumps/cache.hprof"},
		"text-suspects-0":           {"--suspects", "0", "dumps/roots.hprof"},
		"json-empty":                {"--json", "dumps/empty.hprof"},
		"compare-text":              {"compare", "dumps/widget5.hprof", "dumps/widget105.hprof"},
		"compare-json":              {"compare", "--json", "dumps/widget5.hprof", "dumps/widget105.hprof"},
		"compare-none":              {"compare", "dumps/widget105.hprof", "dumps/widget5.hprof"},
		"compare-missing":           {"compare", "dumps/widget5.hprof", "dumps/nope.hprof"},
		"compare-text-capture":      {"compare", "hist/before.txt", "dumps/widget5.hprof"},
		"compare-flag-one":          {"compare", "dumps/widget5.hprof"},
		"retained-text":             {"--retained", "dumps/cache.hprof"},
		"retained-json":             {"--retained", "--json", "dumps/roots.hprof"},
		"retained-suspects-3":       {"--retained", "--suspects", "3", "dumps/cache4.hprof"},
		"leaks-text":                {"--leak-suspects", "dumps/cache.hprof"},
		"leaks-json":                {"--leak-suspects", "--json", "dumps/cache4.hprof"},
		"leaks-leak-text":           {"--leak-suspects", "dumps/leak.hprof"},
		"leaks-leak-json":           {"--leak-suspects", "--json", "--threshold", "50", "dumps/leak.hprof"},
		"leaks-sessions-text":       {"--leak-suspects", "dumps/sessions.hprof"},
		"leaks-sessions-json":       {"--leak-suspects", "--json", "dumps/sessions.hprof"},
		"leaks-none":                {"--leak-suspects", "--threshold", "100", "dumps/cache.hprof"},
		"leaks-none-json":           {"--leak-suspects", "--json", "--threshold", "99.5", "dumps/roots.hprof"},
		"leaks-file-issues-none":    {"--leak-suspects", "--file-issues", "--json", "--threshold", "100", "dumps/cache.hprof"},
		"leaks-empty":               {"--leak-suspects", "dumps/empty.hprof"},
		"leaks-suspects-1":          {"--leak-suspects", "--suspects", "1", "--threshold", "1", "dumps/roots.hprof"},
		"paths-id-text":             {"--paths", "0x65", "dumps/leak.hprof"},
		"paths-class-json":          {"--paths", "com.acme.Holder", "--json", "dumps/leak.hprof"},
		"paths-max-2":               {"--paths", "0x17", "--max-paths", "2", "dumps/roots.hprof"},
		"paths-threads":             {"--paths", "com.acme.A", "--max-paths", "5", "dumps/roots.hprof"},
		"paths-threads-json":        {"--paths", "com.acme.A", "--json", "--max-paths", "5", "dumps/roots.hprof"},
		"paths-decimal":             {"--paths", "23", "dumps/roots.hprof"},
		"paths-underscore":          {"--paths", "0x1_7", "dumps/roots.hprof"},
		"paths-octal":               {"--paths", "027", "dumps/roots.hprof"},
		"paths-unreachable":         {"--paths", "com.acme.Entry", "dumps/leak.hprof"},
		"paths-missing":             {"--paths", "com.acme.Missing", "dumps/leak.hprof"},
		"paths-unresolved-missing":  {"--paths", "com.acme.Nope", "dumps/roots.hprof"},
		"parse-missing":             {"dumps/nope.hprof"},
		"parse-bad":                 {"--json", "dumps/bad.hprof"},
		"parse-truncated":           {"dumps/truncated.hprof"},
		"parse-directory":           {"subdir"},
		"retained-missing":          {"--retained", "dumps/nope.hprof"},
		"retained-bad":              {"--retained", "dumps/bad.hprof"},
		"retained-truncated":        {"--retained", "dumps/truncated.hprof"},
		"retained-directory":        {"--retained", "subdir"},
		"mode-retained-leaks":       {"--retained", "--leak-suspects", "a.hprof"},
		"mode-leaks-paths":          {"--leak-suspects", "--paths", "0x1", "a.hprof"},
		"mode-file-issues-alone":    {"--file-issues", "a.hprof"},
		"mode-threshold-zero":       {"--leak-suspects", "--threshold", "0", "a.hprof"},
		"mode-threshold-over":       {"--leak-suspects", "--threshold", "100.5", "a.hprof"},
		"mode-max-paths-zero":       {"--paths", "0x1", "--max-paths", "0", "a.hprof"},
		"mode-retained-threshold":   {"--retained", "--threshold", "20", "a.hprof"},
		"mode-paths-threshold":      {"--paths", "0x1", "--threshold", "20", "a.hprof"},
		"mode-max-paths-alone":      {"--max-paths", "5", "a.hprof"},
		"mode-leaks-max-paths":      {"--leak-suspects", "--max-paths", "5", "a.hprof"},
		"mode-threshold-default":    {"--threshold", "10", "a.hprof"},
		"flag-help":                 {"-h"},
		"flag-unknown":              {"--nope", "a.hprof"},
		"flag-no-file":              nil,
		"flag-two-files":            {"a.hprof", "b.hprof"},
		"flag-bad-threshold":        {"--leak-suspects", "--threshold", "lots", "a.hprof"},
		"flag-usage-before-mode":    {"--retained", "--leak-suspects"},
		"compare-flag-help":         {"compare", "-h"},
		"compare-flag-bad-suspects": {"compare", "--suspects", "x", "a", "b"},
	}
	for name, args := range cases {
		ctHeapRecord(t, "jvm-heap-hprof", name, h, append([]string{"jvm", "heap-hprof"}, args...))
	}
}

// TestContractJVMDominatorsCases records `spectra jvm dominators`: retained
// sizes in JSON and text, --top limits (0 is all), a dump without objects,
// an unresolved-instance note, parse errors and flag errors.
func TestContractJVMDominatorsCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("HOME", t.TempDir())
	h := ctHeapHost{os: hostos.Darwin, files: ctHeapFiles(t)}
	linux := h
	linux.os = hostos.Linux
	for name, tc := range map[string]struct {
		h    ctHeapHost
		args []string
	}{
		"text":           {h, []string{"dumps/cache.hprof"}},
		"json":           {h, []string{"--json", "dumps/cache.hprof"}},
		"text-linux":     {linux, []string{"dumps/leak.hprof"}},
		"json-top-1":     {h, []string{"--json", "--top", "1", "dumps/leak.hprof"}},
		"text-top-0":     {h, []string{"--top", "0", "dumps/roots.hprof"}},
		"json-top-0":     {h, []string{"--json", "--top", "0", "dumps/roots.hprof"}},
		"text-sessions":  {h, []string{"--top", "4", "dumps/sessions.hprof"}},
		"json-empty":     {h, []string{"--json", "dumps/empty.hprof"}},
		"text-empty":     {h, []string{"dumps/empty.hprof"}},
		"text-widgets":   {h, []string{"dumps/widget105.hprof"}},
		"missing":        {h, []string{"dumps/nope.hprof"}},
		"bad":            {h, []string{"dumps/bad.hprof"}},
		"directory":      {h, []string{"subdir"}},
		"flag-top-neg":   {h, []string{"--top", "-1", "a.hprof"}},
		"flag-top-neg-0": {h, []string{"--top", "-1"}},
		"flag-help":      {h, []string{"-h"}},
		"flag-unknown":   {h, []string{"--nope", "a.hprof"}},
		"flag-no-file":   {h, nil},
		"flag-two-files": {h, []string{"a.hprof", "b.hprof"}},
		"flag-bad-top":   {h, []string{"--top", "ten", "a.hprof"}},
	} {
		ctHeapRecord(t, "jvm-dominators", name, tc.h, append([]string{"jvm", "dominators"}, tc.args...))
	}
}

const ctGCLogSample = `[0.100s][info][gc] GC(0) Pause Young (Normal) (G1 Evacuation Pause) 25M->5M(256M) 4.123ms
[0.050s][info][gc,start] GC(0) Pause Young (Normal)
[0.100s][info][gc,phases] GC(0)   Evacuate Collection Set: 3.0ms
[0.200s][info][gc] GC(1) Pause Young (Concurrent Start) (G1 Humongous Allocation) 60M->30M(256M) 6.500ms
[1.000s][info][gc] GC(2) Pause Full (System.gc()) 100M->40M(256M) 45.678ms
[2.000s][info][gc] GC(3) Pause Young (Allocation Failure) 200M->190M(256M) 12.000ms to-space exhausted
[2.500s][info][gc] GC(4) Pause Young (Normal) (G1 Evacuation Pause) 30M->6M(256M) 0.250ms
[3.000s][info][gc] GC(5) Pause Remark 512K->300K(1G) 1.05ms
[3.100s][info][gc] GC(6) Pause Cleanup 2G->1G(4G) 0.35ms
[3.200s][info][gc] GC(7) Pause Mixed (G1 Evacuation Pause) 300M->200M(1G) 8.125ms
[3.300s][info][gc] GC(8) Pause Full (System.gc()) 1G->512M(1G) 45.678ms
random unrelated line
`

func ctGCLogHost(osKind hostos.Kind) ctHeapHost {
	return ctHeapHost{os: osKind, files: map[string]string{
		"gc.log":           ctGCLogSample,
		"logs/crlf.log":    "[0.1s][info][gc] GC(0) Pause Young (G1 Evacuation Pause) 25M->5M(256M) 4.0ms\r\n[1.0s][info][gc] GC(1) Pause Full (System.gc()) 100M->40M(256M) 45.0ms\r\n",
		"logs/empty.log":   "no gc lines here\n",
		"logs/odd.log":     "GC(4) Pause Remark\nGC(5) Pause Weird 7.5ms\nGC(99999999999999999999) Pause Cleanup 1ms\nGC(6) Pause Young (Evacuation Failure) 9B->1B(4096B) 2.5ms tail\n",
		"logs/nolf.log":    "[0.1s][info][gc] GC(0) Pause Young (G1 Evacuation Pause) 25M->5M(256M) 0.05ms",
		"logs/README.txt":  "a directory of logs\n",
		"logs/unicode.log": "[0.1s][info][gc] GC(0) Pause Young (G1 Évacuation <Pause> & more) 25M->5M(256M) 1.5ms\n",
	}}
}

// TestContractJVMGCLogCases records `spectra jvm gc-log` on unified GC logs
// (G1 pause kinds, causes, units, CRLF, no trailing newline, odd lines, a
// directory, a missing file) on macOS and Linux, JSON and text, and its flag
// errors.
func TestContractJVMGCLogCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("HOME", t.TempDir())
	for name, tc := range map[string]struct {
		os   hostos.Kind
		args []string
	}{
		"text":           {hostos.Darwin, []string{"gc.log"}},
		"json":           {hostos.Darwin, []string{"--json", "gc.log"}},
		"text-linux":     {hostos.Linux, []string{"gc.log"}},
		"json-linux":     {hostos.Linux, []string{"--json", "./gc.log"}},
		"text-crlf":      {hostos.Darwin, []string{"logs/crlf.log"}},
		"json-crlf":      {hostos.Darwin, []string{"--json", "logs/crlf.log"}},
		"text-empty":     {hostos.Darwin, []string{"logs/empty.log"}},
		"json-empty":     {hostos.Darwin, []string{"--json", "logs/empty.log"}},
		"text-odd":       {hostos.Darwin, []string{"logs/odd.log"}},
		"json-odd":       {hostos.Darwin, []string{"--json", "logs/odd.log"}},
		"text-nolf":      {hostos.Darwin, []string{"logs/nolf.log"}},
		"json-unicode":   {hostos.Darwin, []string{"--json", "logs/unicode.log"}},
		"text-unicode":   {hostos.Darwin, []string{"logs/unicode.log"}},
		"text-directory": {hostos.Darwin, []string{"logs"}},
		"json-directory": {hostos.Darwin, []string{"--json", "logs"}},
		"missing":        {hostos.Darwin, []string{"nope.log"}},
		"missing-json":   {hostos.Linux, []string{"--json", "logs/nope.log"}},
		"flag-help":      {hostos.Darwin, []string{"-h"}},
		"flag-unknown":   {hostos.Darwin, []string{"--nope", "gc.log"}},
		"flag-no-file":   {hostos.Darwin, nil},
		"flag-two-files": {hostos.Darwin, []string{"gc.log", "logs/crlf.log"}},
		"flag-after":     {hostos.Darwin, []string{"gc.log", "--json"}},
	} {
		ctHeapRecord(t, "jvm-gc-log", name, ctGCLogHost(tc.os), append([]string{"jvm", "gc-log"}, tc.args...))
	}
}

func ctNMTFixture(t *testing.T, name string) string {
	t.Helper()
	return ctHeapReadFile(t, filepath.Join("..", "..", "internal", "jvm", "testdata", name))
}

func ctNMTHost(t *testing.T, osKind hostos.Kind) ctHeapHost {
	t.Helper()
	off := ctJVMOut("4013:\nNative memory tracking is not enabled\n")
	detail17 := ctNMTFixture(t, "nmt_detail_jdk17.txt")
	sites := func(kib int) string {
		return fmt.Sprintf("\nVirtual memory map:\n\nDetails:\n\n[0x00007f0000000001] Foo::alloc()+0x10\n[0x00007f0000000002] Bar::run()+0x20\n                             (malloc=%dKB type=Other #3)\n\n[0x00007f0000000003]\n                             (mmap: reserved=%dKB, committed=%dKB Thread)\n\n", kib, kib*2, kib)
	}
	return ctHeapHost{
		os: osKind,
		files: map[string]string{
			"nmt/before.txt":   nmtSummaryBefore,
			"nmt/after.txt":    nmtSummaryAfter,
			"nmt/before-d.txt": nmtSummaryBefore + sites(100),
			"nmt/after-d.txt":  nmtSummaryAfter + sites(612),
			"nmt/detail17.txt": detail17,
			"nmt/detail21.txt": ctNMTFixture(t, "nmt_detail_jdk21.txt"),
			"nmt/diff.txt":     ctNMTFixture(t, "nmt_summary_diff_jdk17.txt"),
			"nmt/nototal.txt":  "123:\n\nNative Memory Tracking:\n\n-  Other (reserved=1KB, committed=1KB)\n",
			"nmt/bad.txt":      "not nmt output\n",
			"nmt/off.txt":      "123:\nNative memory tracking is not enabled\n",
			"nmt/total.txt":    "Total: reserved=10KB, committed=5KB\n",
		},
		answers: map[string]proc.Response{
			ctJVMKey("jcmd", "4012", "VM.native_memory", "summary"):      ctJVMOut(nmtSummaryAfter),
			ctJVMKey("jcmd", "4012", "VM.native_memory", "detail"):       ctJVMOut(detail17),
			ctJVMKey("jcmd", "4012", "VM.native_memory", "summary.diff"): ctJVMOut(ctNMTFixture(t, "nmt_summary_diff_jdk17.txt")),
			ctJVMKey("jcmd", "4012", "VM.native_memory", "baseline"):     ctJVMOut("4012:\nBaseline taken\n"),
			ctJVMKey("jcmd", "4015", "VM.native_memory", "detail"):       ctJVMOut(ctNMTFixture(t, "nmt_detail_jdk21.txt")),
			ctJVMKey("jcmd", "4015", "VM.native_memory", "summary.diff"): ctJVMOut("4015:\nNo baseline for comparison\n"),
			ctJVMKey("jcmd", "4016", "VM.native_memory", "detail"):       ctJVMOut("4016:\n\nNative Memory Tracking:\n\nTotal: reserved=10KB, committed=5KB\n"),
			ctJVMKey("jcmd", "4013", "VM.native_memory", "summary"):      off,
			ctJVMKey("jcmd", "4013", "VM.native_memory", "detail"):       off,
			ctJVMKey("jcmd", "4013", "VM.native_memory", "summary.diff"): off,
			ctJVMKey("jcmd", "4013", "VM.native_memory", "baseline"):     off,
			ctJVMKey("jcmd", "999", "VM.native_memory", "summary"):       ctJVMExit(1, "999:\nNo such process\n"),
			ctJVMKey("jcmd", "999", "VM.native_memory", "baseline"):      ctJVMExit(1, "999:\nNo such process\n"),
			ctJVMKey("jcmd", "998", "VM.native_memory", "detail"):        ctJVMNotFound("jcmd"),
		},
	}
}

// TestContractJVMNMTCases records `spectra jvm nmt`: summary, detail (JDK 17
// and 21), baseline and diff on recorded jcmd answers, NMT off, no baseline,
// failing and missing jcmd, compare over saved captures (summary, detail,
// mixed, summary.diff, missing Total, not NMT), and its usage errors.
func TestContractJVMNMTCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("HOME", t.TempDir())
	for name, tc := range map[string]struct {
		os   hostos.Kind
		args []string
	}{
		"summary-text":           {hostos.Darwin, []string{"4012"}},
		"summary-json":           {hostos.Darwin, []string{"--json", "4012"}},
		"summary-top-2":          {hostos.Darwin, []string{"--top", "2", "4012"}},
		"summary-top-0":          {hostos.Linux, []string{"--top", "0", "4012"}},
		"summary-off":            {hostos.Darwin, []string{"4013"}},
		"summary-gone":           {hostos.Darwin, []string{"--json", "999"}},
		"detail-text":            {hostos.Darwin, []string{"detail", "4012"}},
		"detail-json":            {hostos.Darwin, []string{"detail", "--json", "4012"}},
		"detail-top-2":           {hostos.Darwin, []string{"detail", "--top", "2", "4015"}},
		"detail-json-21":         {hostos.Linux, []string{"detail", "--json", "4015"}},
		"detail-no-sites":        {hostos.Darwin, []string{"detail", "4016"}},
		"detail-no-sites-json":   {hostos.Darwin, []string{"detail", "--json", "4016"}},
		"detail-off":             {hostos.Darwin, []string{"detail", "--json", "4013"}},
		"detail-no-jcmd":         {hostos.Darwin, []string{"detail", "998"}},
		"baseline":               {hostos.Darwin, []string{"baseline", "4012"}},
		"baseline-off":           {hostos.Darwin, []string{"baseline", "4013"}},
		"baseline-gone":          {hostos.Darwin, []string{"baseline", "999"}},
		"baseline-json-ignored":  {hostos.Darwin, []string{"baseline", "--json", "4012"}},
		"diff-text":              {hostos.Darwin, []string{"diff", "4012"}},
		"diff-json":              {hostos.Darwin, []string{"diff", "--json", "4012"}},
		"diff-top-1":             {hostos.Darwin, []string{"diff", "--top", "1", "4012"}},
		"diff-no-baseline":       {hostos.Darwin, []string{"diff", "4015"}},
		"diff-off":               {hostos.Darwin, []string{"diff", "--json", "4013"}},
		"compare-text":           {hostos.Darwin, []string{"compare", "nmt/before.txt", "nmt/after.txt"}},
		"compare-json":           {hostos.Darwin, []string{"compare", "--json", "nmt/before.txt", "nmt/after.txt"}},
		"compare-detail":         {hostos.Darwin, []string{"compare", "nmt/before-d.txt", "nmt/after-d.txt"}},
		"compare-detail-json":    {hostos.Linux, []string{"compare", "--json", "nmt/before-d.txt", "nmt/after-d.txt"}},
		"compare-detail-top-1":   {hostos.Darwin, []string{"compare", "--top", "1", "nmt/after-d.txt", "nmt/before-d.txt"}},
		"compare-mixed":          {hostos.Darwin, []string{"compare", "--json", "nmt/before.txt", "nmt/after-d.txt"}},
		"compare-fixtures":       {hostos.Darwin, []string{"compare", "nmt/detail17.txt", "nmt/detail21.txt"}},
		"compare-same":           {hostos.Darwin, []string{"compare", "--json", "nmt/detail17.txt", "nmt/detail17.txt"}},
		"compare-summary-diff":   {hostos.Darwin, []string{"compare", "nmt/before.txt", "nmt/diff.txt"}},
		"compare-no-total":       {hostos.Darwin, []string{"compare", "nmt/nototal.txt", "nmt/after.txt"}},
		"compare-not-nmt":        {hostos.Darwin, []string{"compare", "nmt/bad.txt", "nmt/after.txt"}},
		"compare-off":            {hostos.Darwin, []string{"compare", "nmt/off.txt", "nmt/after.txt"}},
		"compare-total-only":     {hostos.Darwin, []string{"compare", "nmt/before.txt", "nmt/total.txt"}},
		"compare-missing":        {hostos.Darwin, []string{"compare", "nmt/before.txt", "nmt/nope.txt"}},
		"compare-directory":      {hostos.Darwin, []string{"compare", "nmt", "nmt/after.txt"}},
		"flag-none":              {hostos.Darwin, nil},
		"flag-help":              {hostos.Darwin, []string{"-h"}},
		"flag-unknown":           {hostos.Darwin, []string{"--nope", "4012"}},
		"flag-bad-pid":           {hostos.Darwin, []string{"detail", "abc"}},
		"flag-two-pids":          {hostos.Darwin, []string{"diff", "1", "2"}},
		"flag-compare-one":       {hostos.Darwin, []string{"compare", "nmt/before.txt"}},
		"flag-detail-help":       {hostos.Darwin, []string{"detail", "-h"}},
		"flag-baseline-unknown":  {hostos.Darwin, []string{"baseline", "--x", "1"}},
		"flag-bad-top":           {hostos.Darwin, []string{"--top", "x", "4012"}},
		"flag-subcommand-as-pid": {hostos.Darwin, []string{"summary", "4012"}},
	} {
		ctHeapRecord(t, "jvm-nmt", name, ctNMTHost(t, tc.os), append([]string{"jvm", "nmt"}, tc.args...))
	}
}
