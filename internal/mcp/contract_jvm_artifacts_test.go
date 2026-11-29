package mcp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

// The jvm tool's artifact cases: heap_dump, heap_leak_suspects and flamegraph,
// which write or read sensitive files and link them through the artifact
// store. Everything they touch lives under ctJVMWork, a fixed directory that
// is written for the recording and removed after it; artifact ids come from a
// counter, so the links are the same on every machine. The Rust replay serves
// the same tree (root/tmp/spectra-mcp-contract) from an in-memory artifact
// filesystem.

// ctJVMHPROF builds an .hprof stream: STRING/LOAD_CLASS records up front and
// one HEAP DUMP SEGMENT of class dumps, instances, arrays and roots.
type ctJVMHPROF struct {
	idSize  int
	head    bytes.Buffer
	seg     bytes.Buffer
	nextStr uint64
}

func newCtJVMHPROF(idSize int) *ctJVMHPROF {
	d := &ctJVMHPROF{idSize: idSize, nextStr: 500}
	d.head.WriteString("JAVA PROFILE 1.0.2\x00")
	_ = binary.Write(&d.head, binary.BigEndian, uint32(idSize))
	_ = binary.Write(&d.head, binary.BigEndian, uint64(0))
	return d
}

func (d *ctJVMHPROF) id(w *bytes.Buffer, v uint64) {
	if d.idSize == 4 {
		_ = binary.Write(w, binary.BigEndian, uint32(v)) // #nosec G115 -- fixture ids fit
		return
	}
	_ = binary.Write(w, binary.BigEndian, v)
}

func (d *ctJVMHPROF) u4(w *bytes.Buffer, v uint32) { _ = binary.Write(w, binary.BigEndian, v) }

func (d *ctJVMHPROF) record(tag byte, body []byte) {
	d.head.WriteByte(tag)
	d.u4(&d.head, 0)
	d.u4(&d.head, uint32(len(body))) // #nosec G115 -- fixtures are small
	d.head.Write(body)
}

// class declares class id named name (slash form) with instance layout
// [int, object, object], object statics after one int static, and a sticky
// root, as the internal/heap tests' synthDump does.
func (d *ctJVMHPROF) class(id uint64, name string, instSize uint32, statics ...uint64) {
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
func (d *ctJVMHPROF) obj(id, class uint64, refs ...uint64) {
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

func (d *ctJVMHPROF) inst(id, class uint64, data []byte) {
	d.seg.WriteByte(0x21)
	d.id(&d.seg, id)
	d.u4(&d.seg, 0)
	d.id(&d.seg, class)
	d.u4(&d.seg, uint32(len(data))) // #nosec G115 -- small
	d.seg.Write(data)
}

func (d *ctJVMHPROF) array(id, class uint64, elems ...uint64) {
	d.seg.WriteByte(0x22)
	d.id(&d.seg, id)
	d.u4(&d.seg, 0)
	d.u4(&d.seg, uint32(len(elems))) // #nosec G115 -- small
	d.id(&d.seg, class)
	for _, e := range elems {
		d.id(&d.seg, e)
	}
}

func (d *ctJVMHPROF) prim(id uint64, n uint32, typ byte, size int) {
	d.seg.WriteByte(0x23)
	d.id(&d.seg, id)
	d.u4(&d.seg, 0)
	d.u4(&d.seg, n)
	d.seg.WriteByte(typ)
	d.seg.Write(make([]byte, int(n)*size))
}

// root writes a ROOT_* sub-record: the object id, then its u4 fields (a JNI
// global gets its extra ref id).
func (d *ctJVMHPROF) root(tag byte, id uint64, u4s ...uint32) {
	d.seg.WriteByte(tag)
	d.id(&d.seg, id)
	if tag == 0x01 {
		d.id(&d.seg, 0)
	}
	for _, v := range u4s {
		d.u4(&d.seg, v)
	}
}

func (d *ctJVMHPROF) String() string {
	d.record(0x1C, d.seg.Bytes())
	d.record(0x2C, nil)
	return d.head.String()
}

// ctJVMHeapCache is internal/heap's static-cache leak: class Cache --static-->
// map -> Entry[50] -> entry -> byte[1000], plus 20 rooted noise objects.
func ctJVMHeapCache(idSize int) string {
	d := newCtJVMHPROF(idSize)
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

// ctJVMHeapSessions is 30 separately rooted sessions each holding a 1000-byte
// buffer: no one reaches the threshold, together they are a class suspect.
func ctJVMHeapSessions() string {
	d := newCtJVMHPROF(8)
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

func ctJVMHeapEmpty() string {
	d := newCtJVMHPROF(8)
	d.head.WriteByte(0x2C)
	d.u4(&d.head, 0)
	d.u4(&d.head, 0)
	return d.head.String()
}

func ctJVMHeapTruncated() string {
	d := newCtJVMHPROF(8)
	d.head.WriteByte(0x1C)
	d.u4(&d.head, 0)
	d.u4(&d.head, 64)
	d.head.WriteByte(0x05)
	d.id(&d.head, 1)
	return d.head.String()
}

// ctJVMDump is a stand-in heap dump: only its size and path matter to the tool.
func ctJVMDump(tag string) string {
	return "JAVA PROFILE 1.0.2 fixture " + tag + "\n" + strings.Repeat("0123456789abcdef", 63)
}

func ctJVMAddArtifacts() {
	ctJVMAddLeakSuspects()
	ctJVMAddHeapDump()
	ctJVMAddFlamegraph()
}

// ctJVMAddLeakSuspects covers heap_leak_suspects over dumps the case wrote.
func ctJVMAddLeakSuspects() {
	h := ctJVMHost{
		os:        hostos.Linux,
		artifacts: "fixed",
		work: map[string]string{
			"cache.hprof":     ctJVMHeapCache(8),
			"cache4.hprof":    ctJVMHeapCache(4),
			"UPPER.HPROF":     ctJVMHeapSessions(),
			"sessions.hprof":  ctJVMHeapSessions(),
			"empty.hprof":     ctJVMHeapEmpty(),
			"truncated.hprof": ctJVMHeapTruncated(),
			"bad.hprof":       "not an hprof file",
			"dir.hprof/keep":  "makes dir.hprof a directory\n",
			"notes.txt":       "not a dump\n",
		},
		links: map[string]string{"alias.hprof": ctJVMWork + "/cache.hprof"},
	}
	leak := func(name, extra string) string {
		return fmt.Sprintf(`{"operation":"heap_leak_suspects","confirm_sensitive":true,"dest":%q%s}`, ctJVMWork+"/"+name, extra)
	}
	ctJVMAdd("leak-suspects", h, ctJVMCalls(
		leak("cache.hprof", ""),
		leak("cache.hprof", `,"include_raw":true,"limit":1`),
		leak("cache4.hprof", `,"limit":3`),
		leak("UPPER.HPROF", ""),
		leak("sessions.hprof", `,"limit":-1`),
		leak("empty.hprof", ""),
		leak("truncated.hprof", ""),
		leak("bad.hprof", ""),
		leak("dir.hprof", ""),
		leak("alias.hprof", ""),
		leak("notes.txt", ""),
		leak("missing.hprof", ""),
		leak("cache.hprof", `,"confirm_sensitive":false`),
	)...)
}

// ctJVMAddHeapDump covers heap_dump: the dump jcmd writes is linked through a sidecar.
func ctJVMAddHeapDump() {
	confirmed := func(pid string) proc.Response {
		return ctJVMOut(pid + ":\nHeap dump file created [1234 bytes in 0.2 secs]\n")
	}
	h := ctJVMHost{
		os:        hostos.Linux,
		artifacts: "fixed",
		answers: map[string]proc.Response{
			ctJVMKey("jcmd", "20", "GC.heap_dump", ctJVMWork+"/heap-20.hprof"):   confirmed("20"),
			ctJVMKey("jcmd", "21", "GC.heap_dump", "/tmp/spectra-heap-21.hprof"): confirmed("21"),
			ctJVMKey("jcmd", "22", "GC.heap_dump", ctJVMWork+"/exists.hprof"):    ctJVMOut("22:\nUnable to create /tmp/x.hprof: File exists\n"),
			ctJVMKey("jcmd", "23", "GC.heap_dump", ctJVMWork+"/ghost.hprof"):     confirmed("23"),
			ctJVMKey("jcmd", "24", "GC.heap_dump", ctJVMWork+"/heap-24.hprof"):   ctJVMExit(1, "24:\njava.io.IOException: No such process\n"),
			ctJVMKey("jcmd", "25", "GC.heap_dump", ctJVMWork+"/heap-25.hprof"):   confirmed("25"),
			ctJVMKey("jcmd", "26", "GC.heap_dump", ctJVMWork+"/heap-26.hprof"):   ctJVMNotFound("jcmd"),
		},
		dumps: map[string]string{
			ctJVMWork + "/heap-20.hprof": ctJVMDump("20"),
			ctJVMWork + "/heap-25.hprof": ctJVMDump("25 <&>"),
		},
	}
	dump := func(pid int, dest string) string {
		if dest == "" {
			return fmt.Sprintf(`{"operation":"heap_dump","pid":%d,"confirm_sensitive":true}`, pid)
		}
		return fmt.Sprintf(`{"operation":"heap_dump","pid":%d,"confirm_sensitive":true,"dest":%q}`, pid, dest)
	}
	ctJVMAdd("heap-dump", h, ctJVMCalls(
		dump(20, ctJVMWork+"/heap-20.hprof"),
		dump(21, ""),
		dump(22, ctJVMWork+"/exists.hprof"),
		dump(23, ctJVMWork+"/ghost.hprof"),
		dump(24, ctJVMWork+"/heap-24.hprof"),
		dump(25, ctJVMWork+"/heap-25.hprof"),
		dump(26, ctJVMWork+"/heap-26.hprof"),
		`{"operation":"heap_dump","pid":27,"confirm_sensitive":false}`,
	)...)
}

// ctJVMAddFlamegraph covers flamegraph: the capture asprof writes is staged, copied to dest
// and published, or written straight to dest when there is no artifact directory.
func ctJVMAddFlamegraph() {
	asprof := map[string]proc.Response{
		"4012": ctJVMOut("Profiling for 5 seconds\nDone\n"),
		"4013": ctJVMOut("Done\n"),
		"4014": ctJVMExit(1, "Target JVM failed to load libasyncProfiler\n"),
		"4015": ctJVMNotFound("asprof"),
		"4016": ctJVMOut("Done\n"),
	}
	captures := map[int]string{
		4012: "<html><body>flame &amp; <b>graph</b></body></html>\n",
		4013: "",
		4016: "main;com/example/Server.run 12\nmain;com/example/Worker.run 7\n",
	}
	work := map[string]string{"out/keep": "the directory dest copies go to\n"}
	h := ctJVMHost{os: hostos.Linux, artifacts: "fixed", work: work, asprof: asprof, captures: captures}
	flame := func(pid int, extra string) string {
		return fmt.Sprintf(`{"operation":"flamegraph","pid":%d,"confirm_sensitive":true%s}`, pid, extra)
	}
	dest := func(name string) string { return fmt.Sprintf(`,"dest":%q`, ctJVMWork+"/out/"+name) }
	ctJVMAdd("flamegraph", h, ctJVMCalls(
		flame(4012, `,"duration_seconds":5`),
		flame(4012, `,"event":"wall","duration_seconds":7`+dest("wall.svg")),
		flame(4012, `,"event":"alloc"`+dest("REC.JFR")),
		flame(4016, dest("stacks.collapsed")),
		flame(4016, `,"event":"lock","duration_seconds":60`),
		flame(4013, ""),
		flame(4014, `,"event":"itimer"`),
		flame(4015, dest("never.html")),
		flame(4012, `,"duration_seconds":61`),
	)...)
	broken := ctJVMHost{os: hostos.Linux, artifacts: "broken", work: work, asprof: asprof, captures: captures}
	ctJVMAdd("flamegraph-no-artifacts", broken, ctJVMCalls(
		flame(4012, dest("direct.html")),
		flame(4016, `,"event":"ctimer"`+dest("direct.folded")),
		flame(4014, dest("never.html")),
	)...)
}
