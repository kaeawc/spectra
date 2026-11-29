package storagestate

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestParseMdutilStatusFixtures(t *testing.T) {
	tests := []struct {
		file string
		want map[string]SpotlightStatus
	}{
		{
			file: "testdata/mdutil_macos14.txt",
			want: map[string]SpotlightStatus{
				"/":                       SpotlightEnabled,
				"/System/Volumes/Data":    SpotlightEnabled,
				"/Volumes/Disabled":       SpotlightDisabled,
				"/Volumes/SearchDisabled": SpotlightDisabled,
			},
		},
		{
			file: "testdata/mdutil_macos15.txt",
			want: map[string]SpotlightStatus{
				"/":                    SpotlightError,
				"/System/Volumes/Data": SpotlightNoIndex,
				"/Volumes/Unknown":     SpotlightUnknown,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			data, err := os.ReadFile(tt.file)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]SpotlightStatus{}
			for _, volume := range parseMdutilStatus(data) {
				got[volume.MountPoint] = volume.Status
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("statuses = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestSpotlightForPathNeverRunsMdutilProgress(t *testing.T) {
	var calls []string
	run := func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch {
		case name == "df":
			return []byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk3s5 100 50 50 50% /System/Volumes/Data\n"), nil
		case name == "/usr/bin/mdutil" && len(args) == 2 && args[0] == "-s":
			return []byte(args[1] + ":\n\tIndexing enabled.\n"), nil
		}
		return nil, os.ErrNotExist
	}
	v, err := SpotlightForPath(run, "/Users/tester/wt")
	if err != nil || v.MountPoint != "/System/Volumes/Data" || v.Status != SpotlightEnabled {
		t.Fatalf("volume = %+v, err %v", v, err)
	}
	for _, c := range calls {
		if strings.Contains(c, "mdutil -p") {
			t.Fatalf("ran %q; calls = %v", c, calls)
		}
	}
}

func TestCollectSpotlightFiltersWritableAPFS(t *testing.T) {
	var calls [][]string
	stub := func(name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		switch {
		case name == "/usr/bin/mdutil" && len(args) == 1 && args[0] == "-sa":
			return []byte("/:\n\tIndexing enabled.\n/System/Volumes/Data:\n\tIndexing enabled.\n/System/Volumes/Data:\n\tIndexing enabled.\n/System/Volumes/Preboot:\n\tIndexing disabled.\n"), nil
		case name == "/usr/bin/mdutil" && len(args) == 1 && args[0] == "-p":
			return []byte("/System/Volumes/Data:\n\tIndexing 12%\n"), nil
		case name == "/usr/bin/mdutil" && len(args) == 2 && args[0] == "-s":
			return []byte(args[1] + ":\n\tNo index.\n"), nil
		default:
			return nil, os.ErrNotExist
		}
	}
	mounts := []Mount{
		{MountPoint: "/", FSType: "apfs", ReadOnly: true, APFSRole: "system"},
		{MountPoint: "/System/Volumes/Data", FSType: "apfs", APFSRole: "data"},
		{MountPoint: "/System/Volumes/Preboot", FSType: "apfs", APFSRole: "preboot"},
		{MountPoint: "/System/Volumes/Update", FSType: "apfs", APFSRole: "update"},
		{MountPoint: "/Library/Developer/CoreSimulator/Volumes/iOS", FSType: "apfs", ReadOnly: true, APFSRole: "simulator"},
	}
	got := collectSpotlight(stub, mounts)
	if len(got) != 3 {
		t.Fatalf("spotlight volumes = %d, want 3: %+v", len(got), got)
	}
	if got[0].MountPoint != "/System/Volumes/Data" || got[0].Progress != nil {
		t.Fatalf("first volume = %+v, want data without progress", got[0])
	}
	for _, c := range calls {
		if c[0] == "/usr/bin/mdutil" && len(c) > 1 && c[1] != "-s" && c[1] != "-sa" {
			t.Fatalf("storage --spotlight ran %v; only mdutil -s and -sa are reads", c)
		}
	}
	if got[2].MountPoint != "/System/Volumes/Update" || got[2].Status != SpotlightNoIndex {
		t.Fatalf("missing per-mount fallback: %+v", got)
	}
}

func TestSpotlightVolumeRoundTripsThroughJSON(t *testing.T) {
	for _, st := range []SpotlightStatus{SpotlightUnknown, SpotlightEnabled, SpotlightDisabled, SpotlightError, SpotlightNoIndex} {
		in := SpotlightVolume{MountPoint: "/", Status: st, Detail: "d"}
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		var out SpotlightVolume
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		if !reflect.DeepEqual(in, out) {
			t.Fatalf("round trip of %s = %+v, want %+v", b, out, in)
		}
	}
}

func TestAPFSSnapshotKindRoundTripsThroughJSON(t *testing.T) {
	for _, k := range []SnapshotKind{SnapshotUnknown, SnapshotOSUpdate, SnapshotMSUPrepare, SnapshotTMLocal, SnapshotTMRemote} {
		b, err := json.Marshal(APFSSnapshot{Name: "n", Kind: k})
		if err != nil {
			t.Fatal(err)
		}
		var out APFSSnapshot
		if err := json.Unmarshal(b, &out); err != nil || out.Kind != k {
			t.Fatalf("%s decoded to kind %v, %v; want %v", b, out.Kind, err, k)
		}
	}
}

func TestStatusAndKindDecodeTheOlderIntegerForm(t *testing.T) {
	var v SpotlightVolume
	if err := json.Unmarshal([]byte(`{"mount_point":"/","status":1}`), &v); err != nil || v.Status != SpotlightEnabled {
		t.Fatalf("status 1 decoded to %v, %v", v.Status, err)
	}
	var s APFSSnapshot
	if err := json.Unmarshal([]byte(`{"name":"n","kind":3}`), &s); err != nil || s.Kind != SnapshotTMLocal {
		t.Fatalf("kind 3 decoded to %v, %v", s.Kind, err)
	}
	if err := json.Unmarshal([]byte(`{"kind":"nonsense"}`), &s); err != nil || s.Kind != SnapshotUnknown {
		t.Fatalf("an unknown name decoded to %v, %v", s.Kind, err)
	}
	if err := json.Unmarshal([]byte(`{"kind":1.5}`), &s); err == nil {
		t.Fatal("a fractional kind decoded")
	}
}
