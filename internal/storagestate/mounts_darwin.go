//go:build darwin

package storagestate

import (
	"bytes"

	"golang.org/x/sys/unix"
)

func collectMounts(run CmdRunner, source func() ([]DarwinMount, error)) ([]Mount, error) {
	if source == nil {
		source = getfsstat
	}
	raw, err := source()
	if err != nil {
		return nil, err
	}
	return convertMounts(raw, run), nil
}

// getfsstat reads the kernel's mount table.
func getfsstat() ([]DarwinMount, error) {
	n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil {
		return nil, err
	}
	raw := make([]unix.Statfs_t, n)
	n, err = unix.Getfsstat(raw, unix.MNT_NOWAIT)
	if err != nil {
		return nil, err
	}
	out := make([]DarwinMount, n)
	for i := range out {
		out[i] = darwinMount(&raw[i])
	}
	return out, nil
}

func darwinMount(raw *unix.Statfs_t) DarwinMount {
	return DarwinMount{
		Device:     cString(raw.Mntfromname[:]),
		MountPoint: cString(raw.Mntonname[:]),
		FSType:     cString(raw.Fstypename[:]),
		BlockSize:  raw.Bsize,
		Blocks:     raw.Blocks,
		Bfree:      raw.Bfree,
		Bavail:     raw.Bavail,
		Files:      raw.Files,
		Ffree:      raw.Ffree,
		Flags:      raw.Flags,
		FlagsExt:   raw.Flags_ext,
	}
}

func convertStatfs(raw *unix.Statfs_t, run CmdRunner) Mount {
	m := darwinMount(raw)
	return convertMount(&m, run)
}

func convertStatfsAll(raw []unix.Statfs_t, run CmdRunner) []Mount {
	mounts := make([]DarwinMount, len(raw))
	for i := range raw {
		mounts[i] = darwinMount(&raw[i])
	}
	return convertMounts(mounts, run)
}

func cString(buf []byte) string {
	if i := bytes.IndexByte(buf, 0); i >= 0 {
		return string(buf[:i])
	}
	return string(buf)
}
