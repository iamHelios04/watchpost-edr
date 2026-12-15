//go:build linux && amd64

package loader

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"

	"helios.local/edr/schema/events"
)

const recordSize = 248

const (
	hasParent uint32 = 1 << iota
	hasCreds
	hasComm
	hasFilename
	hasStart
	filenameTooLong
	processCreation
	processTermination
)

const kindBits = processCreation | processTermination
const knownFlags = hasParent | hasCreds | hasComm | hasFilename | hasStart | filenameTooLong | kindBits

type observation struct {
	pid, ppid, uid, gid uint32
	monotonic, start    uint64
	flags               uint32
	comm, filename      string
}

func decode(b []byte, details bool) (observation, error) {
	if len(b) != recordSize || binary.LittleEndian.Uint16(b[32:34]) != 1 ||
		binary.LittleEndian.Uint16(b[34:36]) != recordSize {
		return observation{}, errors.New("invalid exec ABI header")
	}
	o := observation{
		monotonic: binary.LittleEndian.Uint64(b[0:8]),
		start:     binary.LittleEndian.Uint64(b[8:16]),
		pid:       binary.LittleEndian.Uint32(b[16:20]),
		ppid:      binary.LittleEndian.Uint32(b[20:24]),
		uid:       binary.LittleEndian.Uint32(b[24:28]),
		gid:       binary.LittleEndian.Uint32(b[28:32]),
		flags:     binary.LittleEndian.Uint32(b[36:40]),
	}
	kind := o.flags & kindBits
	if o.pid == 0 || o.pid > math.MaxInt32 || o.ppid > math.MaxInt32 ||
		o.flags & ^knownFlags != 0 || !details && kind == 0 && o.flags != 0 ||
		o.flags&(hasFilename|filenameTooLong) == hasFilename|filenameTooLong ||
		o.flags&hasParent == 0 && o.ppid != 0 ||
		o.flags&hasCreds == 0 && (o.uid != 0 || o.gid != 0) ||
		(o.flags&hasStart != 0) != (o.start != 0) {
		return observation{}, errors.New("invalid exec ABI values")
	}
	var empty [recordSize - 40]byte
	if (!details || kind != 0) && !bytes.Equal(b[40:], empty[:]) {
		return observation{}, errors.New("unexpected bytes in minimized process record")
	}
	if kind == kindBits || kind != 0 && o.flags & ^(kindBits|hasParent|hasStart) != 0 ||
		kind == processTermination && o.flags&hasParent != 0 {
		return observation{}, errors.New("invalid lifecycle flags")
	}
	if o.flags&hasComm != 0 {
		o.comm = boundedText(b[40:56])
	}
	if o.flags&hasFilename != 0 {
		o.filename = boundedText(b[56:])
	}
	return o, nil
}

func boundedText(b []byte) string {
	n := bytes.IndexByte(b, 0)
	if n < 1 {
		return ""
	}
	s := string(b[:n])
	if !events.Text(s, len(b)-1) {
		return ""
	}
	return s
}
