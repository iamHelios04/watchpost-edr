//go:build linux && amd64

package loader

import (
	"crypto/rand"
	"encoding/binary"
	"helios.local/edr/schema/events"
	"strings"
	"testing"
	"time"
)

func TestSyscallResults(t *testing.T) {
	p := testProfile(false)
	p.syscallCgroup = 42
	b := make([]byte, syscallSize)
	le := binary.LittleEndian
	le.PutUint64(b, 100)
	le.PutUint64(b[8:], 42)
	le.PutUint64(b[16:], 10)
	le.PutUint32(b[24:], 123)
	le.PutUint16(b[36:], 1)
	le.PutUint16(b[38:], syscallSize)
	seen := map[string]bool{}
	for i, hook := range syscallHooks {
		if seen[hook] {
			t.Fatal("duplicate hook", hook)
		}
		seen[hook] = true
		le.PutUint32(b[28:], uint32(i+1))
		for neg, want := range map[uint32]string{0: "success", 2: "failure", 512: "observed"} {
			le.PutUint32(b[32:], neg)
			if hook == "setfsuid" || hook == "setfsgid" {
				want = "observed"
			}
			e, _, _, err := p.decodeAndNormalize(b, time.Now(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			line, err := e.Line()
			if err != nil {
				t.Fatal(hook, err)
			}
			got, err := events.ParseLine(line)
			if err != nil || got.Syscall == nil || got.Syscall.Name != hook || got.Syscall.NegativeReturn != neg || got.Outcome != want || got.Process.PID != 123 || got.Process.EntityID == "" || got.Extensions.Linux.CgroupID != "42" {
				t.Fatal(hook, err, string(line))
			}
			e.Action = "other"
			if e.Validate() == nil {
				t.Fatal("action mismatch")
			}
			e.Action = hook
			e.Outcome = "invented"
			if e.Validate() == nil {
				t.Fatal("outcome mismatch")
			}
		}
	}
	for _, bad := range [][2]uint32{{8, 43}, {24, 0}, {28, 0}, {28, 50}, {32, 4096}, {36, 1}} {
		copyOf := append([]byte(nil), b...)
		le.PutUint32(copyOf[bad[0]:], bad[1])
		if _, _, _, err := p.decodeAndNormalize(copyOf, time.Now(), rand.Reader); err == nil {
			t.Fatal(bad)
		}
	}
	p.syscallCgroup = 0
	if _, _, _, err := p.decodeAndNormalize(b, time.Now(), rand.Reader); err == nil {
		t.Fatal("disabled profile")
	}
}

func TestSyscallFormat(t *testing.T) {
	const name = "sys_exit_rename"
	const raw = "name: sys_exit_rename\nID: 999\n\tfield:long ret;\toffset:16;\tsize:8;\tsigned:1;\n"
	if !resultFormat(name, raw) {
		t.Fatal("format")
	}
	for _, bad := range []string{raw + raw, strings.Replace(raw, "16", "8", 1), strings.Replace(raw, "signed:1", "signed:0", 1), strings.Replace(raw, name, "sys_exit_other", 1), strings.Replace(raw, "size:8", "size:4", 1)} {
		if resultFormat(name, bad) {
			t.Fatal("accepted", bad)
		}
	}
}
