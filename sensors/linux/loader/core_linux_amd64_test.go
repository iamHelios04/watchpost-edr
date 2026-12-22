//go:build linux && amd64

package loader

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"helios.local/edr/schema/events"
)

// Exercise relocation against an explicitly selected BTF file without loading BPF.
func TestOfflineCORE(t *testing.T) {
	path := os.Getenv("HELIOS_TEST_BTF")
	if path == "" {
		t.Skip("set HELIOS_TEST_BTF to the target vmlinux BTF")
	}
	target, err := btf.LoadSpec(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, load := range []func() (*ebpf.CollectionSpec, error){loadExec, loadLife, loadFiles, loadNetwork, loadCredentials, loadMemory, loadActivity, loadSyscalls, loadObjects} {
		spec, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for name, prog := range spec.Programs {
			var relos []*btf.CORERelocation
			var insns []*asm.Instruction
			for i := range prog.Instructions {
				ins := &prog.Instructions[i]
				if r := btf.CORERelocationMetadata(ins); r != nil {
					relos = append(relos, r)
					insns = append(insns, ins)
				}
			}
			if len(relos) == 0 {
				continue
			}
			var local btf.Builder
			fixups, err := btf.CORERelocate(relos, []*btf.Spec{target}, binary.LittleEndian, local.Add)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			for i, f := range fixups {
				if strings.HasSuffix(f.String(), "=poison") {
					t.Errorf("%s unresolved %s", name, relos[i])
					continue
				}
				if err := f.Apply(insns[i]); err != nil {
					t.Errorf("%s: %v", name, err)
				}
			}
			t.Logf("%s: %d relocations", name, len(fixups))
		}
	}
}

func TestExtendedCredentialLayout(t *testing.T) {
	b := make([]byte, credentialRecordSize)
	binary.LittleEndian.PutUint64(b[8:], 42)
	binary.LittleEndian.PutUint32(b[24:], 51)
	binary.LittleEndian.PutUint16(b[28:], 2)
	binary.LittleEndian.PutUint16(b[30:], 176)
	for _, base := range []int{32, 104} {
		binary.LittleEndian.PutUint64(b[base+24:], 3)
		binary.LittleEndian.PutUint64(b[base+56:], 3)
	}
	for i := range 4 {
		binary.LittleEndian.PutUint32(b[136+i*4:], uint32(10+i))
	}
	binary.LittleEndian.PutUint64(b[152:], 2)
	binary.LittleEndian.PutUint64(b[168:], 1<<63)
	o, err := decodeCredentials(b, 42)
	if err != nil {
		t.Fatal(err)
	}
	e, _, err := testProfile(false).normalizeCredentials(o, time.Unix(100, 0), bytes.NewReader(make([]byte, 16)))
	if err != nil {
		t.Fatal(err)
	}
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := events.ParseLine(line)
	if err != nil {
		t.Fatal(err)
	}
	d := decoded.Credentials.Next.Details
	if *d.SavedUID != 10 || *d.SavedGID != 11 || *d.FilesystemUID != 12 || *d.FilesystemGID != 13 || d.Ambient != "2" || d.Inheritable != "3" || d.Bounding != "9223372036854775808" {
		t.Fatal("extended layout mismatch")
	}
	d.Ambient = "4"
	if decoded.Validate() == nil {
		t.Fatal("invalid ambient mask accepted")
	}
	b[152] = 4
	if _, err := decodeCredentials(b, 42); err == nil {
		t.Fatal("invalid binary ambient mask accepted")
	}
}
