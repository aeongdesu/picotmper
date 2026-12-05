package patch

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func buildUSBFilterPE(variant int, altRegs bool) []byte {
	const textBase = 0x1000
	const rdataBase = 0x3000

	rdata := make([]byte, 0x200)
	unavailOff := 0x00
	copy(rdata[unavailOff:], "skip device: product string unavailable\x00")
	swanOff := 0x40
	copy(rdata[swanOff:], "swan\x00")
	spaceOff := 0x50
	copy(rdata[spaceOff:], "space\x00")
	notMatchOff := 0x60
	copy(rdata[notMatchOff:], "skip device: product string not match swan/space, product=\x00")
	reconnectOff := 0xb0
	copy(rdata[reconnectOff:], "ps_base::TransportClientTcp3::EnqueueReconnectHello\x00")
	triggerOff := 0xf0
	copy(rdata[triggerOff:], "ps_base::TransportClientTcp3::TriggerSend\x00")

	text := bytes.Repeat([]byte{0x90}, 0x500)
	if altRegs {
		// test al, al; jnz 0x1070
		copy(text[0x10:], []byte{0x84, 0xc0, 0x0f, 0x85})
		binary.LittleEndian.PutUint32(text[0x14:0x18], uint32(0x1070-0x1018))
	} else {
		// test dil, dil; jnz 0x1070
		copy(text[0x10:], []byte{0x40, 0x84, 0xff, 0x0f, 0x85})
		binary.LittleEndian.PutUint32(text[0x15:0x19], uint32(0x1070-0x1019))
	}
	putLEA(text, 0x40, textBase, rdataBase+uint32(unavailOff), 0x48, 0x15)

	if variant == 1 {
		if altRegs {
			// cmp rdx, 4; jb +0x3a
			copy(text[0x8c:], []byte{0x48, 0x83, 0xfa, 0x04, 0x72, 0x3a})
		} else {
			// cmp rcx, 4; jb +0x36
			copy(text[0x90:], []byte{0x48, 0x83, 0xf9, 0x04, 0x72, 0x36})
		}
		putLEA(text, 0xa0, textBase, rdataBase+uint32(swanOff), 0x4c, 0x05)
		putLEA(text, 0xe0, textBase, rdataBase+uint32(spaceOff), 0x4c, 0x05)
		// cmp rax, -1; je 0x1180 (matched entry at 0x1102)
		copy(text[0xf8:], []byte{0x48, 0x83, 0xf8, 0xff, 0x0f, 0x84})
		binary.LittleEndian.PutUint32(text[0xfe:0x102], uint32(0x1180-0x1102))
		putLEA(text, 0x180, textBase, rdataBase+uint32(notMatchOff), 0x48, 0x15)
	} else {
		putLEA(text, 0xa0, textBase, rdataBase+uint32(swanOff), 0x48, 0x15)
		if altRegs {
			// cmp rcx, -1; jne 0x1140
			copy(text[0xb0:], []byte{0x48, 0x83, 0xf9, 0xff, 0x0f, 0x85})
		} else {
			// cmp rax, -1; jne 0x1140
			copy(text[0xb0:], []byte{0x48, 0x83, 0xf8, 0xff, 0x0f, 0x85})
		}
		binary.LittleEndian.PutUint32(text[0xb6:0xba], uint32(0x1140-0x10ba))
		putLEA(text, 0xc0, textBase, rdataBase+uint32(spaceOff), 0x48, 0x15)
		putLEA(text, 0x180, textBase, rdataBase+uint32(notMatchOff), 0x48, 0x15)
	}
	text[0x1ff] = 0xc3

	if altRegs {
		copy(text[0x200:], []byte{0x40, 0x53, 0x48, 0x83, 0xec, 0x20})
	} else {
		copy(text[0x200:], []byte{0x48, 0x89, 0x5c, 0x24, 0x10})
	}
	putLEA(text, 0x210, textBase, rdataBase+uint32(reconnectOff), 0x48, 0x15)
	copy(text[0x220:], []byte{0xc6, 0x00, 0xfe, 0xc7, 0x40, 0x05, 'P', 'R', 'C', '1'})
	text[0x25f] = 0xc3

	putLEA(text, 0x260, textBase, rdataBase+uint32(triggerOff), 0x48, 0x15)
	text[0x29f] = 0xc3

	enqCallTarget := uint32(0x1200)
	trigCallTarget := uint32(0x1260)
	if altRegs {
		text[0x2a0] = 0xe9
		binary.LittleEndian.PutUint32(text[0x2a1:0x2a5], enqCallTarget-(textBase+0x2a5))
		text[0x2a5] = 0xe9
		binary.LittleEndian.PutUint32(text[0x2a6:0x2aa], trigCallTarget-(textBase+0x2aa))
		enqCallTarget = 0x12a0
		trigCallTarget = 0x12a5
	}

	// HandleConnect: cmp [rsi+0x2e2], dil; jnz 0x1330; call Enqueue; call TriggerSend.
	copy(text[0x310:], []byte{0x40, 0x38, 0xbe, 0xe2, 0x02, 0x00, 0x00, 0x75, 0x17, 0x48, 0x8b, 0xce, 0xe8})
	binary.LittleEndian.PutUint32(text[0x31d:0x321], enqCallTarget-(textBase+0x321))
	copy(text[0x321:], []byte{0xc6, 0x86, 0xe2, 0x02, 0x00, 0x00, 0x01, 0x48, 0x8b, 0xce, 0xe8})
	binary.LittleEndian.PutUint32(text[0x32c:0x330], trigCallTarget-(textBase+0x330))
	text[0x330] = 0xc3

	funcs := []syntheticFunc{
		{begin: 0x1000, end: 0x1200},
		{begin: 0x1200, end: 0x1260},
		{begin: 0x1260, end: 0x12a0},
		{begin: 0x1300, end: 0x1380},
	}
	return buildTestPE64(text, rdata, funcs, nil)
}

func TestUSBFilterPatcherVariants(t *testing.T) {
	cases := []struct {
		name    string
		variant int
		altRegs bool
	}{
		{name: "v1-default", variant: 1, altRegs: false},
		{name: "v1-altregs", variant: 1, altRegs: true},
		{name: "v2-default", variant: 2, altRegs: false},
		{name: "v2-altregs", variant: 2, altRegs: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dllPath := filepath.Join(dir, "ps_base.dll")
			orig := buildUSBFilterPE(tc.variant, tc.altRegs)
			if err := os.WriteFile(dllPath, orig, 0644); err != nil {
				t.Fatalf("write: %v", err)
			}

			p := NewUSBFilterPatcher("test-usb", dllPath)
			if st := p.Status(); st.State != StateUnpatched {
				t.Fatalf("initial status = %+v, want unpatched", st)
			}

			if err := p.Apply(); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if st := p.Status(); st.State != StatePatched || !st.HasBackup {
				t.Fatalf("patched status = %+v, want patched", st)
			}

			if err := p.Apply(); err != nil {
				t.Fatalf("second Apply: %v", err)
			}

			restored, err := p.Restore()
			if err != nil || !restored {
				t.Fatalf("Restore = (%v, %v)", restored, err)
			}
			got, _ := os.ReadFile(dllPath)
			if !bytes.Equal(got, orig) {
				t.Fatal("restored bytes differ from original")
			}
		})
	}
}

func TestUSBFilterPatcherPartialUpgradeAndValidation(t *testing.T) {
	dir := t.TempDir()
	dllPath := filepath.Join(dir, "ps_base.dll")
	orig := buildUSBFilterPE(1, false)
	if err := os.WriteFile(dllPath, orig, 0644); err != nil {
		t.Fatalf("write: %v", err)
	}

	p := NewUSBFilterPatcher("test-usb", dllPath)
	if err := p.Apply(); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	data, err := os.ReadFile(dllPath)
	if err != nil {
		t.Fatalf("read patched: %v", err)
	}
	if data[0x400] != 0xc3 || data[0x401] != 0x90 {
		t.Fatalf("expected NOP-padded ret at EnqueueReconnectHello, got %x", data[0x400:0x405])
	}
	copy(data[0x400:0x405], orig[0x400:0x405])
	if err := os.WriteFile(dllPath, data, 0644); err != nil {
		t.Fatalf("write partial: %v", err)
	}

	if st := p.Status(); st.State != StatePartial {
		t.Fatalf("partial status = %+v, want partial", st)
	}
	if err := p.Apply(); err != nil {
		t.Fatalf("upgrade Apply: %v", err)
	}
	if st := p.Status(); st.State != StatePatched {
		t.Fatalf("upgraded status = %+v, want patched", st)
	}

	corrupt := append([]byte(nil), orig...)
	idx := bytes.Index(corrupt, []byte("PRC1"))
	if idx < 0 {
		t.Fatal("PRC1 marker missing in synthetic PE")
	}
	corrupt[idx] = 'X'
	corruptPath := filepath.Join(dir, "corrupt.dll")
	if err := os.WriteFile(corruptPath, corrupt, 0644); err != nil {
		t.Fatalf("write corrupt: %v", err)
	}
	if st := NewUSBFilterPatcher("corrupt", corruptPath).Status(); st.State != StateUnknown {
		t.Fatalf("corrupt status = %+v, want unknown", st)
	}
}
