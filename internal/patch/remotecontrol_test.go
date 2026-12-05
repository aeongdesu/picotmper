package patch

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func buildSyntheticRemoteControlPE(altCodegen bool) []byte {
	const textBase = 0x1000
	const rdataBase = 0x3000

	rdata := make([]byte, 0x200)
	setFwdOff := 0x00
	copy(rdata[setFwdOff:], "psdc::WinInputTap::SetKeyboardForwardEnabled\x00")
	winInOff := 0x40
	copy(rdata[winInOff:], "WinInput\x00")
	winCapOff := 0x50
	copy(rdata[winCapOff:], "WinCapture\x00")
	winDispOff := 0x60
	copy(rdata[winDispOff:], "WinDisplay\x00")

	text := bytes.Repeat([]byte{0x90}, 0x500)
	putRel := func(dispOff int, target uint32) {
		binary.LittleEndian.PutUint32(text[dispOff:dispOff+4], target-uint32(textBase+dispOff+4))
	}

	text[0x10] = 0xe9
	putRel(0x11, 0x1300)

	putLEA(text, 0x100, textBase, rdataBase+uint32(setFwdOff), 0x48, 0x15)
	if altCodegen {
		// xchg [rsp+0x12], al (ignored); xchg [rdi+0xd], bl; ret
		copy(text[0x110:], []byte{0x86, 0x44, 0x24, 0x12, 0x86, 0x5f, 0x0d, 0xc3})
	} else {
		// lea rcx, [rdi+0xb]; call 0x1400; xchg [rax], bl; ret
		copy(text[0x110:], []byte{0x48, 0x8d, 0x4f, 0x0b, 0xe8})
		putRel(0x115, 0x1400)
		copy(text[0x119:], []byte{0x86, 0x18, 0xc3})
	}

	putLEA(text, 0x200, textBase, rdataBase+uint32(winCapOff), 0x48, 0x15)
	putLEA(text, 0x210, textBase, rdataBase+uint32(winInOff), 0x48, 0x15)
	putLEA(text, 0x220, textBase, rdataBase+uint32(winDispOff), 0x48, 0x15)
	text[0x230] = 0xe8
	if altCodegen {
		putRel(0x231, 0x1300)
	} else {
		putRel(0x231, 0x1010)
	}
	text[0x27f] = 0xc3

	// WinInputTap ctor.
	if altCodegen {
		// [rcx+0xd]=1, [rcx+0xe]=0
		copy(text[0x300:], []byte{
			0xc6, 0x41, 0x0d, 0x01,
			0xc6, 0x41, 0x0e, 0x00,
			0xc7, 0x41, 0x58, 0xff, 0xff, 0xff, 0xff,
			0x41, 0xb8, 0x00, 0x03, 0x00, 0x00,
			0x41, 0xb8, 0x00, 0x01, 0x00, 0x00,
			0xc3,
		})
	} else {
		// [rcx+0x8]=0x01000000, [rcx+0xc]=0
		copy(text[0x300:], []byte{
			0xc7, 0x41, 0x08, 0x00, 0x00, 0x00, 0x01,
			0xc6, 0x41, 0x0c, 0x00,
			0xc7, 0x41, 0x58, 0xff, 0xff, 0xff, 0xff,
			0x41, 0xb8, 0x00, 0x03, 0x00, 0x00,
			0x41, 0xb8, 0x00, 0x01, 0x00, 0x00,
			0xc3,
		})
	}

	copy(text[0x400:], []byte{0x48, 0x89, 0xc8, 0xc3})

	funcs := []syntheticFunc{
		{begin: 0x1100, end: 0x1160},
		{begin: 0x1200, end: 0x1280},
		{begin: 0x1300, end: 0x1380},
		{begin: 0x1400, end: 0x1410},
	}
	return buildTestPE64(text, rdata, funcs, nil)
}

func TestRemoteControlPatcherRoundTrip(t *testing.T) {
	for _, alt := range []bool{false, true} {
		name := "default"
		if alt {
			name = "alt-codegen"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			exePath := filepath.Join(dir, "PICO Connect.Remote Control.exe")
			orig := buildSyntheticRemoteControlPE(alt)
			if err := os.WriteFile(exePath, orig, 0644); err != nil {
				t.Fatalf("write: %v", err)
			}

			p := NewRemoteControlPatcher("test-rc", exePath)
			st := p.Status()
			if st.State != StateUnpatched {
				t.Fatalf("initial status = %+v, want unpatched", st)
			}
			if err := p.Apply(); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			st = p.Status()
			if st.State != StatePatched || !st.HasBackup {
				t.Fatalf("patched status = %+v, want patched", st)
			}
			if err := p.Apply(); err != nil {
				t.Fatalf("second Apply: %v", err)
			}
			restored, err := p.Restore()
			if err != nil || !restored {
				t.Fatalf("Restore = (%v, %v)", restored, err)
			}
			got, _ := os.ReadFile(exePath)
			if !bytes.Equal(got, orig) {
				t.Fatal("restored exe differs from original")
			}
		})
	}
}

func TestRemoteControlPatcherRejectsCorruptInit(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "PICO Connect.Remote Control.exe")
	broken := buildSyntheticRemoteControlPE(false)
	broken[0x200+0x303] = 0x01 // active_ byte in packed dword
	if err := os.WriteFile(exePath, broken, 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	p := NewRemoteControlPatcher("test-rc", exePath)
	st := p.Status()
	if st.State != StateUnknown {
		t.Fatalf("corrupt status = %+v, want unknown", st)
	}
	if err := p.Apply(); err == nil {
		t.Fatal("Apply succeeded on corrupted WinInputTap init, want error")
	}
}
