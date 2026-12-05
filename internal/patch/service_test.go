package patch

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/arch/x86/x86asm"
)

func buildSyntheticServicePE(altCodegen bool) []byte {
	const textBase = 0x1000
	const rdataBase = 0x3000

	rdata := make([]byte, 0x300)
	mdnsOff := 0x00
	copy(rdata[mdnsOff:], mdnsOrigStr)
	startDiscOff := 0x40
	copy(rdata[startDiscOff:], "[discovery-diag] StartServiceDiscovery: id=\x00")
	remoteURLOff := 0x90
	copy(rdata[remoteURLOff:], "https://pico-setting-cn.picovr.com/service/settings/v3/?aid=329406\x00")
	usbEmitOff := 0xf0
	copy(rdata[usbEmitOff:], "ps_service::UsbFaultTelemetry::Emit\x00")
	videoSendOff := 0x130
	copy(rdata[videoSendOff:], "ps_engine::VideoSenderDynamic::SendEncodedImage\x00")
	tokGetOff := 0x170
	copy(rdata[tokGetOff:], "Get interactive user token\x00")
	tokDupOff := 0x1a0
	copy(rdata[tokDupOff:], "Duplicate elevated user token\x00")
	tokUnavailOff := 0x1d0
	copy(rdata[tokUnavailOff:], "Elevated interactive-user token unavailable\x00")
	addVROff := 0x210
	copy(rdata[addVROff:], "ps_service::StreamingSessionExternal::AddSteamVRVideoSource\x00")
	aadtThreshOff := 0x260
	binary.LittleEndian.PutUint32(rdata[aadtThreshOff:aadtThreshOff+4], 3000)

	text := bytes.Repeat([]byte{0x90}, 0xa00)

	// Signed disp8 (-0x80/-0x70) and ModRM for [rdx]/[rcx]+disp8.
	rbpDisp := byte(0x80)
	dstModRM := byte(0x42)
	if altCodegen {
		rbpDisp = 0x90
		dstModRM = 0x41
	}
	copy(text[0x10:], []byte{0xf3, 0x0f, 0x7f, 0x4d, rbpDisp})
	text[0x15], text[0x16], text[0x17] = 0x0f, 0x10, 0x05
	binary.LittleEndian.PutUint32(text[0x18:0x1c], rdataBase+uint32(mdnsOff)-(textBase+0x1c))
	// movzx eax, [rip+str+30]; mov [dst+0x1e], al; mov byte [dst+0x1f], 0
	text[0x30], text[0x31], text[0x32] = 0x0f, 0xb6, 0x05
	binary.LittleEndian.PutUint32(text[0x33:0x37], rdataBase+uint32(mdnsOff)+30-(textBase+0x37))
	copy(text[0x37:], []byte{0x88, dstModRM, 0x1e, 0xc6, dstModRM, 0x1f, 0x00})
	text[0x7f] = 0xc3

	putLEA(text, 0x110, textBase, rdataBase+uint32(startDiscOff), 0x48, 0x15)
	if altCodegen {
		// mov edx, 3; lea rcx, [rbp-0x60]; xor r8d, r8d; call 0x1200
		copy(text[0x130:], []byte{0xba, 0x03, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x4d, 0xa0, 0x45, 0x31, 0xc0, 0xe8})
		binary.LittleEndian.PutUint32(text[0x13d:0x141], uint32(0x1200-(textBase+0x141)))
	} else {
		copy(text[0x130:], []byte{0xba, 0x03, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x4d, 0x87, 0xe8})
		binary.LittleEndian.PutUint32(text[0x13a:0x13e], uint32(0x1200-(textBase+0x13e)))
	}
	text[0x17f] = 0xc3

	text[0x200] = 0xb8
	binary.LittleEndian.PutUint32(text[0x201:0x205], 61375)
	text[0x205] = 0xb8
	binary.LittleEndian.PutUint32(text[0x206:0x20a], 61735)
	text[0x20a] = 0xb8
	binary.LittleEndian.PutUint32(text[0x20b:0x20f], 61537)
	text[0x20f] = 0xc3

	if altCodegen {
		copy(text[0x300:], []byte{0x55, 0x56, 0x57, 0x48, 0x83, 0xec, 0x20})
	} else {
		copy(text[0x300:], []byte{0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x83, 0xec, 0x30})
	}
	putLEA(text, 0x330, textBase, rdataBase+uint32(remoteURLOff), 0x48, 0x1d)
	text[0x37f] = 0xc3

	if altCodegen {
		copy(text[0x400:], []byte{0x40, 0x53, 0x48, 0x83, 0xec, 0x20})
	} else {
		copy(text[0x400:], []byte{0x48, 0x89, 0x5c, 0x24, 0x18})
	}
	putLEA(text, 0x410, textBase, rdataBase+uint32(usbEmitOff), 0x48, 0x15)
	text[0x45f] = 0xc3

	putLEA(text, 0x500, textBase, rdataBase+uint32(videoSendOff), 0x48, 0x15)
	copy(text[0x520:], []byte{0xba, 0x3c, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x4c, 0x24, 0x60, 0xe8})
	binary.LittleEndian.PutUint32(text[0x52b:0x52f], uint32(0x1600-(textBase+0x52f)))
	text[0x57f] = 0xc3

	// PicoDynamicPacket::Serialize (60-byte wire layout): gaze +0x20, ts +0x28, fields +0x30/+0x34, tail +0x38.
	if altCodegen {
		// dst=r14, prevDst=r15, src=r13 (6-byte movss, 4-byte tail load).
		copy(text[0x610:], []byte{
			0x4d, 0x8d, 0x77, 0x04,
			0xf3, 0x41, 0x0f, 0x11, 0x07,
			0xf3, 0x41, 0x0f, 0x10, 0x45, 0x20,
			0x4d, 0x85, 0xf6,
		})
		copy(text[0x630:], []byte{
			0x49, 0x8b, 0x4d, 0x28,
			0x41, 0x88, 0x46, 0x04,
			0x41, 0x8b, 0x4d, 0x30,
			0x41, 0x88, 0x46, 0x0c,
			0x41, 0x8b, 0x4d, 0x34,
			0x41, 0x88, 0x4e, 0x13,
			0x45, 0x8b, 0x45, 0x38,
			0x41, 0x88, 0x4e, 0x17,
			0x48, 0x83, 0xc4, 0x20,
			0xc3,
		})
	} else {
		// dst=rbx, prevDst=rsi, src=rdi.
		copy(text[0x610:], []byte{
			0x48, 0x8d, 0x5e, 0x04,
			0xf3, 0x0f, 0x11, 0x06,
			0xf3, 0x0f, 0x10, 0x47, 0x20,
			0x48, 0x85, 0xdb,
		})
		copy(text[0x630:], []byte{
			0x48, 0x8b, 0x4f, 0x28,
			0x88, 0x43, 0x04,
			0x8b, 0x4f, 0x30,
			0x88, 0x43, 0x0c,
			0x8b, 0x4f, 0x34,
			0x88, 0x4b, 0x13,
			0x8b, 0x4f, 0x38,
			0x8b, 0xc1,
			0x88, 0x4b, 0x17,
			0x48, 0x83, 0xc4, 0x20,
			0xc3,
		})
	}

	putCallRel := func(dispOff int, target uint32) {
		binary.LittleEndian.PutUint32(text[dispOff:dispOff+4], target-uint32(textBase+dispOff+4))
	}
	putLEA(text, 0x700, textBase, rdataBase+uint32(tokGetOff), 0x48, 0x15)
	copy(text[0x707:], []byte{0xba, 0x12, 0x00, 0x00, 0x00, 0xe8})
	putCallRel(0x70d, 0x1200)
	copy(text[0x711:], []byte{0x83, 0xf8, 0x03})
	if altCodegen {
		// 6-byte near branches; test+je elevation check.
		copy(text[0x714:], []byte{0x0f, 0x85, 0x0a, 0x00, 0x00, 0x00})
		copy(text[0x71a:], []byte{0xba, 0x13, 0x00, 0x00, 0x00, 0xe8})
		putCallRel(0x720, 0x1200)
		copy(text[0x724:], []byte{0xba, 0x14, 0x00, 0x00, 0x00, 0xe8})
		putCallRel(0x72a, 0x1200)
		copy(text[0x72e:], []byte{0x85, 0xc0, 0x0f, 0x84, 0x2a, 0x00, 0x00, 0x00})
		copy(text[0x736:], []byte{0x48, 0x8b, 0xcd})
		putLEA(text, 0x739, textBase, rdataBase+uint32(tokDupOff), 0x48, 0x15)
		text[0x740] = 0xc3
		putLEA(text, 0x760, textBase, rdataBase+uint32(tokUnavailOff), 0x48, 0x15)
		text[0x767] = 0xcc
	} else {
		// 2-byte short branches.
		copy(text[0x714:], []byte{0x75, 0x0a})
		copy(text[0x716:], []byte{0xba, 0x13, 0x00, 0x00, 0x00, 0xe8})
		putCallRel(0x71c, 0x1200)
		copy(text[0x720:], []byte{0xba, 0x14, 0x00, 0x00, 0x00, 0xe8})
		putCallRel(0x726, 0x1200)
		copy(text[0x72a:], []byte{0x33, 0xc9, 0x85, 0xc0, 0x0f, 0x95, 0xc1, 0x41, 0x3b, 0xcf, 0x75, 0x1a})
		copy(text[0x736:], []byte{0x48, 0x8b, 0xcd})
		putLEA(text, 0x739, textBase, rdataBase+uint32(tokDupOff), 0x48, 0x15)
		text[0x740] = 0xc3
		putLEA(text, 0x750, textBase, rdataBase+uint32(tokUnavailOff), 0x48, 0x15)
		text[0x757] = 0xcc
	}

	putLEA(text, 0x800, textBase, rdataBase+uint32(addVROff), 0x48, 0x15)
	if altCodegen {
		// Separate byte stores for [rbp-0x40] and [rbp-0x3f].
		copy(text[0x810:], []byte{0xc6, 0x45, 0xc0, 0x01, 0xc6, 0x45, 0xc1, 0x01})
		copy(text[0x830:], []byte{0xc6, 0x45, 0xc0, 0x00, 0xeb, 0x18})
		copy(text[0x836:], []byte{0xb2, 0x01, 0x8b, 0x4d, 0x80, 0xe8})
		putCallRel(0x83c, 0x1900)
		copy(text[0x840:], []byte{0xb2, 0x01, 0x8b, 0x4d, 0x88, 0xe8})
		putCallRel(0x846, 0x1900)
	} else {
		// Packed mov word [rbp-0x50], 0x0101.
		copy(text[0x810:], []byte{0x66, 0xc7, 0x45, 0xb0, 0x01, 0x01})
		copy(text[0x830:], []byte{0xc6, 0x45, 0xb0, 0x00, 0xeb, 0x18})
		copy(text[0x836:], []byte{0xb2, 0x01, 0x8b, 0x4d, 0x80, 0xe8})
		putCallRel(0x83c, 0x1900)
		copy(text[0x840:], []byte{0xb2, 0x01, 0x8b, 0x4d, 0x88, 0xe8})
		putCallRel(0x846, 0x1900)
	}
	text[0x8bf] = 0xc3

	// CalculateAADTResolution leaf (no .pdata).
	if altCodegen {
		// cmp dl, 0; je near 0x1930; cmp ecx, 3000; sar eax, 1; mov eax, 0x2aaaaaab; ret
		copy(text[0x900:], []byte{0x80, 0xfa, 0x00, 0x0f, 0x84, 0x27, 0x00, 0x00, 0x00})
		copy(text[0x909:], []byte{0x81, 0xf9, 0xb8, 0x0b, 0x00, 0x00, 0xd1, 0xf8, 0xb8, 0xab, 0xaa, 0xaa, 0x2a, 0xc3})
	} else {
		// test dl, dl; jz short 0x1930; cmp ecx, [rip+3000]; sar eax, 1; mov eax, 0x2aaaaaab; ret
		copy(text[0x900:], []byte{0x84, 0xd2, 0x74, 0x2c, 0x3b, 0x0d})
		binary.LittleEndian.PutUint32(text[0x906:0x90a], rdataBase+uint32(aadtThreshOff)-(textBase+0x90a))
		copy(text[0x90a:], []byte{0xd1, 0xf8, 0xb8, 0xab, 0xaa, 0xaa, 0x2a, 0xc3})
	}
	// Legacy branch: 2/3 (0x55555556) and 11/20 (imul 11, 0x66666667).
	copy(text[0x930:], []byte{
		0xb8, 0x56, 0x55, 0x55, 0x55,
		0x6b, 0xc9, 0x0b,
		0xb8, 0x67, 0x66, 0x66, 0x66,
		0xc3, 0xcc,
	})

	funcs := []syntheticFunc{
		{begin: 0x1000, end: 0x1080},
		{begin: 0x1100, end: 0x1180},
		{begin: 0x1200, end: 0x1240},
		{begin: 0x1300, end: 0x1380},
		{begin: 0x1400, end: 0x1460},
		{begin: 0x1500, end: 0x1580},
		{begin: 0x1600, end: 0x16c0},
		{begin: 0x1700, end: 0x17e0},
		{begin: 0x1800, end: 0x18c0},
	}
	return buildTestPE64(text, rdata, funcs, nil)
}

func TestServicePatcherRoundTrip(t *testing.T) {
	for _, alt := range []bool{false, true} {
		name := "default"
		if alt {
			name = "alt-codegen"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			exePath := filepath.Join(dir, "PICO Streaming Service.exe")
			orig := buildSyntheticServicePE(alt)
			if err := os.WriteFile(exePath, orig, 0644); err != nil {
				t.Fatalf("write synthetic service exe: %v", err)
			}

			p := NewServicePatcher("test-service", exePath)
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
			got, _ := os.ReadFile(exePath)
			if !bytes.Equal(got, orig) {
				t.Fatal("restored service exe differs from original")
			}
		})
	}
}

func TestEncodeMovReg64AndShortJmp(t *testing.T) {
	cases := []struct {
		dst     x86asm.Reg
		src     x86asm.Reg
		slotLen int
	}{
		{x86asm.RBX, x86asm.RSI, 5},
		{x86asm.R14, x86asm.R15, 6},
		{x86asm.R8, x86asm.RDI, 5},
		{x86asm.RAX, x86asm.R12, 6},
	}
	for _, tc := range cases {
		const fromRVA = 0x3701ed
		const targetRVA = 0x37021b
		raw, ok := encodeMovReg64AndShortJmp(tc.dst, tc.src, fromRVA, targetRVA, tc.slotLen)
		if !ok || len(raw) != tc.slotLen {
			t.Fatalf("encode(%v, %v) = (%x, %v)", tc.dst, tc.src, raw, ok)
		}
		m, err := x86asm.Decode(raw, 64)
		if err != nil || m.Op != x86asm.MOV || m.Len != 3 {
			t.Fatalf("decode mov(%v, %v): (%v, %v)", tc.dst, tc.src, m, err)
		}
		if m.Args[0] != tc.dst || m.Args[1] != tc.src {
			t.Fatalf("mov args = (%v, %v), want (%v, %v)", m.Args[0], m.Args[1], tc.dst, tc.src)
		}
		j, err := x86asm.Decode(raw[3:], 64)
		if err != nil || j.Op != x86asm.JMP || j.Len != 2 {
			t.Fatalf("decode jmp: (%v, %v)", j, err)
		}
		rel, ok := j.Args[0].(x86asm.Rel)
		if !ok || uint32(int64(fromRVA+3)+int64(j.Len)+int64(rel)) != targetRVA {
			t.Fatalf("jmp target mismatch: %v", j)
		}
		for _, b := range raw[5:] {
			if b != 0x90 {
				t.Fatalf("expected NOP pad, got 0x%x", b)
			}
		}
	}
}

func TestServicePatcherPartialVideoUpgrade(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "PICO Streaming Service.exe")
	orig := buildSyntheticServicePE(false)
	if err := os.WriteFile(exePath, orig, 0644); err != nil {
		t.Fatalf("write: %v", err)
	}

	partial := append([]byte(nil), orig...)
	partial[0x200+0x521] = 0x30
	if err := os.WriteFile(exePath, partial, 0644); err != nil {
		t.Fatalf("write partial: %v", err)
	}
	p := NewServicePatcher("test-service", exePath)
	if st := p.Status(); st.State != StatePartial {
		t.Fatalf("partial video status = %+v, want partial", st)
	}
	if err := p.Apply(); err != nil {
		t.Fatalf("upgrade Apply: %v", err)
	}
	if st := p.Status(); st.State != StatePatched {
		t.Fatalf("upgraded status = %+v, want patched", st)
	}
}

func TestServicePatcherPartialTokenUpgrade(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "PICO Streaming Service.exe")
	orig := buildSyntheticServicePE(false)

	partial := append([]byte(nil), orig...)
	partial[0x200+0x714] = 0xeb
	if err := os.WriteFile(exePath, partial, 0644); err != nil {
		t.Fatalf("write partial: %v", err)
	}
	p := NewServicePatcher("test-service", exePath)
	if st := p.Status(); st.State != StatePartial {
		t.Fatalf("partial token status = %+v, want partial", st)
	}
	if err := p.Apply(); err != nil {
		t.Fatalf("upgrade Apply: %v", err)
	}
	if st := p.Status(); st.State != StatePatched {
		t.Fatalf("upgraded status = %+v, want patched", st)
	}
}

func TestServicePatcherRejectsMissingTokenSite(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "PICO Streaming Service.exe")
	broken := buildSyntheticServicePE(false)
	broken[0x200+0x717] = 0x15
	if err := os.WriteFile(exePath, broken, 0644); err != nil {
		t.Fatalf("write broken: %v", err)
	}
	p := NewServicePatcher("test-service", exePath)
	if st := p.Status(); st.State != StateUnknown {
		t.Fatalf("broken token status = %+v, want unknown", st)
	}
	if err := p.Apply(); err == nil {
		t.Fatal("Apply succeeded on corrupted TokenLinkedToken site, want error")
	}
}

func TestServicePatcherPartialAADTUpgrade(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "PICO Streaming Service.exe")
	orig := buildSyntheticServicePE(false)

	partial := append([]byte(nil), orig...)
	partial[0x200+0x902] = 0xeb
	if err := os.WriteFile(exePath, partial, 0644); err != nil {
		t.Fatalf("write partial: %v", err)
	}
	p := NewServicePatcher("test-service", exePath)
	if st := p.Status(); st.State != StatePartial {
		t.Fatalf("partial AADT status = %+v, want partial", st)
	}
	if err := p.Apply(); err != nil {
		t.Fatalf("upgrade Apply: %v", err)
	}
	if st := p.Status(); st.State != StatePatched {
		t.Fatalf("upgraded status = %+v, want patched", st)
	}
}

func TestServicePatcherRejectsMissingAADTSite(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "PICO Streaming Service.exe")
	broken := buildSyntheticServicePE(false)
	broken[0x200+0x931] = 0x57 // 2/3 reciprocal byte
	if err := os.WriteFile(exePath, broken, 0644); err != nil {
		t.Fatalf("write broken: %v", err)
	}
	p := NewServicePatcher("test-service", exePath)
	if st := p.Status(); st.State != StateUnknown {
		t.Fatalf("broken AADT status = %+v, want unknown", st)
	}
	if err := p.Apply(); err == nil {
		t.Fatal("Apply succeeded on corrupted CalculateAADTResolution site, want error")
	}
}

func TestServicePatcherPartialMDNSUpgrade(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "PICO Streaming Service.exe")
	partial := buildSyntheticServicePE(false)
	idx := bytes.Index(partial, mdnsOrigStr)
	copy(partial[idx:idx+len(mdnsNewStr)], mdnsNewStr)
	if err := os.WriteFile(exePath, partial, 0644); err != nil {
		t.Fatalf("write partial mDNS: %v", err)
	}
	p := NewServicePatcher("test-service", exePath)
	if st := p.Status(); st.State != StatePartial {
		t.Fatalf("half-patched mDNS status = %+v, want partial", st)
	}
	if err := p.Apply(); err != nil {
		t.Fatalf("Apply partial mDNS: %v", err)
	}
	if st := p.Status(); st.State != StatePatched {
		t.Fatalf("upgraded mDNS status = %+v, want patched", st)
	}
}

func TestServicePatcherTokenCmpZeroRoundTrip(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "PICO Streaming Service.exe")
	raw := buildSyntheticServicePE(true)
	// cmp eax, 0; je short 0x1760; mov rcx, rbp
	copy(raw[0x200+0x72e:], []byte{0x83, 0xf8, 0x00, 0x74, 0x2d, 0x48, 0x8b, 0xcd})
	if err := os.WriteFile(exePath, raw, 0644); err != nil {
		t.Fatalf("write cmp-zero exe: %v", err)
	}
	p := NewServicePatcher("test-service", exePath)
	if err := p.Apply(); err != nil {
		t.Fatalf("Apply cmp-zero: %v", err)
	}
	if st := p.Status(); st.State != StatePatched {
		t.Fatalf("cmp-zero status after Apply = %+v, want patched", st)
	}
}
