package peutil

import (
	"encoding/binary"
	"testing"

	"golang.org/x/arch/x86/x86asm"
)

func buildSyntheticPE64(text, rdata, pdata []byte, exportDirRVA, exportDirSize uint32) []byte {
	const (
		fileAlign = 0x200
		sectAlign = 0x1000
		peOff     = 0x80
		textRVA   = 0x1000
		rdataRVA  = 0x2000
		pdataRVA  = 0x3000
		textRaw   = 0x200
		rdataRaw  = 0x400
		pdataRaw  = 0x600
		totalSize = 0x800
	)

	img := make([]byte, totalSize)
	img[0], img[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(img[0x3c:], peOff)

	copy(img[peOff:], []byte("PE\x00\x00"))
	fh := peOff + 4
	binary.LittleEndian.PutUint16(img[fh:], 0x8664)
	binary.LittleEndian.PutUint16(img[fh+2:], 3)
	binary.LittleEndian.PutUint16(img[fh+16:], 0xf0)
	binary.LittleEndian.PutUint16(img[fh+18:], 0x22)

	opt := fh + 20
	binary.LittleEndian.PutUint16(img[opt:], 0x20b)
	binary.LittleEndian.PutUint32(img[opt+32:], sectAlign)
	binary.LittleEndian.PutUint32(img[opt+36:], fileAlign)
	binary.LittleEndian.PutUint32(img[opt+56:], 0x4000)
	binary.LittleEndian.PutUint32(img[opt+60:], fileAlign)
	binary.LittleEndian.PutUint32(img[opt+108:], 16)
	binary.LittleEndian.PutUint32(img[opt+112:], exportDirRVA)
	binary.LittleEndian.PutUint32(img[opt+116:], exportDirSize)

	writeSec := func(idx int, name string, rva, rawOff uint32, content []byte) {
		so := opt + 0xf0 + idx*40
		copy(img[so:so+8], name)
		binary.LittleEndian.PutUint32(img[so+8:], uint32(len(content)))
		binary.LittleEndian.PutUint32(img[so+12:], rva)
		binary.LittleEndian.PutUint32(img[so+16:], fileAlign)
		binary.LittleEndian.PutUint32(img[so+20:], rawOff)
		copy(img[rawOff:], content)
	}
	writeSec(0, ".text", textRVA, textRaw, text)
	writeSec(1, ".rdata", rdataRVA, rdataRaw, rdata)
	writeSec(2, ".pdata", pdataRVA, pdataRaw, pdata)
	return img
}

func TestParseXRefPDataAndExports(t *testing.T) {
	rdata := make([]byte, 0x100)
	copy(rdata[0:], "hello_target\x00")

	const expBase = 0x40
	const expRVA = 0x2040
	binary.LittleEndian.PutUint32(rdata[expBase+20:], 1)
	binary.LittleEndian.PutUint32(rdata[expBase+24:], 1)
	binary.LittleEndian.PutUint32(rdata[expBase+28:], expRVA+0x30)
	binary.LittleEndian.PutUint32(rdata[expBase+32:], expRVA+0x34)
	binary.LittleEndian.PutUint32(rdata[expBase+36:], expRVA+0x38)
	binary.LittleEndian.PutUint32(rdata[expBase+0x30:], 0x1030)
	binary.LittleEndian.PutUint32(rdata[expBase+0x34:], expRVA+0x40)
	binary.LittleEndian.PutUint16(rdata[expBase+0x38:], 0)
	copy(rdata[expBase+0x40:], "TestExport\x00")

	text := make([]byte, 0x40)
	text[0], text[1], text[2] = 0x48, 0x8d, 0x15
	binary.LittleEndian.PutUint32(text[3:7], uint32(0x2000-0x1007))
	text[7] = 0xe8
	binary.LittleEndian.PutUint32(text[8:12], uint32(0x1030-0x100c))
	// Fake call 0x1030 inside mov rax, imm64.
	text[12], text[13] = 0x48, 0xb8
	text[14] = 0xe8
	binary.LittleEndian.PutUint32(text[15:19], uint32(0x1030-0x1013))
	text[22] = 0xc3
	text[0x30] = 0xc3

	pdata := make([]byte, 24)
	binary.LittleEndian.PutUint32(pdata[0:4], 0x1000)
	binary.LittleEndian.PutUint32(pdata[4:8], 0x1017)
	binary.LittleEndian.PutUint32(pdata[12:16], 0x1030)
	binary.LittleEndian.PutUint32(pdata[16:20], 0x1031)

	raw := buildSyntheticPE64(text, rdata, pdata, expRVA, 0x60)
	bin, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	strRVA, ok := bin.FindStringRVA([]byte("hello_target\x00"))
	if !ok || strRVA != 0x2000 {
		t.Fatalf("FindStringRVA = (0x%x, %v), want (0x2000, true)", strRVA, ok)
	}

	xrefs := bin.FindRIPXRefs(strRVA, 0, 0)
	if len(xrefs) != 1 || xrefs[0] != 0x1000 {
		t.Fatalf("FindRIPXRefs = %v, want [0x1000]", xrefs)
	}

	fb, ok := bin.FindFunctionBounds(xrefs[0])
	if !ok || fb.BeginRVA != 0x1000 || fb.EndRVA != 0x1017 {
		t.Fatalf("FindFunctionBounds = (%+v, %v), want (0x1000..0x1017, true)", fb, ok)
	}

	calls := bin.FindCallSites(0x1030, 0, 0)
	if len(calls) != 1 || calls[0] != 0x1007 {
		t.Fatalf("FindCallSites = %v, want [0x1007]", calls)
	}

	insts, err := bin.DecodeRange(fb.BeginRVA, fb.EndRVA)
	if err != nil || len(insts) != 4 || insts[0].Inst.Op != x86asm.LEA || insts[1].Inst.Op != x86asm.CALL {
		t.Fatalf("DecodeRange = (%d insts, %v), unexpected decode", len(insts), err)
	}

	expOff, ok := bin.FindExportOffset("TestExport")
	if !ok || expOff != 0x230 {
		t.Fatalf("FindExportOffset = (0x%x, %v), want (0x230, true)", expOff, ok)
	}
}

func TestFindFunctionBoundsOverlapAndGuards(t *testing.T) {
	rdata := make([]byte, 0x100)
	copy(rdata[0x00:], "myspace\x00space\x00")

	const expBase = 0x40
	const expRVA = 0x2040
	binary.LittleEndian.PutUint32(rdata[expBase+20:], 1)
	binary.LittleEndian.PutUint32(rdata[expBase+24:], 1)
	binary.LittleEndian.PutUint32(rdata[expBase+28:], expRVA+0x30)
	binary.LittleEndian.PutUint32(rdata[expBase+32:], expRVA+0x34)
	binary.LittleEndian.PutUint32(rdata[expBase+36:], expRVA+0x38)
	binary.LittleEndian.PutUint32(rdata[expBase+0x30:], 0x1000)
	binary.LittleEndian.PutUint32(rdata[expBase+0x34:], expRVA+0x40)
	binary.LittleEndian.PutUint16(rdata[expBase+0x38:], 2)
	copy(rdata[expBase+0x40:], "BadOrd\x00")

	text := make([]byte, 0x180)
	// Standalone ILT thunk (outside .pdata).
	target := uint32(0x1000)
	text[0x150] = 0xe9
	binary.LittleEndian.PutUint32(text[0x151:0x155], target-0x1155)
	// Fake 0xe9 inside mov rax, imm64.
	text[0x00], text[0x01] = 0x48, 0xb8
	text[0x02] = 0xe9
	binary.LittleEndian.PutUint32(text[0x03:0x07], target-0x1007)
	text[0x0a] = 0xc3

	pdata := make([]byte, 24)
	binary.LittleEndian.PutUint32(pdata[0:4], 0x1000)
	binary.LittleEndian.PutUint32(pdata[4:8], 0x1100)
	binary.LittleEndian.PutUint32(pdata[12:16], 0x1020)
	binary.LittleEndian.PutUint32(pdata[16:20], 0x1040)

	bin, err := Parse(buildSyntheticPE64(text, rdata, pdata, expRVA, 0x60))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	fb, ok := bin.FindFunctionBounds(0x1080)
	if !ok || fb.BeginRVA != 0x1000 || fb.EndRVA != 0x1100 {
		t.Fatalf("overlapping FindFunctionBounds(0x1080) = (%+v, %v), want 0x1000..0x1100", fb, ok)
	}
	if _, ok := bin.FindFunctionBounds(0x1120); ok {
		t.Fatal("expected gap RVA 0x1120 not to match .pdata")
	}
	if _, ok := bin.SliceRVA(0x1000, -1); ok {
		t.Fatal("SliceRVA accepted negative length")
	}
	if _, ok := bin.FindExportOffset("BadOrd"); ok {
		t.Fatal("parseExports accepted ordinal >= NumberOfFunctions")
	}
	spaceRVA, ok := bin.FindStringRVANear([]byte("space\x00"), 0x400, 64)
	if !ok || spaceRVA != 0x2008 {
		t.Fatalf("FindStringRVANear(space) = (0x%x, %v), want (0x2008, true)", spaceRVA, ok)
	}
	thunks := bin.FindJumpThunks(0x1000)
	if len(thunks) != 1 || thunks[0] != 0x1150 {
		t.Fatalf("FindJumpThunks = %v, want [0x1150]", thunks)
	}
}
