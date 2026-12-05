package peutil

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"os"
	"sort"

	"golang.org/x/arch/x86/x86asm"
)

type Section struct {
	Name           string
	VirtualAddress uint32
	RawOffset      uint32
	RawSize        uint32
}

type FuncBounds struct {
	BeginRVA uint32
	EndRVA   uint32
}

type DecodedInst struct {
	RVA  uint32
	Off  int
	Inst x86asm.Inst
}

func (d DecodedInst) RIPTarget() (uint32, bool) {
	for _, arg := range d.Inst.Args {
		if arg == nil {
			break
		}
		if mem, ok := arg.(x86asm.Mem); ok && mem.Base == x86asm.RIP {
			return uint32(int64(d.RVA) + int64(d.Inst.Len) + mem.Disp), true
		}
	}
	return 0, false
}

func (d DecodedInst) BranchTarget() (uint32, bool) {
	if d.Inst.Args[0] == nil {
		return 0, false
	}
	rel, ok := d.Inst.Args[0].(x86asm.Rel)
	if !ok {
		return 0, false
	}
	return uint32(int64(d.RVA) + int64(d.Inst.Len) + int64(rel)), true
}

func (d DecodedInst) HasImm(val int64) bool {
	for _, arg := range d.Inst.Args {
		if arg == nil {
			break
		}
		if imm, ok := arg.(x86asm.Imm); ok && int64(imm) == val {
			return true
		}
	}
	return false
}

type Binary struct {
	Data         []byte
	Sections     []Section
	Text         Section
	funcs        []FuncBounds
	prefixMaxEnd []uint32
	exports      map[string]uint32
}

func Open(path string) (*Binary, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func Parse(data []byte) (*Binary, error) {
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse PE: %w", err)
	}
	defer func() { _ = f.Close() }()

	opt, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		return nil, fmt.Errorf("expected PE64 optional header")
	}

	b := &Binary{
		Data:    data,
		exports: make(map[string]uint32),
	}

	var hasText bool
	var pdataSec *Section
	for _, s := range f.Sections {
		sec := Section{
			Name:           s.Name,
			VirtualAddress: s.VirtualAddress,
			RawOffset:      s.Offset,
			RawSize:        s.Size,
		}
		b.Sections = append(b.Sections, sec)
		if sec.Name == ".text" {
			b.Text = sec
			hasText = true
		}
		if sec.Name == ".pdata" {
			copySec := sec
			pdataSec = &copySec
		}
	}
	if !hasText {
		return nil, fmt.Errorf("missing .text section")
	}

	if pdataSec != nil {
		b.parsePData(*pdataSec)
	}
	if len(opt.DataDirectory) > pe.IMAGE_DIRECTORY_ENTRY_EXPORT {
		dir := opt.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_EXPORT]
		if dir.VirtualAddress != 0 && dir.Size != 0 {
			b.parseExports(dir.VirtualAddress, dir.Size)
		}
	}
	return b, nil
}

func (b *Binary) parsePData(sec Section) {
	start := int(sec.RawOffset)
	end := start + int(sec.RawSize)
	if end > len(b.Data) {
		end = len(b.Data)
	}
	for off := start; off+12 <= end; off += 12 {
		beginRVA := binary.LittleEndian.Uint32(b.Data[off : off+4])
		endRVA := binary.LittleEndian.Uint32(b.Data[off+4 : off+8])
		if beginRVA == 0 && endRVA == 0 {
			break
		}
		if endRVA > beginRVA {
			b.funcs = append(b.funcs, FuncBounds{BeginRVA: beginRVA, EndRVA: endRVA})
		}
	}
	sort.Slice(b.funcs, func(i, j int) bool {
		if b.funcs[i].BeginRVA != b.funcs[j].BeginRVA {
			return b.funcs[i].BeginRVA < b.funcs[j].BeginRVA
		}
		return b.funcs[i].EndRVA > b.funcs[j].EndRVA
	})
	b.prefixMaxEnd = make([]uint32, len(b.funcs))
	var maxEnd uint32
	for i, fn := range b.funcs {
		if fn.EndRVA > maxEnd {
			maxEnd = fn.EndRVA
		}
		b.prefixMaxEnd[i] = maxEnd
	}
}

func (b *Binary) parseExports(dirRVA, dirSize uint32) {
	dirOff, ok := b.RVAToOffset(dirRVA)
	if !ok || dirOff+40 > len(b.Data) {
		return
	}
	numFuncs := int(binary.LittleEndian.Uint32(b.Data[dirOff+20 : dirOff+24]))
	numNames := int(binary.LittleEndian.Uint32(b.Data[dirOff+24 : dirOff+28]))
	funcsRVA := binary.LittleEndian.Uint32(b.Data[dirOff+28 : dirOff+32])
	namesRVA := binary.LittleEndian.Uint32(b.Data[dirOff+32 : dirOff+36])
	ordsRVA := binary.LittleEndian.Uint32(b.Data[dirOff+36 : dirOff+40])

	funcsOff, okF := b.RVAToOffset(funcsRVA)
	namesOff, okN := b.RVAToOffset(namesRVA)
	ordsOff, okO := b.RVAToOffset(ordsRVA)
	if !okF || !okN || !okO {
		return
	}

	for i := 0; i < numNames; i++ {
		if namesOff+i*4+4 > len(b.Data) || ordsOff+i*2+2 > len(b.Data) {
			break
		}
		nameRVA := binary.LittleEndian.Uint32(b.Data[namesOff+i*4 : namesOff+i*4+4])
		nameOff, ok := b.RVAToOffset(nameRVA)
		if !ok {
			continue
		}
		nul := bytes.IndexByte(b.Data[nameOff:], 0)
		if nul <= 0 {
			continue
		}
		name := string(b.Data[nameOff : nameOff+nul])

		ord := int(binary.LittleEndian.Uint16(b.Data[ordsOff+i*2 : ordsOff+i*2+2]))
		if ord >= numFuncs || funcsOff+ord*4+4 > len(b.Data) {
			continue
		}
		fnRVA := binary.LittleEndian.Uint32(b.Data[funcsOff+ord*4 : funcsOff+ord*4+4])
		// Forwarded exports point inside the export directory instead of code.
		if fnRVA >= dirRVA && fnRVA < dirRVA+dirSize {
			continue
		}
		b.exports[name] = fnRVA
	}
}

func (b *Binary) RVAToOffset(rva uint32) (int, bool) {
	for _, s := range b.Sections {
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.RawSize {
			off := int(s.RawOffset + (rva - s.VirtualAddress))
			if off >= 0 && off < len(b.Data) {
				return off, true
			}
		}
	}
	return 0, false
}

func (b *Binary) OffsetToRVA(off int) (uint32, bool) {
	if off < 0 || off >= len(b.Data) {
		return 0, false
	}
	uoff := uint32(off)
	for _, s := range b.Sections {
		if uoff >= s.RawOffset && uoff < s.RawOffset+s.RawSize {
			return s.VirtualAddress + (uoff - s.RawOffset), true
		}
	}
	return 0, false
}

func (b *Binary) SliceRVA(rva uint32, n int) ([]byte, bool) {
	if n < 0 {
		return nil, false
	}
	off, ok := b.RVAToOffset(rva)
	if !ok || off+n > len(b.Data) {
		return nil, false
	}
	return b.Data[off : off+n], true
}

func (b *Binary) FindFunctionBounds(rva uint32) (FuncBounds, bool) {
	idx := sort.Search(len(b.funcs), func(i int) bool {
		return b.funcs[i].BeginRVA > rva
	})
	for j := idx - 1; j >= 0 && b.prefixMaxEnd[j] > rva; j-- {
		if rva >= b.funcs[j].BeginRVA && rva < b.funcs[j].EndRVA {
			return b.funcs[j], true
		}
	}
	return FuncBounds{}, false
}

func (b *Binary) FindExportOffset(name string) (int, bool) {
	rva, ok := b.exports[name]
	if !ok {
		return 0, false
	}
	return b.RVAToOffset(rva)
}

func (b *Binary) FindStringRVA(needle []byte) (uint32, bool) {
	pos := 0
	for {
		idx := bytes.Index(b.Data[pos:], needle)
		if idx < 0 {
			return 0, false
		}
		abs := pos + idx
		if rva, ok := b.OffsetToRVA(abs); ok {
			return rva, true
		}
		pos = abs + 1
	}
}

func (b *Binary) FindStringRVANear(needle []byte, anchorOff, window int) (uint32, bool) {
	start := anchorOff - window
	if start < 0 {
		start = 0
	}
	end := anchorOff + window
	if end > len(b.Data) {
		end = len(b.Data)
	}
	for pos := start; pos < end; {
		idx := bytes.Index(b.Data[pos:end], needle)
		if idx < 0 {
			return 0, false
		}
		abs := pos + idx
		if abs == 0 || b.Data[abs-1] == 0 {
			return b.OffsetToRVA(abs)
		}
		pos = abs + 1
	}
	return 0, false
}

func (b *Binary) DecodeRange(beginRVA, endRVA uint32) ([]DecodedInst, error) {
	if endRVA <= beginRVA {
		return nil, fmt.Errorf("invalid decode range 0x%x..0x%x", beginRVA, endRVA)
	}
	startOff, ok := b.RVAToOffset(beginRVA)
	if !ok {
		return nil, fmt.Errorf("cannot map decode start RVA 0x%x", beginRVA)
	}
	bufLen := int(endRVA - beginRVA)
	if startOff+bufLen > len(b.Data) {
		bufLen = len(b.Data) - startOff
	}
	buf := b.Data[startOff : startOff+bufLen]

	out := make([]DecodedInst, 0, bufLen/4)
	for pos := 0; pos < len(buf); {
		inst, err := x86asm.Decode(buf[pos:], 64)
		if err != nil || inst.Len <= 0 {
			pos++
			continue
		}
		out = append(out, DecodedInst{
			RVA:  beginRVA + uint32(pos),
			Off:  startOff + pos,
			Inst: inst,
		})
		pos += inst.Len
	}
	return out, nil
}

func (b *Binary) FindRIPXRefs(targetRVA, beginRVA, endRVA uint32) []uint32 {
	tStart := b.Text.VirtualAddress
	tEnd := b.Text.VirtualAddress + b.Text.RawSize

	if beginRVA != 0 || endRVA != 0 {
		if beginRVA < tStart {
			beginRVA = tStart
		}
		if endRVA == 0 || endRVA > tEnd {
			endRVA = tEnd
		}
		return b.findRIPXRefsDecoded(targetRVA, beginRVA, endRVA)
	}

	if len(b.funcs) == 0 {
		return b.findRIPXRefsDecoded(targetRVA, tStart, tEnd)
	}

	startOff, ok := b.RVAToOffset(tStart)
	if !ok {
		return nil
	}
	bufLen := int(tEnd - tStart)
	if startOff+bufLen > len(b.Data) {
		bufLen = len(b.Data) - startOff
	}
	buf := b.Data[startOff : startOff+bufLen]

	seenFn := make(map[uint32]struct{})
	var hits []uint32
	for i := 0; i+4 <= len(buf); i++ {
		disp := int32(binary.LittleEndian.Uint32(buf[i : i+4]))
		delta := int64(targetRVA) - (int64(tStart+uint32(i+4)) + int64(disp))
		// RIP-relative disp32 may be followed by 0, 1, 2, or 4 immediate bytes.
		if delta != 0 && delta != 1 && delta != 2 && delta != 4 {
			continue
		}
		candRVA := tStart + uint32(i)
		fn, ok := b.FindFunctionBounds(candRVA)
		if !ok {
			continue
		}
		if _, done := seenFn[fn.BeginRVA]; done {
			continue
		}
		seenFn[fn.BeginRVA] = struct{}{}
		hits = append(hits, b.findRIPXRefsDecoded(targetRVA, fn.BeginRVA, fn.EndRVA)...)
	}
	return dedupSortUint32(hits)
}

func (b *Binary) findRIPXRefsDecoded(targetRVA, beginRVA, endRVA uint32) []uint32 {
	insts, err := b.DecodeRange(beginRVA, endRVA)
	if err != nil {
		return nil
	}
	var hits []uint32
	for _, d := range insts {
		if t, ok := d.RIPTarget(); ok && t == targetRVA {
			hits = append(hits, d.RVA)
		}
	}
	return hits
}

func (b *Binary) FindJumpThunks(targetRVA uint32) []uint32 {
	tStart := b.Text.VirtualAddress
	startOff, ok := b.RVAToOffset(tStart)
	if !ok {
		return nil
	}
	bufLen := int(b.Text.RawSize)
	if startOff+bufLen > len(b.Data) {
		bufLen = len(b.Data) - startOff
	}
	buf := b.Data[startOff : startOff+bufLen]

	var hits []uint32
	for i := 0; i+5 <= len(buf); i++ {
		if buf[i] != 0xe9 {
			continue
		}
		disp := int32(binary.LittleEndian.Uint32(buf[i+1 : i+5]))
		if uint32(int64(tStart+uint32(i+5))+int64(disp)) != targetRVA {
			continue
		}
		candRVA := tStart + uint32(i)
		// ILT thunks sit outside .pdata; decode only when inside a tracked function.
		if fn, ok := b.FindFunctionBounds(candRVA); ok {
			insts, err := b.DecodeRange(fn.BeginRVA, fn.EndRVA)
			if err != nil {
				continue
			}
			for _, d := range insts {
				if d.RVA == candRVA && d.Inst.Op == x86asm.JMP && d.Inst.Len == 5 {
					hits = append(hits, candRVA)
					break
				}
			}
			continue
		}
		hits = append(hits, candRVA)
	}
	return dedupSortUint32(hits)
}

func (b *Binary) FindCallSites(targetRVA, beginRVA, endRVA uint32) []uint32 {
	tStart := b.Text.VirtualAddress
	tEnd := b.Text.VirtualAddress + b.Text.RawSize

	if beginRVA != 0 || endRVA != 0 {
		if beginRVA < tStart {
			beginRVA = tStart
		}
		if endRVA == 0 || endRVA > tEnd {
			endRVA = tEnd
		}
		return b.findCallSitesDecoded(targetRVA, beginRVA, endRVA)
	}

	if len(b.funcs) == 0 {
		return b.findCallSitesDecoded(targetRVA, tStart, tEnd)
	}

	startOff, ok := b.RVAToOffset(tStart)
	if !ok {
		return nil
	}
	bufLen := int(tEnd - tStart)
	if startOff+bufLen > len(b.Data) {
		bufLen = len(b.Data) - startOff
	}
	buf := b.Data[startOff : startOff+bufLen]

	seenFn := make(map[uint32]struct{})
	var hits []uint32
	for i := 0; i+5 <= len(buf); i++ {
		if buf[i] != 0xe8 {
			continue
		}
		disp := int32(binary.LittleEndian.Uint32(buf[i+1 : i+5]))
		if uint32(int64(tStart+uint32(i+5))+int64(disp)) != targetRVA {
			continue
		}
		candRVA := tStart + uint32(i)
		fn, ok := b.FindFunctionBounds(candRVA)
		if !ok {
			continue
		}
		if _, done := seenFn[fn.BeginRVA]; done {
			continue
		}
		seenFn[fn.BeginRVA] = struct{}{}
		hits = append(hits, b.findCallSitesDecoded(targetRVA, fn.BeginRVA, fn.EndRVA)...)
	}
	return dedupSortUint32(hits)
}

func (b *Binary) findCallSitesDecoded(targetRVA, beginRVA, endRVA uint32) []uint32 {
	insts, err := b.DecodeRange(beginRVA, endRVA)
	if err != nil {
		return nil
	}
	var hits []uint32
	for _, d := range insts {
		if d.Inst.Op != x86asm.CALL {
			continue
		}
		if t, ok := d.BranchTarget(); ok && t == targetRVA {
			hits = append(hits, d.RVA)
		}
	}
	return hits
}

func dedupSortUint32(in []uint32) []uint32 {
	if len(in) <= 1 {
		return in
	}
	sort.Slice(in, func(i, j int) bool { return in[i] < in[j] })
	out := in[:1]
	for _, v := range in[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}
