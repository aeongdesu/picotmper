package patch

import (
	"fmt"

	"golang.org/x/arch/x86/x86asm"

	"picotmper/internal/peutil"
)

type dynamicSerializeSites struct {
	skipOff     int
	skipNew     []byte
	skipPatched bool
	tailOff     int
	tailNew     []byte
	tailPatched bool
}

// Downgrade PicoDynamicPacket from 60-byte 20.6.x header to 48-byte 10.6.x layout.
func locateVideoPacketSite(bin *peutil.Binary, sites *serviceSites) error {
	_, fn, err := findUniqueFuncByString(
		bin,
		[]byte("ps_engine::VideoSenderDynamic::SendEncodedImage\x00"),
		"VideoSenderDynamic::SendEncodedImage",
	)
	if err != nil {
		return err
	}
	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil {
		return fmt.Errorf("decode VideoSenderDynamic::SendEncodedImage: %w", err)
	}

	checked := make(map[uint32]*dynamicSerializeSites)
	for i, d := range insts {
		if d.Inst.Op != x86asm.MOV || d.Inst.Len != 5 || bin.Data[d.Off] != 0xba {
			continue
		}
		reg, okR := d.Inst.Args[0].(x86asm.Reg)
		imm, okI := d.Inst.Args[1].(x86asm.Imm)
		if !okR || !okI || reg != x86asm.EDX || (imm != 0x3c && imm != 0x30) {
			continue
		}

		for k := i + 1; k < len(insts) && k <= i+12; k++ {
			op := insts[k].Inst.Op
			if op == x86asm.RET || op == x86asm.JMP {
				break
			}
			if op != x86asm.CALL {
				continue
			}
			calleeRVA, ok := insts[k].BranchTarget()
			if !ok {
				continue
			}
			ser, seen := checked[calleeRVA]
			if !seen {
				ser = locateDynamicSerializeSites(bin, calleeRVA)
				checked[calleeRVA] = ser
			}
			if ser == nil {
				continue
			}
			sites.videoSizeByteOff = d.Off + 1
			sites.videoSizePatched = imm == 0x30
			sites.videoSkipOff = ser.skipOff
			sites.videoSkipNew = ser.skipNew
			sites.videoSkipPatched = ser.skipPatched
			sites.videoTailOff = ser.tailOff
			sites.videoTailNew = ser.tailNew
			sites.videoTailPatched = ser.tailPatched
			return nil
		}
	}
	return fmt.Errorf("VideoSenderDynamic 60-byte header or PicoDynamicPacket::Serialize not found")
}

func locateDynamicSerializeSites(bin *peutil.Binary, calleeRVA uint32) *dynamicSerializeSites {
	fn, ok := bin.FindFunctionBounds(calleeRVA)
	if !ok || fn.BeginRVA != calleeRVA || fn.EndRVA-fn.BeginRVA < 0x40 {
		return nil
	}
	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil {
		return nil
	}

	for tsIdx, d := range insts {
		srcReg, ok := matchLoadReg64FromMem(d.Inst, 0x28)
		if !ok {
			continue
		}
		tsRVA := d.RVA

		dstReg := x86asm.Reg(0)
		var hasFieldA, hasFieldB bool
		fieldBEndIdx, field3EndIdx := -1, -1
		for j := tsIdx + 1; j < len(insts); j++ {
			inst := insts[j].Inst
			if dstReg == 0 {
				if base, ok := matchStoreByteToMem(inst, 0x04); ok {
					dstReg = base
				}
			}
			if matchLoadReg32FromBase(inst, srcReg, 0x30) {
				hasFieldA = true
			}
			if matchLoadReg32FromBase(inst, srcReg, 0x34) {
				hasFieldB = true
			}
			if dstReg != 0 && hasFieldB && fieldBEndIdx < 0 && matchStoreByteToBase(inst, dstReg, 0x13) {
				fieldBEndIdx = j
			}
			if dstReg != 0 && fieldBEndIdx >= 0 && matchStoreByteToBase(inst, dstReg, 0x17) {
				field3EndIdx = j
				break
			}
		}
		if dstReg == 0 || !hasFieldA || !hasFieldB || fieldBEndIdx < 0 || field3EndIdx < 0 {
			continue
		}
		epilogueIdx := field3EndIdx + 1
		if epilogueIdx >= len(insts) || !hasRetWithin(insts[epilogueIdx:], 8) {
			continue
		}
		epilogueRVA := insts[epilogueIdx].RVA

		tailSkipIdx := fieldBEndIdx + 1
		if tailSkipIdx >= field3EndIdx {
			continue
		}
		tailOff, tailNew, tailPatched, ok := matchSerializeTailSkip(insts, tailSkipIdx, srcReg, epilogueRVA)
		if !ok {
			continue
		}

		skipOff, skipNew, skipPatched, ok := matchSerializeFloatSkip(insts, tsIdx, srcReg, dstReg, tsRVA)
		if !ok {
			continue
		}

		return &dynamicSerializeSites{
			skipOff:     skipOff,
			skipNew:     skipNew,
			skipPatched: skipPatched,
			tailOff:     tailOff,
			tailNew:     tailNew,
			tailPatched: tailPatched,
		}
	}
	return nil
}

func matchSerializeTailSkip(insts []peutil.DecodedInst, idx int, srcReg x86asm.Reg, epilogueRVA uint32) (int, []byte, bool, bool) {
	d := insts[idx]
	if matchLoadReg32FromBase(d.Inst, srcReg, 0x38) && d.Inst.Len >= 2 {
		patchBytes, ok := encodeShortJmpPad(d.RVA, epilogueRVA, d.Inst.Len)
		if !ok {
			return 0, nil, false, false
		}
		return d.Off, patchBytes, false, true
	}
	if d.Inst.Op == x86asm.JMP && d.Inst.Len == 2 {
		if target, ok := d.BranchTarget(); ok && target == epilogueRVA {
			slotLen := 2
			for k := idx + 1; k < len(insts) && insts[k].Inst.Op == x86asm.NOP && insts[k].Inst.Len == 1; k++ {
				slotLen++
			}
			patchBytes, ok := encodeShortJmpPad(d.RVA, epilogueRVA, slotLen)
			if !ok {
				return 0, nil, false, false
			}
			return d.Off, patchBytes, true, true
		}
	}
	return 0, nil, false, false
}

func matchSerializeFloatSkip(insts []peutil.DecodedInst, tsIdx int, srcReg, dstReg x86asm.Reg, tsRVA uint32) (int, []byte, bool, bool) {
	for i := tsIdx - 1; i >= 0; i-- {
		if i+2 >= tsIdx {
			continue
		}
		prevDst, ok := matchLeaReg64Disp(insts[i].Inst, dstReg, 0x04)
		if !ok || !matchMovssStoreZero(insts[i+1].Inst, prevDst) {
			continue
		}

		skipIdx := i + 2
		s := insts[skipIdx]
		if matchMovssLoadDisp(s.Inst, srcReg, 0x20) && s.Inst.Len >= 5 {
			patchBytes, ok := encodeMovReg64AndShortJmp(dstReg, prevDst, s.RVA, tsRVA, s.Inst.Len)
			if !ok {
				return 0, nil, false, false
			}
			return s.Off, patchBytes, false, true
		}
		if skipIdx+1 < tsIdx && s.Inst.Op == x86asm.MOV && s.Inst.Len == 3 {
			r0, ok0 := s.Inst.Args[0].(x86asm.Reg)
			r1, ok1 := s.Inst.Args[1].(x86asm.Reg)
			j := insts[skipIdx+1]
			if ok0 && ok1 && r0 == dstReg && r1 == prevDst && j.Inst.Op == x86asm.JMP && j.Inst.Len == 2 {
				if target, ok := j.BranchTarget(); ok && target == tsRVA {
					slotLen := 5
					for k := skipIdx + 2; k < tsIdx && insts[k].Inst.Op == x86asm.NOP && insts[k].Inst.Len == 1; k++ {
						slotLen++
					}
					patchBytes, ok := encodeMovReg64AndShortJmp(dstReg, prevDst, s.RVA, tsRVA, slotLen)
					if !ok {
						return 0, nil, false, false
					}
					return s.Off, patchBytes, true, true
				}
			}
		}
	}
	return 0, nil, false, false
}

func matchLoadReg64FromMem(inst x86asm.Inst, disp int64) (x86asm.Reg, bool) {
	if inst.Op != x86asm.MOV {
		return 0, false
	}
	dst, okD := inst.Args[0].(x86asm.Reg)
	mem, okM := inst.Args[1].(x86asm.Mem)
	if !okD || !okM || !isReg64(dst) || !isReg64(mem.Base) || mem.Index != 0 || mem.Disp != disp {
		return 0, false
	}
	return mem.Base, true
}

func matchLoadReg32FromBase(inst x86asm.Inst, base x86asm.Reg, disp int64) bool {
	if inst.Op != x86asm.MOV {
		return false
	}
	dst, okD := inst.Args[0].(x86asm.Reg)
	mem, okM := inst.Args[1].(x86asm.Mem)
	return okD && okM && isReg32(dst) && mem.Base == base && mem.Index == 0 && mem.Disp == disp
}

func matchStoreByteToMem(inst x86asm.Inst, disp int64) (x86asm.Reg, bool) {
	if inst.Op != x86asm.MOV {
		return 0, false
	}
	mem, okM := inst.Args[0].(x86asm.Mem)
	src, okS := inst.Args[1].(x86asm.Reg)
	if !okM || !okS || !isReg64(mem.Base) || mem.Index != 0 || mem.Disp != disp || !isReg8(src) {
		return 0, false
	}
	return mem.Base, true
}

func matchStoreByteToBase(inst x86asm.Inst, base x86asm.Reg, disp int64) bool {
	got, ok := matchStoreByteToMem(inst, disp)
	return ok && got == base
}

func matchLeaReg64Disp(inst x86asm.Inst, dst x86asm.Reg, disp int64) (x86asm.Reg, bool) {
	if inst.Op != x86asm.LEA {
		return 0, false
	}
	r, okR := inst.Args[0].(x86asm.Reg)
	mem, okM := inst.Args[1].(x86asm.Mem)
	if !okR || !okM || r != dst || !isReg64(mem.Base) || mem.Index != 0 || mem.Disp != disp {
		return 0, false
	}
	return mem.Base, true
}

func matchMovssStoreZero(inst x86asm.Inst, base x86asm.Reg) bool {
	if inst.Op != x86asm.MOVSS {
		return false
	}
	mem, okM := inst.Args[0].(x86asm.Mem)
	_, okR := inst.Args[1].(x86asm.Reg)
	return okM && okR && mem.Base == base && mem.Index == 0 && mem.Disp == 0
}

func matchMovssLoadDisp(inst x86asm.Inst, base x86asm.Reg, disp int64) bool {
	if inst.Op != x86asm.MOVSS {
		return false
	}
	_, okR := inst.Args[0].(x86asm.Reg)
	mem, okM := inst.Args[1].(x86asm.Mem)
	return okR && okM && mem.Base == base && mem.Index == 0 && mem.Disp == disp
}

func hasRetWithin(insts []peutil.DecodedInst, limit int) bool {
	if len(insts) < limit {
		limit = len(insts)
	}
	for i := 0; i < limit; i++ {
		if insts[i].Inst.Op == x86asm.RET {
			return true
		}
	}
	return false
}

func encodeShortJmpPad(fromRVA, targetRVA uint32, slotLen int) ([]byte, bool) {
	if slotLen < 2 {
		return nil, false
	}
	rel := int64(targetRVA) - int64(fromRVA+2)
	if rel < -128 || rel > 127 {
		return nil, false
	}
	out := make([]byte, slotLen)
	out[0] = 0xeb
	out[1] = byte(int8(rel))
	for i := 2; i < slotLen; i++ {
		out[i] = 0x90
	}
	return out, true
}

// Rewind dstReg to prevDst so timestamps write at offset 0x20 instead of 0x28.
func encodeMovReg64AndShortJmp(dstReg, srcReg x86asm.Reg, fromRVA, targetRVA uint32, slotLen int) ([]byte, bool) {
	if slotLen < 5 {
		return nil, false
	}
	dstCode, okD := reg64Code(dstReg)
	srcCode, okS := reg64Code(srcReg)
	if !okD || !okS {
		return nil, false
	}
	rel := int64(targetRVA) - int64(fromRVA+5)
	if rel < -128 || rel > 127 {
		return nil, false
	}
	rex := byte(0x48)
	if srcCode >= 8 {
		rex |= 0x04
	}
	if dstCode >= 8 {
		rex |= 0x01
	}
	modRM := 0xc0 | ((srcCode & 7) << 3) | (dstCode & 7)

	out := make([]byte, slotLen)
	out[0] = rex
	out[1] = 0x89
	out[2] = modRM
	out[3] = 0xeb
	out[4] = byte(int8(rel))
	for i := 5; i < slotLen; i++ {
		out[i] = 0x90
	}
	return out, true
}
