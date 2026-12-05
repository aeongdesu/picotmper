package patch

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/arch/x86/x86asm"

	"picotmper/internal/peutil"
)

type aadtCalcSite struct {
	off     int
	patch   []byte
	patched bool
}

// Legacy 10.6.x headsets expect fixed-foveated AADT (2/3, 11/20), not 20.6.x eye-tracked warp.
func locateLegacyAADTSite(bin *peutil.Binary, sites *serviceSites) error {
	_, fn, err := findUniqueFuncByString(
		bin,
		[]byte("ps_service::StreamingSessionExternal::AddSteamVRVideoSource\x00"),
		"AddSteamVRVideoSource",
	)
	if err != nil {
		return err
	}
	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil {
		return fmt.Errorf("decode AddSteamVRVideoSource: %w", err)
	}

	checked := make(map[uint32]*aadtCalcSite)
	var calc *aadtCalcSite
	var calcRVA uint32
	firstCallIdx := -1
	callCount := 0
	for i, d := range insts {
		if d.Inst.Op != x86asm.CALL {
			continue
		}
		callee, ok := d.BranchTarget()
		if !ok {
			continue
		}
		target := resolveJumpThunk(bin, callee)
		c, seen := checked[target]
		if !seen {
			c = matchAADTCalcFunc(bin, target)
			checked[target] = c
		}
		if c == nil {
			continue
		}
		if firstCallIdx < 0 {
			firstCallIdx = i
			calc = c
			calcRVA = target
		} else if target != calcRVA {
			return fmt.Errorf("multiple CalculateAADTResolution candidates found (0x%x, 0x%x)", calcRVA, target)
		}
		callCount++
	}
	if calc == nil || callCount < 2 {
		return fmt.Errorf("AADTProcessorHelper::CalculateAADTResolution call pair not found")
	}

	// DisplayPort branch writes use_aadt=false, exposing its stack slot.
	useBase, useDisp, dpClearIdx, ok := findDPUseAadtClear(insts, firstCallIdx)
	if !ok {
		return fmt.Errorf("AddSteamVRVideoSource dp use_aadt clear not found")
	}
	flagOff, flagPatched, ok := findEnableEtAadtInit(bin.Data, insts[:dpClearIdx], useBase, useDisp)
	if !ok {
		return fmt.Errorf("AddSteamVRVideoSource enable_et_aadt default init not found")
	}

	sites.aadtFlagByteOff = flagOff
	sites.aadtFlagPatched = flagPatched
	sites.aadtCalcOff = calc.off
	sites.aadtCalcNew = calc.patch
	sites.aadtCalcPatched = calc.patched
	return nil
}

func findDPUseAadtClear(insts []peutil.DecodedInst, firstCallIdx int) (x86asm.Reg, int64, int, bool) {
	jmpIdx := -1
	back := firstCallIdx - 6
	if back < 0 {
		back = 0
	}
	for i := firstCallIdx - 1; i >= back; i-- {
		if insts[i].Inst.Op == x86asm.JMP {
			jmpIdx = i
			break
		}
	}
	if jmpIdx <= 0 {
		return 0, 0, 0, false
	}
	limit := jmpIdx - 10
	if limit < 0 {
		limit = 0
	}
	for i := jmpIdx - 1; i >= limit; i-- {
		inst := insts[i].Inst
		if inst.Op != x86asm.MOV || inst.MemBytes != 1 {
			continue
		}
		mem, okM := inst.Args[0].(x86asm.Mem)
		imm, okI := inst.Args[1].(x86asm.Imm)
		if okM && okI && (mem.Base == x86asm.RBP || mem.Base == x86asm.RSP) && mem.Index == 0 && imm == 0 {
			return mem.Base, mem.Disp, i, true
		}
	}
	return 0, 0, 0, false
}

func findEnableEtAadtInit(data []byte, insts []peutil.DecodedInst, base x86asm.Reg, useDisp int64) (int, bool, bool) {
	// MSVC packs {use_aadt=1, enable_et_aadt=1} into one 16-bit store.
	for i := len(insts) - 1; i >= 0; i-- {
		d := insts[i]
		inst := d.Inst
		if inst.Op != x86asm.MOV {
			continue
		}
		mem, okM := inst.Args[0].(x86asm.Mem)
		imm, okI := inst.Args[1].(x86asm.Imm)
		if !okM || !okI || mem.Base != base || mem.Index != 0 {
			continue
		}
		if inst.MemBytes == 2 && mem.Disp == useDisp && (imm == 0x0101 || imm == 0x0001) {
			immOff := d.Off + inst.Len - 2
			if immOff >= d.Off && immOff+2 <= len(data) && data[immOff] == 0x01 && (data[immOff+1] == 0x01 || data[immOff+1] == 0x00) {
				return immOff + 1, data[immOff+1] == 0x00, true
			}
		}
	}
	for i := len(insts) - 1; i >= 0; i-- {
		d := insts[i]
		inst := d.Inst
		if inst.Op != x86asm.MOV || inst.MemBytes != 1 {
			continue
		}
		mem, okM := inst.Args[0].(x86asm.Mem)
		imm, okI := inst.Args[1].(x86asm.Imm)
		if !okM || !okI || mem.Base != base || mem.Index != 0 || mem.Disp != useDisp+1 || (imm != 0 && imm != 1) {
			continue
		}
		lo := i - 4
		if lo < 0 {
			lo = 0
		}
		hi := i + 5
		if hi > len(insts) {
			hi = len(insts)
		}
		for j := lo; j < hi; j++ {
			if j == i || insts[j].Inst.Op != x86asm.MOV || insts[j].Inst.MemBytes != 1 {
				continue
			}
			m2, okM2 := insts[j].Inst.Args[0].(x86asm.Mem)
			i2, okI2 := insts[j].Inst.Args[1].(x86asm.Imm)
			if okM2 && okI2 && m2.Base == base && m2.Index == 0 && m2.Disp == useDisp && i2 == 1 {
				immOff := d.Off + inst.Len - 1
				if immOff >= d.Off && immOff < len(data) && (data[immOff] == 0x01 || data[immOff] == 0x00) {
					return immOff, data[immOff] == 0x00, true
				}
			}
		}
	}
	return 0, false, false
}

func matchAADTCalcFunc(bin *peutil.Binary, rva uint32) *aadtCalcSite {
	endRVA := rva + 0x80
	if fn, ok := bin.FindFunctionBounds(rva); ok {
		if fn.BeginRVA != rva || fn.EndRVA-fn.BeginRVA > 0x200 {
			return nil
		}
		endRVA = fn.EndRVA
	}
	textEnd := bin.Text.VirtualAddress + bin.Text.RawSize
	if endRVA > textEnd {
		endRVA = textEnd
	}
	insts, err := bin.DecodeRange(rva, endRVA)
	if err != nil || len(insts) < 6 {
		return nil
	}

	if !isTestOrCmpDLZero(insts[0].Inst) {
		return nil
	}

	j := insts[1]
	var legacyRVA uint32
	var patchOff int
	var patchBytes []byte
	var patched bool
	var etStartIdx int

	switch {
	case j.Inst.Len == 2 && j.Inst.Op == x86asm.JE && bin.Data[j.Off] == 0x74:
		t, ok := j.BranchTarget()
		if !ok || t <= j.RVA {
			return nil
		}
		legacyRVA, patchOff, patchBytes, patched, etStartIdx = t, j.Off, []byte{0xeb}, false, 2
	case j.Inst.Len == 2 && j.Inst.Op == x86asm.JMP && bin.Data[j.Off] == 0xeb:
		t, ok := j.BranchTarget()
		if !ok || t <= j.RVA {
			return nil
		}
		legacyRVA, patchOff, patchBytes, patched, etStartIdx = t, j.Off, []byte{0xeb}, true, 2
	case j.Inst.Len == 6 && j.Inst.Op == x86asm.JE && bin.Data[j.Off] == 0x0f && bin.Data[j.Off+1] == 0x84:
		t, ok := j.BranchTarget()
		if !ok || t <= j.RVA {
			return nil
		}
		legacyRVA, patchOff, patchBytes, patched, etStartIdx = t, j.Off, []byte{0x90, 0xe9}, false, 2
	case j.Inst.Len == 1 && j.Inst.Op == x86asm.NOP && len(insts) >= 7 && insts[2].Inst.Op == x86asm.JMP && insts[2].Inst.Len == 5 && bin.Data[insts[2].Off] == 0xe9:
		t, ok := insts[2].BranchTarget()
		if !ok || t <= insts[2].RVA {
			return nil
		}
		legacyRVA, patchOff, patchBytes, patched, etStartIdx = t, j.Off, []byte{0x90, 0xe9}, true, 3
	default:
		return nil
	}

	var hasThreshold, hasETDiv12, hasETSar1 bool
	var hasLegacyDiv3, hasLegacyDiv20, hasLegacyMul11, hasLegacyRet bool
	for i := etStartIdx; i < len(insts); i++ {
		d := insts[i]
		if d.RVA >= legacyRVA && d.Inst.Op == x86asm.INT {
			break
		}
		if d.RVA < legacyRVA {
			if hasThreshold3000(bin, d) {
				hasThreshold = true
			}
			if d.HasImm(0x2aaaaaab) {
				hasETDiv12 = true
			}
			if d.Inst.Op == x86asm.SAR && d.HasImm(1) {
				hasETSar1 = true
			}
		} else {
			if d.HasImm(0x55555556) {
				hasLegacyDiv3 = true
			}
			if d.HasImm(0x66666667) {
				hasLegacyDiv20 = true
			}
			if d.Inst.Op == x86asm.IMUL && d.HasImm(0xb) {
				hasLegacyMul11 = true
			}
			if d.Inst.Op == x86asm.RET {
				hasLegacyRet = true
			}
		}
	}
	if !hasThreshold || !hasETDiv12 || !hasETSar1 || !hasLegacyDiv3 || !hasLegacyDiv20 || !hasLegacyMul11 || !hasLegacyRet {
		return nil
	}
	return &aadtCalcSite{
		off:     patchOff,
		patch:   patchBytes,
		patched: patched,
	}
}

func isTestOrCmpDLZero(inst x86asm.Inst) bool {
	if inst.Op == x86asm.TEST {
		r0, ok0 := inst.Args[0].(x86asm.Reg)
		r1, ok1 := inst.Args[1].(x86asm.Reg)
		return ok0 && ok1 && r0 == x86asm.DL && r1 == x86asm.DL
	}
	if inst.Op == x86asm.CMP {
		r0, ok0 := inst.Args[0].(x86asm.Reg)
		imm, okI := inst.Args[1].(x86asm.Imm)
		return ok0 && okI && r0 == x86asm.DL && imm == 0
	}
	return false
}

func hasThreshold3000(bin *peutil.Binary, d peutil.DecodedInst) bool {
	if d.Inst.Op != x86asm.CMP {
		return false
	}
	if d.HasImm(3000) {
		return true
	}
	t, ok := d.RIPTarget()
	if !ok {
		return false
	}
	raw, ok := bin.SliceRVA(t, 4)
	if !ok {
		return false
	}
	return int32(binary.LittleEndian.Uint32(raw)) == 3000
}
