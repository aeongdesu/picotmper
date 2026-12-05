package patch

import (
	"fmt"

	"golang.org/x/arch/x86/x86asm"

	"picotmper/internal/peutil"
)

func findUniqueFuncByString(bin *peutil.Binary, needle []byte, label string) (uint32, peutil.FuncBounds, error) {
	strRVA, ok := bin.FindStringRVA(needle)
	if !ok {
		return 0, peutil.FuncBounds{}, fmt.Errorf("%s string not found", label)
	}
	fn, err := findUniqueFuncByRVA(bin, strRVA, label)
	if err != nil {
		return 0, peutil.FuncBounds{}, err
	}
	return strRVA, fn, nil
}

func findUniqueFuncByRVA(bin *peutil.Binary, targetRVA uint32, label string) (peutil.FuncBounds, error) {
	xrefs := bin.FindRIPXRefs(targetRVA, 0, 0)
	if len(xrefs) == 0 {
		return peutil.FuncBounds{}, fmt.Errorf("no code xref to %s", label)
	}
	var matched peutil.FuncBounds
	found := false
	for _, xr := range xrefs {
		fn, ok := bin.FindFunctionBounds(xr)
		if !ok {
			return peutil.FuncBounds{}, fmt.Errorf("missing .pdata bounds for %s", label)
		}
		if !found {
			matched = fn
			found = true
			continue
		}
		if fn.BeginRVA != matched.BeginRVA {
			return peutil.FuncBounds{}, fmt.Errorf("multiple functions reference %s (0x%x, 0x%x)", label, matched.BeginRVA, fn.BeginRVA)
		}
	}
	return matched, nil
}

func findXRefIndex(insts []peutil.DecodedInst, targetRVA uint32) int {
	for i, d := range insts {
		if t, ok := d.RIPTarget(); ok && t == targetRVA {
			return i
		}
	}
	return -1
}

func resolveJumpThunk(bin *peutil.Binary, rva uint32) uint32 {
	raw, ok := bin.SliceRVA(rva, 5)
	if !ok || raw[0] != 0xe9 {
		return rva
	}
	inst, err := x86asm.Decode(raw, 64)
	if err != nil || inst.Op != x86asm.JMP || inst.Len != 5 {
		return rva
	}
	rel, ok := inst.Args[0].(x86asm.Rel)
	if !ok {
		return rva
	}
	return uint32(int64(rva) + int64(inst.Len) + int64(rel))
}

// Pad overwritten prologue bytes to an instruction boundary so DecodeRange stays aligned.
func padToInstBoundary(insts []peutil.DecodedInst, stub []byte) []byte {
	total := 0
	for _, d := range insts {
		total += d.Inst.Len
		if total >= len(stub) {
			break
		}
	}
	if total <= len(stub) {
		return append([]byte(nil), stub...)
	}
	out := make([]byte, total)
	copy(out, stub)
	for i := len(stub); i < total; i++ {
		out[i] = 0x90
	}
	return out
}

func allSingleByteNops(insts []peutil.DecodedInst) bool {
	for _, d := range insts {
		if d.Inst.Op != x86asm.NOP || d.Inst.Len != 1 {
			return false
		}
	}
	return true
}

func matchMovReg32Imm(inst x86asm.Inst, reg x86asm.Reg, val int64) bool {
	if inst.Op != x86asm.MOV {
		return false
	}
	r, okR := inst.Args[0].(x86asm.Reg)
	imm, okI := inst.Args[1].(x86asm.Imm)
	return okR && okI && r == reg && int64(imm) == val
}

func isSelfTestReg8(inst x86asm.Inst) bool {
	if inst.Op != x86asm.TEST {
		return false
	}
	r0, ok0 := inst.Args[0].(x86asm.Reg)
	r1, ok1 := inst.Args[1].(x86asm.Reg)
	return ok0 && ok1 && r0 == r1 && isReg8(r0)
}

func isSelfTestReg32(inst x86asm.Inst) bool {
	if inst.Op != x86asm.TEST {
		return false
	}
	r0, ok0 := inst.Args[0].(x86asm.Reg)
	r1, ok1 := inst.Args[1].(x86asm.Reg)
	return ok0 && ok1 && r0 == r1 && isReg32(r0)
}

func isCmpReg64Imm(inst x86asm.Inst, val int64) bool {
	if inst.Op != x86asm.CMP {
		return false
	}
	r, okR := inst.Args[0].(x86asm.Reg)
	imm, okI := inst.Args[1].(x86asm.Imm)
	return okR && okI && isReg64(r) && int64(imm) == val
}

func isCmpReg32Imm(inst x86asm.Inst, val int64) bool {
	if inst.Op != x86asm.CMP {
		return false
	}
	r, okR := inst.Args[0].(x86asm.Reg)
	imm, okI := inst.Args[1].(x86asm.Imm)
	return okR && okI && isReg32(r) && int64(imm) == val
}

func isCmpReg32Reg32(inst x86asm.Inst) bool {
	if inst.Op != x86asm.CMP {
		return false
	}
	r0, ok0 := inst.Args[0].(x86asm.Reg)
	r1, ok1 := inst.Args[1].(x86asm.Reg)
	return ok0 && ok1 && isReg32(r0) && isReg32(r1)
}

func isReg8(r x86asm.Reg) bool {
	switch r {
	case x86asm.AL, x86asm.CL, x86asm.DL, x86asm.BL,
		x86asm.AH, x86asm.CH, x86asm.DH, x86asm.BH,
		x86asm.SPB, x86asm.BPB, x86asm.SIB, x86asm.DIB,
		x86asm.R8B, x86asm.R9B, x86asm.R10B, x86asm.R11B,
		x86asm.R12B, x86asm.R13B, x86asm.R14B, x86asm.R15B:
		return true
	default:
		return false
	}
}

func isReg32(r x86asm.Reg) bool {
	switch r {
	case x86asm.EAX, x86asm.ECX, x86asm.EDX, x86asm.EBX,
		x86asm.ESP, x86asm.EBP, x86asm.ESI, x86asm.EDI,
		x86asm.R8L, x86asm.R9L, x86asm.R10L, x86asm.R11L,
		x86asm.R12L, x86asm.R13L, x86asm.R14L, x86asm.R15L:
		return true
	default:
		return false
	}
}

func isReg64(r x86asm.Reg) bool {
	_, ok := reg64Code(r)
	return ok
}

func reg64Code(r x86asm.Reg) (byte, bool) {
	switch r {
	case x86asm.RAX:
		return 0, true
	case x86asm.RCX:
		return 1, true
	case x86asm.RDX:
		return 2, true
	case x86asm.RBX:
		return 3, true
	case x86asm.RSP:
		return 4, true
	case x86asm.RBP:
		return 5, true
	case x86asm.RSI:
		return 6, true
	case x86asm.RDI:
		return 7, true
	case x86asm.R8:
		return 8, true
	case x86asm.R9:
		return 9, true
	case x86asm.R10:
		return 10, true
	case x86asm.R11:
		return 11, true
	case x86asm.R12:
		return 12, true
	case x86asm.R13:
		return 13, true
	case x86asm.R14:
		return 14, true
	case x86asm.R15:
		return 15, true
	default:
		return 0, false
	}
}
