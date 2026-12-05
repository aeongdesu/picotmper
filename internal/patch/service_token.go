package patch

import (
	"bytes"
	"fmt"

	"golang.org/x/arch/x86/x86asm"

	"picotmper/internal/peutil"
)

// Keep SteamVR on the standard user token so medium-integrity clients reach SteamVR_Namespace.
func locateSteamVRTokenSite(bin *peutil.Binary, sites *serviceSites) error {
	unavailRVA, fn, err := findUniqueFuncByString(
		bin,
		[]byte("Elevated interactive-user token unavailable\x00"),
		"SteamVR elevated token error",
	)
	if err != nil {
		return err
	}
	getRVA, ok := bin.FindStringRVA([]byte("Get interactive user token\x00"))
	if !ok {
		return fmt.Errorf("interactive user token string not found")
	}
	dupRVA, ok := bin.FindStringRVA([]byte("Duplicate elevated user token\x00"))
	if !ok {
		return fmt.Errorf("duplicate elevated token string not found")
	}
	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil {
		return fmt.Errorf("decode SteamVR user token helper: %w", err)
	}

	throwIdx := findXRefIndex(insts, unavailRVA)
	dupIdx := findXRefIndex(insts, dupRVA)
	if throwIdx < 0 || dupIdx < 0 || findXRefIndex(insts, getRVA) < 0 {
		return fmt.Errorf("incomplete string xrefs in SteamVR user token helper")
	}
	throwRVA := insts[throwIdx].RVA

	linkIdx, linkOff, linkNew, linkPatched, ok := findTokenLinkedBranch(bin, insts, dupIdx)
	if !ok {
		return fmt.Errorf("TokenLinkedToken escalation branch not found")
	}
	elevOff, elevNew, elevPatched, ok := findTokenElevationCheck(insts, linkIdx+1, dupIdx, throwRVA)
	if !ok {
		return fmt.Errorf("TokenElevation requirement branch not found")
	}

	sites.tokenLinkOff = linkOff
	sites.tokenLinkNew = linkNew
	sites.tokenLinkPatched = linkPatched
	sites.tokenElevOff = elevOff
	sites.tokenElevNew = elevNew
	sites.tokenElevPatched = elevPatched
	return nil
}

func findTokenLinkedBranch(bin *peutil.Binary, insts []peutil.DecodedInst, limitIdx int) (int, int, []byte, bool, bool) {
	for i := 0; i < limitIdx; i++ {
		if !matchMovReg32Imm(insts[i].Inst, x86asm.EDX, 0x12) {
			continue
		}
		for k := i + 1; k < limitIdx && k <= i+6; k++ {
			if !isCmpReg32Imm(insts[k].Inst, 3) || k+1 >= limitIdx {
				continue
			}
			j := insts[k+1]
			if j.Inst.Len == 2 {
				target, ok := j.BranchTarget()
				if !ok || !hasMovEDXImmBetween(insts, k+2, limitIdx, target, 0x13) {
					continue
				}
				if j.Inst.Op == x86asm.JNE && bin.Data[j.Off] == 0x75 {
					return k + 1, j.Off, []byte{0xeb}, false, true
				}
				if j.Inst.Op == x86asm.JMP && bin.Data[j.Off] == 0xeb {
					return k + 1, j.Off, []byte{0xeb}, true, true
				}
			}
			if j.Inst.Op == x86asm.JNE && j.Inst.Len == 6 && bin.Data[j.Off] == 0x0f && bin.Data[j.Off+1] == 0x85 {
				if target, ok := j.BranchTarget(); ok && hasMovEDXImmBetween(insts, k+2, limitIdx, target, 0x13) {
					return k + 1, j.Off, []byte{0x90, 0xe9}, false, true
				}
			}
			if k+2 < limitIdx && j.Inst.Op == x86asm.NOP && j.Inst.Len == 1 {
				jmp := insts[k+2]
				if jmp.Inst.Op == x86asm.JMP && jmp.Inst.Len == 5 && bin.Data[jmp.Off] == 0xe9 {
					if target, ok := jmp.BranchTarget(); ok && hasMovEDXImmBetween(insts, k+3, limitIdx, target, 0x13) {
						return k + 2, j.Off, []byte{0x90, 0xe9}, true, true
					}
				}
			}
		}
	}
	return 0, 0, nil, false, false
}

func isElevationFlagCheck(inst x86asm.Inst) bool {
	return isCmpReg32Reg32(inst) || isSelfTestReg32(inst) || isCmpReg32Imm(inst, 0)
}

func findTokenElevationCheck(insts []peutil.DecodedInst, startIdx, dupIdx int, throwRVA uint32) (int, []byte, bool, bool) {
	for i := startIdx; i < dupIdx; i++ {
		if !matchMovReg32Imm(insts[i].Inst, x86asm.EDX, 0x14) {
			continue
		}
		end := i + 12
		if end > dupIdx {
			end = dupIdx
		}
		sawCall := false
		for k := i + 1; k < end; k++ {
			op := insts[k].Inst.Op
			if op == x86asm.RET {
				break
			}
			if op == x86asm.CALL {
				sawCall = true
				continue
			}
			if !sawCall || !isElevationFlagCheck(insts[k].Inst) || k+1 >= dupIdx {
				continue
			}
			j := insts[k+1]
			if (j.Inst.Op == x86asm.JNE || j.Inst.Op == x86asm.JE) && (j.Inst.Len == 2 || j.Inst.Len == 6) {
				if target, ok := j.BranchTarget(); ok && target == throwRVA {
					return j.Off, bytes.Repeat([]byte{0x90}, j.Inst.Len), false, true
				}
			}
		}
		sawCall = false
		for k := i + 1; k < end; k++ {
			op := insts[k].Inst.Op
			if op == x86asm.RET {
				break
			}
			if op == x86asm.CALL {
				sawCall = true
				continue
			}
			if !sawCall || !isElevationFlagCheck(insts[k].Inst) {
				continue
			}
			nopRun := 0
			for m := k + 1; m < dupIdx && insts[m].Inst.Op == x86asm.NOP && insts[m].Inst.Len == 1; m++ {
				nopRun++
			}
			if nopRun == 2 || nopRun == 6 {
				return insts[k+1].Off, bytes.Repeat([]byte{0x90}, nopRun), true, true
			}
		}
	}
	return 0, nil, false, false
}

func hasMovEDXImmBetween(insts []peutil.DecodedInst, startIdx, limitIdx int, endRVA uint32, val int64) bool {
	for i := startIdx; i < limitIdx && insts[i].RVA < endRVA; i++ {
		if matchMovReg32Imm(insts[i].Inst, x86asm.EDX, val) {
			return true
		}
	}
	return false
}
