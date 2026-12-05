package patch

import (
	"encoding/binary"
	"fmt"
	"slices"

	"golang.org/x/arch/x86/x86asm"

	"picotmper/internal/backup"
	"picotmper/internal/peutil"
)

type USBFilterPatcher struct {
	name string
	path string
}

func NewUSBFilterPatcher(name, path string) *USBFilterPatcher {
	return &USBFilterPatcher{name: name, path: path}
}

func (p *USBFilterPatcher) Name() string           { return p.name }
func (p *USBFilterPatcher) TargetPath() string     { return p.path }
func (p *USBFilterPatcher) Restore() (bool, error) { return backup.Restore(p.path) }

type usbFilterSites struct {
	variant            int
	unavailOff         int
	unavailPatch       bool
	matchOff           int
	matchPatched       bool
	matchNew           []byte
	reconnectOff       int
	reconnectNew       []byte
	reconnectPatched   bool
	connectSkipOff     int
	connectSkipPatched bool
}

func (p *USBFilterPatcher) Status() StatusInfo {
	info, bin := openPEStatus(p.name, p.path)
	if bin == nil {
		return info
	}

	sites, err := locateUSBFilterSites(bin)
	if err != nil {
		info.State = StateUnknown
		info.Detail = err.Error()
		return info
	}

	applied := 0
	if sites.unavailPatch {
		applied++
	}
	if sites.matchPatched {
		applied++
	}
	if sites.reconnectPatched {
		applied++
	}
	if sites.connectSkipPatched {
		applied++
	}

	switch applied {
	case 4:
		info.State = StatePatched
		info.Detail = fmt.Sprintf("variant %d, USB + TCP3", sites.variant)
	case 0:
		info.State = StateUnpatched
		info.Detail = fmt.Sprintf("variant %d", sites.variant)
	default:
		info.State = StatePartial
		info.Detail = fmt.Sprintf("variant %d (%d/4 applied)", sites.variant, applied)
	}
	return info
}

func (p *USBFilterPatcher) Apply() error {
	bin, err := peutil.Open(p.path)
	if err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}
	sites, err := locateUSBFilterSites(bin)
	if err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}
	if sites.unavailPatch && sites.matchPatched && sites.reconnectPatched && sites.connectSkipPatched {
		return nil
	}

	if _, err := backup.EnsureBackup(p.path); err != nil {
		return err
	}

	out := make([]byte, len(bin.Data))
	copy(out, bin.Data)
	// 0f 85 (jnz rel32) -> 90 e9 (nop + jmp rel32) skips unavailable product string check.
	if !sites.unavailPatch {
		out[sites.unavailOff] = 0x90
		out[sites.unavailOff+1] = 0xe9
	}
	if !sites.matchPatched {
		copy(out[sites.matchOff:sites.matchOff+len(sites.matchNew)], sites.matchNew)
	}
	// Skip HandleConnect's hello + TriggerSend block to avoid dereferencing an empty send_queue_.
	if !sites.reconnectPatched {
		copy(out[sites.reconnectOff:sites.reconnectOff+len(sites.reconnectNew)], sites.reconnectNew)
	}
	if !sites.connectSkipPatched {
		out[sites.connectSkipOff] = 0xeb
	}

	return backup.WriteAtomic(p.path, out)
}

func locateUSBFilterSites(bin *peutil.Binary) (*usbFilterSites, error) {
	notMatchRVA, fn, err := findUniqueFuncByString(
		bin,
		[]byte("skip device: product string not match swan/space, product=\x00"),
		"swan/space filter",
	)
	if err != nil {
		return nil, err
	}
	notMatchOff, ok := bin.RVAToOffset(notMatchRVA)
	if !ok {
		return nil, fmt.Errorf("failed to map filter string RVA")
	}

	unavailRVA, ok := bin.FindStringRVANear([]byte("skip device: product string unavailable\x00"), notMatchOff, 512)
	if !ok {
		return nil, fmt.Errorf("product string unavailable literal not found")
	}
	swanRVA, ok := bin.FindStringRVANear([]byte("swan\x00"), notMatchOff, 512)
	if !ok {
		return nil, fmt.Errorf("swan literal not found")
	}
	spaceRVA, ok := bin.FindStringRVANear([]byte("space\x00"), notMatchOff, 512)
	if !ok {
		return nil, fmt.Errorf("space literal not found")
	}

	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil {
		return nil, fmt.Errorf("decode CheckInDevice: %w", err)
	}

	unavailIdx := findXRefIndex(insts, unavailRVA)
	swanIdx := findXRefIndex(insts, swanRVA)
	spaceIdx := findXRefIndex(insts, spaceRVA)
	if unavailIdx < 0 || swanIdx < 0 || spaceIdx < 0 {
		return nil, fmt.Errorf("incomplete CheckInDevice string xrefs")
	}

	unavailOff, unavailPatched, err := findUnavailBranch(bin, insts, unavailIdx, swanIdx)
	if err != nil {
		return nil, err
	}

	reconnectOff, reconnectNew, reconnectPatched, enqBeginRVA, err := locateReconnectHelloSite(bin)
	if err != nil {
		return nil, err
	}
	connectSkipOff, connectSkipPatched, err := locateHandleConnectHelloGuard(bin, enqBeginRVA)
	if err != nil {
		return nil, err
	}

	sites, ok := findVariant1Match(insts, swanIdx, spaceIdx)
	if !ok {
		sites, ok = findVariant2Match(bin, insts, swanIdx, spaceIdx, fn.EndRVA)
	}
	if !ok {
		return nil, fmt.Errorf("unrecognized CheckInDevice swan/space filter codegen")
	}
	sites.unavailOff = unavailOff
	sites.unavailPatch = unavailPatched
	sites.reconnectOff = reconnectOff
	sites.reconnectNew = reconnectNew
	sites.reconnectPatched = reconnectPatched
	sites.connectSkipOff = connectSkipOff
	sites.connectSkipPatched = connectSkipPatched
	return sites, nil
}

func locateReconnectHelloSite(bin *peutil.Binary) (int, []byte, bool, uint32, error) {
	_, fn, err := findUniqueFuncByString(
		bin,
		[]byte("ps_base::TransportClientTcp3::EnqueueReconnectHello\x00"),
		"EnqueueReconnectHello",
	)
	if err != nil {
		return 0, nil, false, 0, err
	}
	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil || len(insts) == 0 {
		return 0, nil, false, 0, fmt.Errorf("failed to decode EnqueueReconnectHello at 0x%x", fn.BeginRVA)
	}

	var hasChan254, hasPRC1 bool
	for _, d := range insts {
		if d.HasImm(0xfe) || d.HasImm(-2) {
			hasChan254 = true
		}
		if d.HasImm(0x31435250) {
			hasPRC1 = true
		}
		if t, ok := d.RIPTarget(); ok {
			if s, ok := bin.SliceRVA(t, 4); ok && string(s) == "PRC1" {
				hasPRC1 = true
			}
		}
	}
	if !hasChan254 || !hasPRC1 {
		return 0, nil, false, 0, fmt.Errorf("EnqueueReconnectHello missing channel 254 or PRC1 marker")
	}

	off, ok := bin.RVAToOffset(fn.BeginRVA)
	if !ok {
		return 0, nil, false, 0, fmt.Errorf("failed to map EnqueueReconnectHello offset")
	}
	if insts[0].Inst.Op == x86asm.RET {
		return off, []byte{0xc3}, true, fn.BeginRVA, nil
	}
	if insts[0].Inst.Op == x86asm.INT {
		return 0, nil, false, 0, fmt.Errorf("unexpected EnqueueReconnectHello entry at 0x%x", fn.BeginRVA)
	}
	patchBytes := padToInstBoundary(insts, []byte{0xc3})
	if uint32(len(patchBytes)) > fn.EndRVA-fn.BeginRVA || off+len(patchBytes) > len(bin.Data) {
		patchBytes = []byte{0xc3}
	}
	return off, patchBytes, false, fn.BeginRVA, nil
}

func locateHandleConnectHelloGuard(bin *peutil.Binary, enqBeginRVA uint32) (int, bool, error) {
	_, trigFn, err := findUniqueFuncByString(
		bin,
		[]byte("ps_base::TransportClientTcp3::TriggerSend\x00"),
		"TriggerSend",
	)
	if err != nil {
		return 0, false, err
	}

	enqList := append([]uint32{enqBeginRVA}, bin.FindJumpThunks(enqBeginRVA)...)
	slices.Sort(enqList)
	enqList = slices.Compact(enqList)

	trigTargets := map[uint32]bool{trigFn.BeginRVA: true}
	for _, t := range bin.FindJumpThunks(trigFn.BeginRVA) {
		trigTargets[t] = true
	}

	found := false
	matchedOff := 0
	matchedPatched := false
	seenCaller := make(map[uint32]bool)
	for _, target := range enqList {
		for _, callRVA := range bin.FindCallSites(target, 0, 0) {
			fn, ok := bin.FindFunctionBounds(callRVA)
			if !ok || seenCaller[fn.BeginRVA] {
				continue
			}
			seenCaller[fn.BeginRVA] = true

			insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
			if err != nil {
				continue
			}
			for i, d := range insts {
				if d.RVA != callRVA || d.Inst.Op != x86asm.CALL {
					continue
				}
				trigIdx := -1
				for k := i + 1; k < len(insts) && k <= i+5; k++ {
					if insts[k].Inst.Op == x86asm.CALL {
						if ct, ok := insts[k].BranchTarget(); ok && trigTargets[ct] {
							trigIdx = k
							break
						}
					}
				}
				if trigIdx < 0 || trigIdx+1 >= len(insts) {
					continue
				}
				afterTrigRVA := insts[trigIdx+1].RVA
				for j := i - 1; j >= 0 && j >= i-4; j-- {
					g := insts[j]
					if g.Inst.Len != 2 {
						continue
					}
					bt, ok := g.BranchTarget()
					if !ok || bt != afterTrigRVA {
						continue
					}
					var patched bool
					switch {
					case g.Inst.Op == x86asm.JNE && bin.Data[g.Off] == 0x75:
						patched = false
					case g.Inst.Op == x86asm.JMP && bin.Data[g.Off] == 0xeb:
						patched = true
					default:
						continue
					}
					if found && matchedOff != g.Off {
						return 0, false, fmt.Errorf("multiple HandleConnect reconnect-hello guard branches found")
					}
					found = true
					matchedOff = g.Off
					matchedPatched = patched
				}
			}
		}
	}
	if !found {
		return 0, false, fmt.Errorf("HandleConnect reconnect-hello guard branch not found")
	}
	return matchedOff, matchedPatched, nil
}

func findUnavailBranch(bin *peutil.Binary, insts []peutil.DecodedInst, unavailIdx, swanIdx int) (int, bool, error) {
	unavailRVA := insts[unavailIdx].RVA
	swanRVA := insts[swanIdx].RVA

	for i := unavailIdx - 1; i >= 0; i-- {
		if !isSelfTestReg8(insts[i].Inst) {
			continue
		}
		if i+1 < len(insts) {
			j := insts[i+1]
			if j.Inst.Op == x86asm.JNE && j.Inst.Len == 6 &&
				bin.Data[j.Off] == 0x0f && bin.Data[j.Off+1] == 0x85 {
				if target, ok := j.BranchTarget(); ok && target > unavailRVA && target < swanRVA {
					return j.Off, false, nil
				}
			}
		}
		if i+2 < len(insts) {
			n, j := insts[i+1], insts[i+2]
			if n.Inst.Op == x86asm.NOP && n.Inst.Len == 1 &&
				j.Inst.Op == x86asm.JMP && j.Inst.Len == 5 &&
				bin.Data[j.Off] == 0xe9 {
				if target, ok := j.BranchTarget(); ok && target > unavailRVA && target < swanRVA {
					return n.Off, true, nil
				}
			}
		}
	}
	return 0, false, fmt.Errorf("product string unavailable branch not found")
}

func findVariant1Match(insts []peutil.DecodedInst, swanIdx, spaceIdx int) (*usbFilterSites, bool) {
	// Instruction after the failed "space" je is the matched entry block.
	matchedRVA := uint32(0)
	spaceRVA := insts[spaceIdx].RVA
	for i := spaceIdx + 1; i+2 < len(insts) && insts[i].RVA-spaceRVA <= 0x60; i++ {
		if isCmpReg64Imm(insts[i].Inst, -1) && insts[i+1].Inst.Op == x86asm.JE && insts[i+1].Inst.Len == 6 {
			matchedRVA = insts[i+2].RVA
			break
		}
	}
	if matchedRVA == 0 {
		return nil, false
	}

	swanRVA := insts[swanIdx].RVA
	for i := swanIdx - 1; i >= 0 && swanRVA-insts[i].RVA <= 0x40; i-- {
		if i+1 >= len(insts) {
			continue
		}
		a, b := insts[i], insts[i+1]
		if a.Inst.Len == 4 && b.Inst.Len == 2 &&
			isCmpReg64Imm(a.Inst, 4) && b.Inst.Op == x86asm.JB {
			return &usbFilterSites{
				variant:      1,
				matchOff:     a.Off,
				matchPatched: false,
				matchNew:     encodeJmpRel32Nop(a.RVA, matchedRVA),
			}, true
		}
		if a.Inst.Op == x86asm.JMP && a.Inst.Len == 5 &&
			b.Inst.Op == x86asm.NOP && b.Inst.Len == 1 {
			if target, ok := a.BranchTarget(); ok && target == matchedRVA {
				return &usbFilterSites{
					variant:      1,
					matchOff:     a.Off,
					matchPatched: true,
					matchNew:     encodeJmpRel32Nop(a.RVA, matchedRVA),
				}, true
			}
		}
	}
	return nil, false
}

func findVariant2Match(bin *peutil.Binary, insts []peutil.DecodedInst, swanIdx, spaceIdx int, endRVA uint32) (*usbFilterSites, bool) {
	if spaceIdx <= swanIdx {
		return nil, false
	}
	spaceRVA := insts[spaceIdx].RVA
	for i := swanIdx + 1; i < spaceIdx; i++ {
		if !isCmpReg64Imm(insts[i].Inst, -1) {
			continue
		}
		if i+1 < spaceIdx {
			j := insts[i+1]
			if j.Inst.Op == x86asm.JNE && j.Inst.Len == 6 &&
				bin.Data[j.Off] == 0x0f && bin.Data[j.Off+1] == 0x85 {
				if target, ok := j.BranchTarget(); ok && target > spaceRVA && target < endRVA {
					return &usbFilterSites{
						variant:      2,
						matchOff:     j.Off,
						matchPatched: false,
						matchNew:     []byte{0x90, 0xe9},
					}, true
				}
			}
		}
		if i+2 < spaceIdx {
			n, j := insts[i+1], insts[i+2]
			if n.Inst.Op == x86asm.NOP && n.Inst.Len == 1 &&
				j.Inst.Op == x86asm.JMP && j.Inst.Len == 5 &&
				bin.Data[j.Off] == 0xe9 {
				if target, ok := j.BranchTarget(); ok && target > spaceRVA && target < endRVA {
					return &usbFilterSites{
						variant:      2,
						matchOff:     n.Off,
						matchPatched: true,
						matchNew:     []byte{0x90, 0xe9},
					}, true
				}
			}
		}
	}
	return nil, false
}

func encodeJmpRel32Nop(fromRVA, targetRVA uint32) []byte {
	out := make([]byte, 6)
	out[0] = 0xe9
	rel := int32(targetRVA) - int32(fromRVA+5)
	binary.LittleEndian.PutUint32(out[1:5], uint32(rel))
	out[5] = 0x90
	return out
}
