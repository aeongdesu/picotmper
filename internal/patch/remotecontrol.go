package patch

import (
	"fmt"

	"golang.org/x/arch/x86/x86asm"

	"picotmper/internal/backup"
	"picotmper/internal/peutil"
)

type RemoteControlPatcher struct {
	name string
	path string
}

func NewRemoteControlPatcher(name, path string) *RemoteControlPatcher {
	return &RemoteControlPatcher{name: name, path: path}
}

func (p *RemoteControlPatcher) Name() string           { return p.name }
func (p *RemoteControlPatcher) TargetPath() string     { return p.path }
func (p *RemoteControlPatcher) Restore() (bool, error) { return backup.Restore(p.path) }

type remoteControlSite struct {
	kbdFwdByteOff int
	patched       bool
}

func (p *RemoteControlPatcher) Status() StatusInfo {
	info, bin := openPEStatus(p.name, p.path)
	if bin == nil {
		return info
	}

	site, err := locateRemoteControlSite(bin)
	if err != nil {
		info.State = StateUnknown
		info.Detail = err.Error()
		return info
	}

	if site.patched {
		info.State = StatePatched
		info.Detail = "KbdForward default off"
	} else {
		info.State = StateUnpatched
		info.Detail = "KbdForward default on"
	}
	return info
}

func (p *RemoteControlPatcher) Apply() error {
	bin, err := peutil.Open(p.path)
	if err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}
	site, err := locateRemoteControlSite(bin)
	if err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}
	if site.patched {
		return nil
	}

	if _, err := backup.EnsureBackup(p.path); err != nil {
		return err
	}

	out := make([]byte, len(bin.Data))
	copy(out, bin.Data)
	out[site.kbdFwdByteOff] = 0x00
	return backup.WriteAtomic(p.path, out)
}

// Legacy APKs never send kbd_forward_off, leaving PC keys swallowed unless default is false.
func locateRemoteControlSite(bin *peutil.Binary) (*remoteControlSite, error) {
	fwdOff, err := findKeyboardForwardFieldOffset(bin)
	if err != nil {
		return nil, err
	}

	ctorFn, err := findCaptureServerCtor(bin)
	if err != nil {
		return nil, err
	}
	ctorInsts, err := bin.DecodeRange(ctorFn.BeginRVA, ctorFn.EndRVA)
	if err != nil {
		return nil, fmt.Errorf("decode CaptureServerWin ctor: %w", err)
	}

	var matched *remoteControlSite
	seen := make(map[uint32]bool)
	for _, d := range ctorInsts {
		if d.Inst.Op != x86asm.CALL {
			continue
		}
		calleeRVA, ok := d.BranchTarget()
		if !ok {
			continue
		}
		targetRVA := resolveJumpThunk(bin, calleeRVA)
		if seen[targetRVA] {
			continue
		}
		seen[targetRVA] = true

		site := matchWinInputTapCtor(bin, targetRVA, fwdOff)
		if site == nil {
			continue
		}
		if matched != nil {
			return nil, fmt.Errorf("multiple WinInputTap constructor candidates found")
		}
		matched = site
	}
	if matched == nil {
		return nil, fmt.Errorf("WinInputTap keyboard_forward_enabled_ default init not found")
	}
	return matched, nil
}

func findKeyboardForwardFieldOffset(bin *peutil.Binary) (int64, error) {
	_, fn, err := findUniqueFuncByString(
		bin,
		[]byte("psdc::WinInputTap::SetKeyboardForwardEnabled\x00"),
		"WinInputTap::SetKeyboardForwardEnabled",
	)
	if err != nil {
		return 0, err
	}
	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil {
		return 0, fmt.Errorf("decode WinInputTap::SetKeyboardForwardEnabled: %w", err)
	}

	for i, d := range insts {
		if d.Inst.Op != x86asm.XCHG {
			continue
		}
		// Direct xchg [this+disp], reg8 or lea rcx, [this+disp] into an atomic_storage call.
		if mem, ok := d.Inst.Args[0].(x86asm.Mem); ok && d.Inst.MemBytes == 1 && isNonStackReg64(mem.Base) && mem.Index == 0 && mem.Disp >= 0x8 && mem.Disp <= 0x40 {
			return mem.Disp, nil
		}
		back := i - 4
		if back < 0 {
			back = 0
		}
		for j := i - 1; j >= back; j-- {
			if insts[j].Inst.Op != x86asm.LEA {
				continue
			}
			dst, okD := insts[j].Inst.Args[0].(x86asm.Reg)
			mem, okM := insts[j].Inst.Args[1].(x86asm.Mem)
			if okD && okM && dst == x86asm.RCX && isNonStackReg64(mem.Base) && mem.Index == 0 && mem.Disp >= 0x8 && mem.Disp <= 0x40 {
				return mem.Disp, nil
			}
		}
	}
	return 0, fmt.Errorf("atomic exchange for keyboard_forward_enabled_ not found")
}

func isNonStackReg64(r x86asm.Reg) bool {
	return isReg64(r) && r != x86asm.RBP && r != x86asm.RSP
}

func findCaptureServerCtor(bin *peutil.Binary) (peutil.FuncBounds, error) {
	inRVA, ok := bin.FindStringRVA([]byte("WinInput\x00"))
	if !ok {
		return peutil.FuncBounds{}, fmt.Errorf("WinInput string not found")
	}
	capRVA, ok := bin.FindStringRVA([]byte("WinCapture\x00"))
	if !ok {
		return peutil.FuncBounds{}, fmt.Errorf("WinCapture string not found")
	}
	dispRVA, ok := bin.FindStringRVA([]byte("WinDisplay\x00"))
	if !ok {
		return peutil.FuncBounds{}, fmt.Errorf("WinDisplay string not found")
	}

	var matched peutil.FuncBounds
	found := false
	seen := make(map[uint32]bool)
	for _, xr := range bin.FindRIPXRefs(inRVA, 0, 0) {
		fn, ok := bin.FindFunctionBounds(xr)
		if !ok || seen[fn.BeginRVA] {
			continue
		}
		seen[fn.BeginRVA] = true
		if len(bin.FindRIPXRefs(capRVA, fn.BeginRVA, fn.EndRVA)) > 0 &&
			len(bin.FindRIPXRefs(dispRVA, fn.BeginRVA, fn.EndRVA)) > 0 {
			if found {
				return peutil.FuncBounds{}, fmt.Errorf("multiple CaptureServerWin constructor candidates found")
			}
			matched = fn
			found = true
		}
	}
	if !found {
		return peutil.FuncBounds{}, fmt.Errorf("CaptureServerWin constructor not found")
	}
	return matched, nil
}

func matchWinInputTapCtor(bin *peutil.Binary, fnRVA uint32, fwdOff int64) *remoteControlSite {
	fn, ok := bin.FindFunctionBounds(fnRVA)
	if !ok || fn.BeginRVA != fnRVA {
		return nil
	}
	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil {
		return nil
	}

	var hasPeerDiscZero, hasNegOne, hasBuf300, hasBuf100 bool
	var site *remoteControlSite
	for _, d := range insts {
		inst := d.Inst
		if inst.Op != x86asm.MOV {
			continue
		}
		if mem, okM := inst.Args[0].(x86asm.Mem); okM && isNonStackReg64(mem.Base) && mem.Index == 0 {
			if imm, okI := inst.Args[1].(x86asm.Imm); okI {
				if inst.MemBytes == 1 && mem.Disp == fwdOff+1 && imm == 0 {
					hasPeerDiscZero = true
				}
				if inst.MemBytes == 4 && int32(imm) == -1 {
					hasNegOne = true
				}
				if byteOff, patched, ok := matchInitFlagStore(bin.Data, d, mem.Disp, fwdOff, imm); ok {
					site = &remoteControlSite{
						kbdFwdByteOff: byteOff,
						patched:       patched,
					}
				}
			}
		}
		if reg, okR := inst.Args[0].(x86asm.Reg); okR && reg == x86asm.R8L {
			if imm, okI := inst.Args[1].(x86asm.Imm); okI {
				if imm == 0x300 {
					hasBuf300 = true
				}
				if imm == 0x100 {
					hasBuf100 = true
				}
			}
		}
	}
	if site == nil || !hasPeerDiscZero || !hasNegOne || !hasBuf300 || !hasBuf100 {
		return nil
	}
	return site
}

func matchInitFlagStore(data []byte, d peutil.DecodedInst, storeDisp, targetDisp int64, imm x86asm.Imm) (int, bool, bool) {
	width := d.Inst.MemBytes
	if width != 1 && width != 2 && width != 4 {
		return 0, false, false
	}
	if targetDisp < storeDisp || targetDisp >= storeDisp+int64(width) {
		return 0, false, false
	}
	byteIdx := int(targetDisp - storeDisp)
	immOff := d.Off + d.Inst.Len - width
	if immOff < d.Off || immOff+width > len(data) {
		return 0, false, false
	}
	mask := uint64(0xff) << uint(byteIdx*8)
	val := uint64(imm) & ((uint64(1) << uint(width*8)) - 1)
	if val&^mask != 0 {
		return 0, false, false
	}
	b := data[immOff+byteIdx]
	if b != 0x00 && b != 0x01 {
		return 0, false, false
	}
	return immOff + byteIdx, b == 0x00, true
}
