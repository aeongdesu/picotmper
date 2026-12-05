package patch

import (
	"bytes"
	"fmt"

	"golang.org/x/arch/x86/x86asm"

	"picotmper/internal/backup"
	"picotmper/internal/peutil"
)

var (
	mdnsOrigStr = []byte("--service=_picoxrss2._tcp.local\x00")
	mdnsNewStr  = []byte("--service=_picoxrss._tcp.local\x00\x00")

	// Initializes an empty MSVC SSO std::string (_Mysize=0, _Myres=15) at [rcx] and returns rcx.
	remoteConfigPatchPrologue = []byte{
		0x0f, 0x57, 0xc0,
		0x0f, 0x11, 0x01,
		0x48, 0xc7, 0x41, 0x10, 0x00, 0x00, 0x00, 0x00,
		0x48, 0xc7, 0x41, 0x18, 0x0f, 0x00, 0x00, 0x00,
		0x48, 0x89, 0xc8,
		0xc3,
	}
)

type ServicePatcher struct {
	name string
	path string
}

func NewServicePatcher(name, path string) *ServicePatcher {
	return &ServicePatcher{name: name, path: path}
}

func (p *ServicePatcher) Name() string           { return p.name }
func (p *ServicePatcher) TargetPath() string     { return p.path }
func (p *ServicePatcher) Restore() (bool, error) { return backup.Restore(p.path) }

type serviceSites struct {
	mdnsStrOff       int
	mdnsStrPatched   bool
	mdnsTailOff      int
	mdnsTailNew      []byte
	mdnsTailPatched  bool
	broadcastByteOff int
	broadcastPatched bool
	remoteCfgOff     int
	remoteCfgNew     []byte
	remoteCfgPatched bool
	usbEmitOff       int
	usbEmitNew       []byte
	usbEmitPatched   bool
	videoSizeByteOff int
	videoSizePatched bool
	videoSkipOff     int
	videoSkipNew     []byte
	videoSkipPatched bool
	videoTailOff     int
	videoTailNew     []byte
	videoTailPatched bool
	tokenLinkOff     int
	tokenLinkNew     []byte
	tokenLinkPatched bool
	tokenElevOff     int
	tokenElevNew     []byte
	tokenElevPatched bool
	aadtFlagByteOff  int
	aadtFlagPatched  bool
	aadtCalcOff      int
	aadtCalcNew      []byte
	aadtCalcPatched  bool
}

func (s *serviceSites) mdnsPatched() bool    { return s.mdnsStrPatched && s.mdnsTailPatched }
func (s *serviceSites) mdnsAnyPatched() bool { return s.mdnsStrPatched || s.mdnsTailPatched }
func (s *serviceSites) videoPatched() bool {
	return s.videoSizePatched && s.videoSkipPatched && s.videoTailPatched
}
func (s *serviceSites) videoAnyPatched() bool {
	return s.videoSizePatched || s.videoSkipPatched || s.videoTailPatched
}
func (s *serviceSites) tokenPatched() bool    { return s.tokenLinkPatched && s.tokenElevPatched }
func (s *serviceSites) tokenAnyPatched() bool { return s.tokenLinkPatched || s.tokenElevPatched }
func (s *serviceSites) aadtPatched() bool     { return s.aadtFlagPatched && s.aadtCalcPatched }
func (s *serviceSites) aadtAnyPatched() bool  { return s.aadtFlagPatched || s.aadtCalcPatched }

func (p *ServicePatcher) Status() StatusInfo {
	info, bin := openPEStatus(p.name, p.path)
	if bin == nil {
		return info
	}

	sites, err := locateServiceSites(bin)
	if err != nil {
		info.State = StateUnknown
		info.Detail = err.Error()
		return info
	}

	count := 0
	for _, ok := range []bool{
		sites.mdnsPatched(),
		sites.broadcastPatched,
		sites.remoteCfgPatched,
		sites.usbEmitPatched,
		sites.videoPatched(),
		sites.tokenPatched(),
		sites.aadtPatched(),
	} {
		if ok {
			count++
		}
	}

	switch {
	case count == 7:
		info.State = StatePatched
		info.Detail = "mDNS + UDP:61375 + Video48 + LegacyAADT + UserToken + RemoteConfig + UsbTelemetry"
	case count == 0 && !sites.mdnsAnyPatched() && !sites.videoAnyPatched() && !sites.tokenAnyPatched() && !sites.aadtAnyPatched():
		info.State = StateUnpatched
		info.Detail = "0/7 applied"
	default:
		info.State = StatePartial
		info.Detail = fmt.Sprintf("%d/7 applied", count)
	}
	return info
}

func (p *ServicePatcher) Apply() error {
	bin, err := peutil.Open(p.path)
	if err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}
	sites, err := locateServiceSites(bin)
	if err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}
	if sites.mdnsPatched() && sites.broadcastPatched && sites.remoteCfgPatched && sites.usbEmitPatched && sites.videoPatched() && sites.tokenPatched() && sites.aadtPatched() {
		return nil
	}

	if _, err := backup.EnsureBackup(p.path); err != nil {
		return err
	}

	out := make([]byte, len(bin.Data))
	copy(out, bin.Data)

	if !sites.mdnsStrPatched {
		copy(out[sites.mdnsStrOff:sites.mdnsStrOff+len(mdnsNewStr)], mdnsNewStr)
	}
	if !sites.mdnsTailPatched {
		copy(out[sites.mdnsTailOff:sites.mdnsTailOff+len(sites.mdnsTailNew)], sites.mdnsTailNew)
	}
	if !sites.broadcastPatched {
		out[sites.broadcastByteOff] = 0x01
	}
	if !sites.remoteCfgPatched {
		copy(out[sites.remoteCfgOff:sites.remoteCfgOff+len(sites.remoteCfgNew)], sites.remoteCfgNew)
	}
	if !sites.usbEmitPatched {
		copy(out[sites.usbEmitOff:sites.usbEmitOff+len(sites.usbEmitNew)], sites.usbEmitNew)
	}
	if !sites.videoSizePatched {
		out[sites.videoSizeByteOff] = 0x30
	}
	if !sites.videoSkipPatched {
		copy(out[sites.videoSkipOff:sites.videoSkipOff+len(sites.videoSkipNew)], sites.videoSkipNew)
	}
	if !sites.videoTailPatched {
		copy(out[sites.videoTailOff:sites.videoTailOff+len(sites.videoTailNew)], sites.videoTailNew)
	}
	if !sites.tokenLinkPatched {
		copy(out[sites.tokenLinkOff:sites.tokenLinkOff+len(sites.tokenLinkNew)], sites.tokenLinkNew)
	}
	if !sites.tokenElevPatched {
		copy(out[sites.tokenElevOff:sites.tokenElevOff+len(sites.tokenElevNew)], sites.tokenElevNew)
	}
	if !sites.aadtFlagPatched {
		out[sites.aadtFlagByteOff] = 0x00
	}
	if !sites.aadtCalcPatched {
		copy(out[sites.aadtCalcOff:sites.aadtCalcOff+len(sites.aadtCalcNew)], sites.aadtCalcNew)
	}

	return backup.WriteAtomic(p.path, out)
}

func locateServiceSites(bin *peutil.Binary) (*serviceSites, error) {
	sites := &serviceSites{}
	for _, fn := range []func(*peutil.Binary, *serviceSites) error{
		locateMDNSSite,
		locateBroadcastSite,
		locateRemoteConfigSite,
		locateUSBTelemetrySite,
		locateVideoPacketSite,
		locateSteamVRTokenSite,
		locateLegacyAADTSite,
	} {
		if err := fn(bin, sites); err != nil {
			return nil, err
		}
	}
	return sites, nil
}

func locateMDNSSite(bin *peutil.Binary, sites *serviceSites) error {
	strRVA, isOrig := bin.FindStringRVA(mdnsOrigStr)
	strPatched := false
	if !isOrig {
		var ok bool
		strRVA, ok = bin.FindStringRVA(mdnsNewStr)
		if !ok {
			return fmt.Errorf("mDNS service string not found")
		}
		strPatched = true
	}
	strOff, ok := bin.RVAToOffset(strRVA)
	if !ok {
		return fmt.Errorf("failed to map mDNS string offset")
	}

	fn, err := findUniqueFuncByRVA(bin, strRVA, "mDNS service string")
	if err != nil {
		return err
	}
	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil {
		return fmt.Errorf("decode FindDeviceCommand: %w", err)
	}

	xrefIdx := findXRefIndex(insts, strRVA)
	if xrefIdx <= 0 {
		return fmt.Errorf("mDNS copy instruction not found in decoded function")
	}

	// Preceding store holds std::string {_Mysize, _Myres} on an RBP+disp8 slot.
	sizeMem, ok := insts[xrefIdx-1].Inst.Args[0].(x86asm.Mem)
	if !ok || sizeMem.Base != x86asm.RBP || sizeMem.Index != 0 || sizeMem.Disp < -128 || sizeMem.Disp > 127 {
		return fmt.Errorf("unexpected std::string size store before mDNS copy at 0x%x", insts[xrefIdx].RVA)
	}
	sizeDisp := byte(int8(sizeMem.Disp))

	xrefRVA := insts[xrefIdx].RVA
	for i := xrefIdx + 1; i < len(insts) && insts[i].RVA-xrefRVA <= 0x60; i++ {
		if i+2 < len(insts) {
			a, b, c := insts[i], insts[i+1], insts[i+2]
			if a.Inst.Len+b.Inst.Len+c.Inst.Len == 14 && a.Inst.Op == x86asm.MOVZX {
				t, okT := a.RIPTarget()
				bMem, okB := b.Inst.Args[0].(x86asm.Mem)
				cMem, okC := c.Inst.Args[0].(x86asm.Mem)
				cImm, okI := c.Inst.Args[1].(x86asm.Imm)
				if okT && t == strRVA+30 &&
					b.Inst.Op == x86asm.MOV && okB && bMem.Index == 0 && bMem.Disp == 0x1e &&
					c.Inst.Op == x86asm.MOV && okC && cMem.Index == 0 && cMem.Base == bMem.Base && cMem.Disp == 0x1f &&
					okI && cImm == 0 {
					tailNew, err := encodeMDNSTailPatch(cMem.Base, sizeDisp)
					if err != nil {
						return err
					}
					sites.mdnsStrOff = strOff
					sites.mdnsStrPatched = strPatched
					sites.mdnsTailOff = a.Off
					sites.mdnsTailNew = tailNew
					sites.mdnsTailPatched = false
					return nil
				}
			}
		}

		if i+7 < len(insts) {
			m0, m1 := insts[i], insts[i+1]
			mem0, ok0 := m0.Inst.Args[0].(x86asm.Mem)
			imm0, okI0 := m0.Inst.Args[1].(x86asm.Imm)
			mem1, ok1 := m1.Inst.Args[0].(x86asm.Mem)
			imm1, okI1 := m1.Inst.Args[1].(x86asm.Imm)
			if m0.Inst.Op == x86asm.MOV && m0.Inst.Len == 4 && ok0 && mem0.Index == 0 && mem0.Disp == 0x1e && okI0 && imm0 == 0 &&
				m1.Inst.Op == x86asm.MOV && m1.Inst.Len == 4 && ok1 && mem1.Base == x86asm.RBP && mem1.Index == 0 && mem1.Disp == sizeMem.Disp && okI1 && imm1 == 0x1e &&
				allSingleByteNops(insts[i+2:i+8]) {
				tailNew, err := encodeMDNSTailPatch(mem0.Base, sizeDisp)
				if err != nil {
					return err
				}
				sites.mdnsStrOff = strOff
				sites.mdnsStrPatched = strPatched
				sites.mdnsTailOff = m0.Off
				sites.mdnsTailNew = tailNew
				sites.mdnsTailPatched = true
				return nil
			}
		}
	}
	return fmt.Errorf("FindDeviceCommand 31-byte copy tail not found")
}

func encodeMDNSTailPatch(dstReg x86asm.Reg, rbpSizeDisp byte) ([]byte, error) {
	modRM, ok := modRMDisp8Reg64(dstReg)
	if !ok {
		return nil, fmt.Errorf("unsupported destination register %v in mDNS copy tail", dstReg)
	}
	// NUL-terminate at [dst+0x1e], set _Mysize to 30, pad with 6 NOPs.
	return []byte{
		0xc6, modRM, 0x1e, 0x00,
		0xc6, 0x45, rbpSizeDisp, 0x1e,
		0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
	}, nil
}

func modRMDisp8Reg64(r x86asm.Reg) (byte, bool) {
	switch r {
	case x86asm.RAX:
		return 0x40, true
	case x86asm.RCX:
		return 0x41, true
	case x86asm.RDX:
		return 0x42, true
	case x86asm.RBX:
		return 0x43, true
	case x86asm.RSI:
		return 0x46, true
	case x86asm.RDI:
		return 0x47, true
	default:
		return 0, false
	}
}

func locateBroadcastSite(bin *peutil.Binary, sites *serviceSites) error {
	_, fn, err := findUniqueFuncByString(
		bin,
		[]byte("[discovery-diag] StartServiceDiscovery: id=\x00"),
		"StartServiceDiscovery",
	)
	if err != nil {
		return err
	}

	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil {
		return fmt.Errorf("decode StartServiceDiscovery: %w", err)
	}

	checkedCallee := make(map[uint32]bool)
	for i, d := range insts {
		if d.Inst.Op != x86asm.CALL {
			continue
		}
		calleeRVA, ok := d.BranchTarget()
		if !ok {
			continue
		}
		isFactory, seen := checkedCallee[calleeRVA]
		if !seen {
			isFactory = isDiscoveryServerFactory(bin, calleeRVA)
			checkedCallee[calleeRVA] = isFactory
		}
		if !isFactory {
			continue
		}

		backLimit := i - 6
		if backLimit < 0 {
			backLimit = 0
		}
		for j := i - 1; j >= backLimit; j-- {
			prev := insts[j]
			if prev.Inst.Op == x86asm.CALL || prev.Inst.Op == x86asm.JMP || prev.Inst.Op == x86asm.RET {
				break
			}
			if prev.Inst.Op != x86asm.MOV || prev.Inst.Len != 5 || bin.Data[prev.Off] != 0xba {
				continue
			}
			reg, okR := prev.Inst.Args[0].(x86asm.Reg)
			imm, okI := prev.Inst.Args[1].(x86asm.Imm)
			if okR && okI && reg == x86asm.EDX && (imm == 3 || imm == 1) {
				sites.broadcastByteOff = prev.Off + 1
				sites.broadcastPatched = imm == 1
				return nil
			}
		}
	}
	return fmt.Errorf("CreateServiceDiscoveryServer broadcast call site not found")
}

func isDiscoveryServerFactory(bin *peutil.Binary, calleeRVA uint32) bool {
	fn, ok := bin.FindFunctionBounds(calleeRVA)
	if !ok {
		return false
	}
	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil {
		return false
	}
	var hasP1, hasP2, hasP3 bool
	for _, d := range insts {
		if d.HasImm(61375) {
			hasP1 = true
		}
		if d.HasImm(61735) {
			hasP2 = true
		}
		if d.HasImm(61537) {
			hasP3 = true
		}
		if hasP1 && hasP2 && hasP3 {
			return true
		}
	}
	return false
}

func locateRemoteConfigSite(bin *peutil.Binary, sites *serviceSites) error {
	_, fn, err := findUniqueFuncByString(
		bin,
		[]byte("https://pico-setting-cn.picovr.com/service/settings/v3/?aid=329406\x00"),
		"remote config URL",
	)
	if err != nil {
		return err
	}
	if fn.EndRVA-fn.BeginRVA < uint32(len(remoteConfigPatchPrologue)) {
		return fmt.Errorf("remote config URL builder function too small")
	}
	prologue, ok := bin.SliceRVA(fn.BeginRVA, len(remoteConfigPatchPrologue))
	if !ok {
		return fmt.Errorf("failed to read remote config URL builder prologue")
	}
	off, ok := bin.RVAToOffset(fn.BeginRVA)
	if !ok {
		return fmt.Errorf("failed to map remote config URL builder offset")
	}

	if bytes.Equal(prologue, remoteConfigPatchPrologue) {
		sites.remoteCfgOff = off
		sites.remoteCfgNew = remoteConfigPatchPrologue
		sites.remoteCfgPatched = true
		return nil
	}

	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil || len(insts) == 0 {
		return fmt.Errorf("failed to decode remote config URL builder at 0x%x", fn.BeginRVA)
	}
	if insts[0].Inst.Op == x86asm.RET || insts[0].Inst.Op == x86asm.INT {
		return fmt.Errorf("unexpected remote config URL builder entry opcode %v", insts[0].Inst.Op)
	}
	patchBytes := padToInstBoundary(insts, remoteConfigPatchPrologue)
	if uint32(len(patchBytes)) > fn.EndRVA-fn.BeginRVA || off+len(patchBytes) > len(bin.Data) {
		patchBytes = remoteConfigPatchPrologue
	}
	patchEndRVA := fn.BeginRVA + uint32(len(patchBytes))
	for _, d := range insts {
		if target, ok := d.BranchTarget(); ok && target > fn.BeginRVA && target < patchEndRVA {
			return fmt.Errorf("internal branch targets remote config prologue at 0x%x", target)
		}
	}

	sites.remoteCfgOff = off
	sites.remoteCfgNew = patchBytes
	sites.remoteCfgPatched = false
	return nil
}

func locateUSBTelemetrySite(bin *peutil.Binary, sites *serviceSites) error {
	_, fn, err := findUniqueFuncByString(
		bin,
		[]byte("ps_service::UsbFaultTelemetry::Emit\x00"),
		"UsbFaultTelemetry::Emit",
	)
	if err != nil {
		return err
	}
	insts, err := bin.DecodeRange(fn.BeginRVA, fn.EndRVA)
	if err != nil || len(insts) == 0 {
		return fmt.Errorf("failed to decode UsbFaultTelemetry::Emit at 0x%x", fn.BeginRVA)
	}
	off, ok := bin.RVAToOffset(fn.BeginRVA)
	if !ok {
		return fmt.Errorf("failed to map UsbFaultTelemetry::Emit offset")
	}

	if insts[0].Inst.Op == x86asm.RET {
		sites.usbEmitOff = off
		sites.usbEmitNew = []byte{0xc3}
		sites.usbEmitPatched = true
		return nil
	}
	if insts[0].Inst.Op == x86asm.INT {
		return fmt.Errorf("unexpected UsbFaultTelemetry::Emit entry at 0x%x", fn.BeginRVA)
	}
	patchBytes := padToInstBoundary(insts, []byte{0xc3})
	if uint32(len(patchBytes)) > fn.EndRVA-fn.BeginRVA || off+len(patchBytes) > len(bin.Data) {
		patchBytes = []byte{0xc3}
	}
	sites.usbEmitOff = off
	sites.usbEmitNew = patchBytes
	sites.usbEmitPatched = false
	return nil
}
