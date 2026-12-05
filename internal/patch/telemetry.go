package patch

import (
	"bytes"
	"fmt"

	"picotmper/internal/backup"
	"picotmper/internal/peutil"
)

var (
	stubRetVoid    = []byte{0xc3}
	stubRetZero    = []byte{0x31, 0xc0, 0xc3}
	stubRetThis    = []byte{0x48, 0x89, 0xc8, 0xc3}
	parfaitWinHTTP = []byte("Failed to open winhttp session. Error code: %u\x00")
)

type exportStub struct {
	symbol string
	stub   []byte
}

var parfaitExportStubs = []exportStub{
	{symbol: "?SetHost@ParfaitGlobalEnvBuilderBase@parfait@@QEAAAEAV12@PEBD@Z", stub: stubRetThis},
	{symbol: "?SetReportUrl@ParfaitGlobalEnvBuilderBase@parfait@@QEAAAEAV12@PEBD@Z", stub: stubRetThis},
	{symbol: "?InitCrashServerOnWin@ParfaitWrapperBase@parfait@@QEAAXPEBD0P6AX_N0@Z@Z", stub: stubRetVoid},
	{symbol: "?InitCrashServerOnWinEarly@ParfaitWrapperBase@parfait@@SA_NPEBD0_NP6AX10@Z@Z", stub: stubRetZero},
	{symbol: "?InitCrashClientOnWin@ParfaitWrapperBase@parfait@@QEAA_NPEBD@Z", stub: stubRetZero},
	{symbol: "?InitCrashClientOnWinEarly@ParfaitWrapperBase@parfait@@SA_NPEBD@Z", stub: stubRetZero},
	{symbol: "?LaunchReport@ParfaitWrapperBase@parfait@@QEAAXXZ", stub: stubRetVoid},
	{symbol: "?ExitReport@ParfaitWrapperBase@parfait@@QEAAXXZ", stub: stubRetVoid},
	{symbol: "?Upload@ParfaitWrapperBase@parfait@@QEAAXXZ", stub: stubRetVoid},
	{symbol: "?UploadFile@ParfaitWrapperBase@parfait@@QEAAXPEBDPEBUUploadFileCallback@12@@Z", stub: stubRetVoid},
	{symbol: "?UploadAlog@ParfaitWrapperBase@parfait@@QEAAXJJ@Z", stub: stubRetVoid},
	{symbol: "?UploadAlogIfCrashed@ParfaitWrapperBase@parfait@@QEAAXXZ", stub: stubRetVoid},
	{symbol: "?UploadCrashDumpFile@ParfaitWrapperBase@parfait@@QEAAXPEBDJPEBUUploadCrashDumpCallback@12@@Z", stub: stubRetVoid},
	{symbol: "?UploadCrashFile@ParfaitWrapperBase@parfait@@QEAAXPEBUCrashUploadRequest@12@@Z", stub: stubRetVoid},
	{symbol: "?UploadCustomFile@ParfaitWrapperBase@parfait@@QEAAXUCustomFileUploadRequest@2@@Z", stub: stubRetVoid},
	{symbol: "?UploadWithFlushImmediately@ParfaitWrapperBase@parfait@@QEAAXXZ", stub: stubRetVoid},
	{symbol: "?OpenCloudMessage@ParfaitWrapperBase@parfait@@QEAAXJ@Z", stub: stubRetVoid},
	{symbol: "UploadCrashEventSynchronously", stub: stubRetZero},
	{symbol: "UploadCrashSynchronously", stub: stubRetZero},
}

var crashReporterExportStubs = []exportStub{
	{symbol: "TTCrashReporterInit", stub: stubRetZero},
	{symbol: "InitCrashReporter", stub: stubRetZero},
	{symbol: "TTCrashReporterInitParfait", stub: stubRetZero},
}

type binaryStubSite struct {
	offset  int
	stub    []byte
	patched bool
}

type StubPatcher struct {
	name   string
	path   string
	locate func(*peutil.Binary) ([]binaryStubSite, error)
}

func NewParfaitPatcher(name, path string) *StubPatcher {
	return &StubPatcher{name: name, path: path, locate: locateParfaitSites}
}

func NewCrashReporterPatcher(name, path string) *StubPatcher {
	return &StubPatcher{
		name: name,
		path: path,
		locate: func(bin *peutil.Binary) ([]binaryStubSite, error) {
			return locateExportStubSites(bin, crashReporterExportStubs)
		},
	}
}

func (p *StubPatcher) Name() string           { return p.name }
func (p *StubPatcher) TargetPath() string     { return p.path }
func (p *StubPatcher) Restore() (bool, error) { return backup.Restore(p.path) }

func (p *StubPatcher) Status() StatusInfo {
	info, bin := openPEStatus(p.name, p.path)
	if bin == nil {
		return info
	}

	sites, err := p.locate(bin)
	if err != nil {
		info.State = StateUnknown
		info.Detail = err.Error()
		return info
	}

	patched := 0
	for _, s := range sites {
		if s.patched {
			patched++
		}
	}
	switch {
	case patched == len(sites):
		info.State = StatePatched
		info.Detail = fmt.Sprintf("%d/%d hooks", patched, len(sites))
	case patched == 0:
		info.State = StateUnpatched
		info.Detail = fmt.Sprintf("0/%d hooks", len(sites))
	default:
		info.State = StatePartial
		info.Detail = fmt.Sprintf("%d/%d hooks", patched, len(sites))
	}
	return info
}

func (p *StubPatcher) Apply() error {
	bin, err := peutil.Open(p.path)
	if err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}
	sites, err := p.locate(bin)
	if err != nil {
		return fmt.Errorf("%s: %w", p.name, err)
	}

	allPatched := true
	for _, s := range sites {
		if !s.patched {
			allPatched = false
			break
		}
	}
	if allPatched {
		return nil
	}

	if _, err := backup.EnsureBackup(p.path); err != nil {
		return err
	}

	out := make([]byte, len(bin.Data))
	copy(out, bin.Data)
	for _, s := range sites {
		if !s.patched {
			copy(out[s.offset:s.offset+len(s.stub)], s.stub)
		}
	}
	return backup.WriteAtomic(p.path, out)
}

func locateParfaitSites(bin *peutil.Binary) ([]binaryStubSite, error) {
	sites, err := locateExportStubSites(bin, parfaitExportStubs)
	if err != nil {
		return nil, err
	}

	// Stub WinHTTP entry point so background timers cannot upload.
	_, fn, err := findUniqueFuncByString(bin, parfaitWinHTTP, "parfait WinHTTP")
	if err != nil {
		return nil, err
	}
	off, ok := bin.RVAToOffset(fn.BeginRVA)
	if !ok || off+len(stubRetZero) > len(bin.Data) {
		return nil, fmt.Errorf("failed to map parfait WinHTTP routine offset")
	}

	patched := bytes.Equal(bin.Data[off:off+len(stubRetZero)], stubRetZero)
	stub := stubRetZero
	if !patched {
		if insts, derr := bin.DecodeRange(fn.BeginRVA, fn.EndRVA); derr == nil {
			padded := padToInstBoundary(insts, stubRetZero)
			if uint32(len(padded)) <= fn.EndRVA-fn.BeginRVA && off+len(padded) <= len(bin.Data) {
				stub = padded
			}
		}
	}
	sites = append(sites, binaryStubSite{
		offset:  off,
		stub:    stub,
		patched: patched,
	})
	return sites, nil
}

func locateExportStubSites(bin *peutil.Binary, specs []exportStub) ([]binaryStubSite, error) {
	sites := make([]binaryStubSite, 0, len(specs))
	for _, spec := range specs {
		off, ok := bin.FindExportOffset(spec.symbol)
		if !ok {
			return nil, fmt.Errorf("export %q not found", spec.symbol)
		}
		if off+len(spec.stub) > len(bin.Data) {
			return nil, fmt.Errorf("export %q out of bounds", spec.symbol)
		}
		sites = append(sites, binaryStubSite{
			offset:  off,
			stub:    spec.stub,
			patched: bytes.Equal(bin.Data[off:off+len(spec.stub)], spec.stub),
		})
	}
	return sites, nil
}
