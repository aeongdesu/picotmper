package patch

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestParfaitAndCrashReporterPatchers(t *testing.T) {
	const textBase = 0x1000
	const rdataBase = 0x3000

	rdata := make([]byte, 0x100)
	copy(rdata[0:], parfaitWinHTTP)

	text := bytes.Repeat([]byte{0x90}, 0x600)
	var exports []syntheticExport
	for i, spec := range parfaitExportStubs {
		off := i * 16
		copy(text[off:], []byte{0x40, 0x53, 0x48, 0x83, 0xec, 0x20})
		exports = append(exports, syntheticExport{name: spec.symbol, funcRVA: textBase + uint32(off)})
	}
	winHTTPOff := 0x300
	copy(text[winHTTPOff:], []byte{0x40, 0x53, 0x55, 0x56, 0x57})
	putLEA(text, winHTTPOff+0x10, textBase, rdataBase, 0x48, 0x15)
	text[winHTTPOff+0x3f] = 0xc3

	parfaitOrig := buildTestPE64(text, rdata, []syntheticFunc{{begin: textBase + uint32(winHTTPOff), end: textBase + uint32(winHTTPOff) + 0x40}}, exports)

	dir := t.TempDir()
	parfaitPath := filepath.Join(dir, "parfait.dll")
	if err := os.WriteFile(parfaitPath, parfaitOrig, 0644); err != nil {
		t.Fatalf("write synthetic parfait: %v", err)
	}

	pp := NewParfaitPatcher("test-parfait", parfaitPath)
	if st := pp.Status(); st.State != StateUnpatched {
		t.Fatalf("parfait initial status = %+v, want unpatched", st)
	}
	if err := pp.Apply(); err != nil {
		t.Fatalf("parfait Apply: %v", err)
	}
	if st := pp.Status(); st.State != StatePatched {
		t.Fatalf("parfait patched status = %+v, want patched", st)
	}
	if ok, err := pp.Restore(); err != nil || !ok {
		t.Fatalf("parfait Restore = (%v, %v)", ok, err)
	}
	if got, _ := os.ReadFile(parfaitPath); !bytes.Equal(got, parfaitOrig) {
		t.Fatal("parfait restore mismatch")
	}

	crText := make([]byte, 0x100)
	var crExports []syntheticExport
	for i, spec := range crashReporterExportStubs {
		off := i * 16
		copy(crText[off:], []byte{0x56, 0x53, 0x48, 0x81, 0xec, 0x88, 0x00, 0x00, 0x00})
		crExports = append(crExports, syntheticExport{name: spec.symbol, funcRVA: textBase + uint32(off)})
	}
	crOrig := buildTestPE64(crText, nil, nil, crExports)
	crPath := filepath.Join(dir, "tt_crash_reporter_dylib.dll")
	if err := os.WriteFile(crPath, crOrig, 0644); err != nil {
		t.Fatalf("write synthetic crash reporter: %v", err)
	}

	cp := NewCrashReporterPatcher("test-cr", crPath)
	if st := cp.Status(); st.State != StateUnpatched {
		t.Fatalf("crash reporter initial status = %+v, want unpatched", st)
	}
	if err := cp.Apply(); err != nil {
		t.Fatalf("crash reporter Apply: %v", err)
	}
	if st := cp.Status(); st.State != StatePatched {
		t.Fatalf("crash reporter patched status = %+v, want patched", st)
	}
	if ok, err := cp.Restore(); err != nil || !ok {
		t.Fatalf("crash reporter Restore = (%v, %v)", ok, err)
	}
	if got, _ := os.ReadFile(crPath); !bytes.Equal(got, crOrig) {
		t.Fatal("crash reporter restore mismatch")
	}
}
