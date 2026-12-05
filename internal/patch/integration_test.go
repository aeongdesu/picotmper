//go:build integration

package patch

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"picotmper/internal/backup"
)

func sha256File(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatalf("hash %s: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		t.Fatalf("mkdir %s: %v", dst, err)
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open %s: %v", src, err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		t.Fatalf("copy %s -> %s: %v", src, dst, err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close %s: %v", dst, err)
	}
}

func stageInstalledBinaries(t *testing.T, useBackup bool) (Config, string, string) {
	t.Helper()
	def := DefaultConfig()
	if _, err := os.Stat(filepath.Join(def.ConnectDir, "resources", "app.asar")); err != nil {
		t.Skip("PICO Connect 20.6.7 not installed on this host")
	}

	pickSrc := func(path string) string {
		if useBackup && backup.HasBackup(path) {
			return backup.BackupPath(path)
		}
		return path
	}

	tmp := t.TempDir()
	connDst := filepath.Join(tmp, "connect")
	svcDst := filepath.Join(tmp, "service")

	peFiles := []struct {
		srcRoot string
		dstRoot string
		rel     string
	}{
		{def.ServiceDir, svcDst, "ps_base.dll"},
		{def.ConnectDir, connDst, "ps_base.dll"},
		{def.ConnectDir, connDst, filepath.Join("openvr_driver", "bin", "win64", "ps_base.dll")},
		{def.ServiceDir, svcDst, filepath.Join("openxr_runtime_pc", "PicoPreviewXRRuntime", "ps_base.dll")},
		{def.ServiceDir, svcDst, filepath.Join("openxr_runtime_pc", "PicoStreamingXRRuntime", "ps_base.dll")},
		{def.ServiceDir, svcDst, "PICO Streaming Service.exe"},
		{def.ConnectDir, connDst, "PICO Connect.Remote Control.exe"},
		{def.ServiceDir, svcDst, "parfait.dll"},
		{def.ConnectDir, connDst, "parfait.dll"},
		{def.ConnectDir, connDst, filepath.Join("openvr_driver", "bin", "win64", "parfait.dll")},
		{def.ConnectDir, connDst, "tt_crash_reporter_dylib.dll"},
	}
	for _, f := range peFiles {
		copyFile(t, pickSrc(filepath.Join(f.srcRoot, f.rel)), filepath.Join(f.dstRoot, f.rel))
	}

	// Wrap real main and renderer bundles to avoid copying the full 375 MB archive.
	realIdx, realUI, err := loadAsarTargets(pickSrc(filepath.Join(def.ConnectDir, "resources", "app.asar")))
	if err != nil {
		t.Fatalf("load targets from installed app.asar: %v", err)
	}
	asarDst := filepath.Join(connDst, "resources", "app.asar")
	if err := os.MkdirAll(filepath.Dir(asarDst), 0755); err != nil {
		t.Fatalf("mkdir resources: %v", err)
	}
	if err := os.WriteFile(asarDst, buildSyntheticAsarWithEntries(t, realIdx.data, realUI.data, 4194304, nil), 0644); err != nil {
		t.Fatalf("write temp real-bundle asar: %v", err)
	}

	cfg := Config{
		ConnectDir:     connDst,
		ServiceDir:     svcDst,
		LegacyVersion:  "10.6.7",
		RestartService: false,
	}
	return cfg, tmp, asarDst
}

func TestInstalledBinariesTempCopyRoundTrip(t *testing.T) {
	cfg, tmp, asarDst := stageInstalledBinaries(t, true)
	patchers := BuildPatchers(cfg)
	if len(patchers) != 12 {
		t.Fatalf("BuildPatchers count = %d, want 12", len(patchers))
	}

	origHashes := make(map[string]string, len(patchers))
	for _, p := range patchers {
		origHashes[p.TargetPath()] = sha256File(t, p.TargetPath())
		st := p.Status()
		if st.State != StateUnpatched {
			t.Fatalf("%s initial status = %+v, want unpatched", p.Name(), st)
		}
	}

	for _, p := range patchers {
		if err := p.Apply(); err != nil {
			t.Fatalf("%s Apply failed: %v", p.Name(), err)
		}
		st := p.Status()
		if st.State != StatePatched || !st.HasBackup {
			t.Fatalf("%s patched status = %+v, want patched with backup", p.Name(), st)
		}
		if sha256File(t, p.TargetPath()) == origHashes[p.TargetPath()] {
			t.Fatalf("%s file bytes unchanged after Apply", p.Name())
		}
	}

	patchedIdx, patchedUI, err := loadAsarTargets(asarDst)
	if err != nil {
		t.Fatalf("reload patched asar: %v", err)
	}
	if !verifyIntegrity(patchedIdx.entry.Integrity, patchedIdx.data) || !verifyIntegrity(patchedUI.entry.Integrity, patchedUI.data) {
		t.Fatal("patched ASAR SHA-256 header integrity mismatch")
	}
	if nodePath, err := exec.LookPath("node"); err == nil {
		for name, data := range map[string][]byte{
			"patched_index.js":    patchedIdx.data,
			"patched_renderer.js": patchedUI.data,
		} {
			jsFile := filepath.Join(tmp, name)
			if err := os.WriteFile(jsFile, data, 0644); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
			if out, err := exec.Command(nodePath, "--check", jsFile).CombinedOutput(); err != nil {
				t.Fatalf("node --check %s failed: %v\n%s", name, err, out)
			}
		}
	}

	for _, p := range patchers {
		restored, err := p.Restore()
		if err != nil || !restored {
			t.Fatalf("%s Restore = (%v, %v), want (true, nil)", p.Name(), restored, err)
		}
		st := p.Status()
		if st.State != StateUnpatched || st.HasBackup {
			t.Fatalf("%s restored status = %+v, want unpatched without backup", p.Name(), st)
		}
		if got := sha256File(t, p.TargetPath()); got != origHashes[p.TargetPath()] {
			t.Fatalf("%s restored SHA-256 = %s, want %s", p.Name(), got, origHashes[p.TargetPath()])
		}
	}
}

func TestInstalledBinariesLiveUpgradeCopy(t *testing.T) {
	cfg, _, _ := stageInstalledBinaries(t, false)
	for _, p := range BuildPatchers(cfg) {
		st := p.Status()
		if st.State == StateUnknown || st.State == StateMissing {
			t.Fatalf("%s live-copy initial status = %+v", p.Name(), st)
		}
		t.Logf("live-copy before: %-30s state=%-9s detail=%s", p.Name(), st.State, st.Detail)
		if err := p.Apply(); err != nil {
			t.Fatalf("%s upgrade Apply failed: %v", p.Name(), err)
		}
		st = p.Status()
		if st.State != StatePatched {
			t.Fatalf("%s live-copy upgraded status = %+v, want patched", p.Name(), st)
		}
	}
}
