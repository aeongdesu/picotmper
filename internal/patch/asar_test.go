package patch

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func buildSyntheticAsarWithEntries(t *testing.T, indexContent, rendererContent []byte, blockSize int64, prefixFiles map[string]any) []byte {
	t.Helper()
	idxHash, idxBlocks := computeIntegrity(indexContent, blockSize)
	uiHash, uiBlocks := computeIntegrity(rendererContent, blockSize)
	files := map[string]any{}
	for k, v := range prefixFiles {
		files[k] = v
	}
	files["index.js"] = map[string]any{
		"offset": "0",
		"size":   len(indexContent),
		"integrity": map[string]any{
			"algorithm": "SHA256",
			"hash":      idxHash,
			"blockSize": blockSize,
			"blocks":    idxBlocks,
		},
	}
	files["pages"] = map[string]any{
		"files": map[string]any{
			"app": map[string]any{
				"files": map[string]any{
					"index.test.js": map[string]any{
						"offset": strconv.Itoa(len(indexContent)),
						"size":   len(rendererContent),
						"integrity": map[string]any{
							"algorithm": "SHA256",
							"hash":      uiHash,
							"blockSize": blockSize,
							"blocks":    uiBlocks,
						},
					},
				},
			},
		},
	}
	rawJSON, err := json.Marshal(map[string]any{"files": files})
	if err != nil {
		t.Fatalf("marshal ASAR header: %v", err)
	}
	payload := make([]byte, 0, len(indexContent)+len(rendererContent))
	payload = append(payload, indexContent...)
	payload = append(payload, rendererContent...)
	return wrapAsarHeader(rawJSON, payload)
}

func wrapAsarHeader(rawJSON, payload []byte) []byte {
	padLen := (4 - (len(rawJSON) % 4)) % 4
	pickle2Size := uint32(4 + len(rawJSON) + padLen)
	headerSize := 4 + pickle2Size

	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(4))
	_ = binary.Write(&buf, binary.LittleEndian, headerSize)
	_ = binary.Write(&buf, binary.LittleEndian, pickle2Size)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(rawJSON)))
	buf.Write(rawJSON)
	for i := 0; i < padLen; i++ {
		buf.WriteByte(0)
	}
	buf.Write(payload)
	return buf.Bytes()
}

func buildSyntheticAsar(t *testing.T, indexContent []byte) []byte {
	t.Helper()
	return buildSyntheticAsarWithEntries(t, indexContent, buildSyntheticRendererJS(), 4194304, nil)
}

func buildSyntheticRendererJS() []byte {
	var parts []string
	for _, r := range asarRendererRules {
		parts = append(parts, r.orig)
	}
	return []byte(strings.Join(parts, ";\n"))
}

func buildSyntheticIndexJS() []byte {
	var parts []string
	for _, r := range asarStaticRules {
		parts = append(parts, r.orig)
	}
	parts = append(parts, asarVersionCallPrefix+asarVersionOrigExpr+asarVersionCallSuffix+"extra)")
	return []byte(strings.Join(parts, ";\n"))
}

func TestAsarPatcherRoundTrip(t *testing.T) {
	dir := t.TempDir()
	asarPath := filepath.Join(dir, "app.asar")
	origAsar := buildSyntheticAsar(t, buildSyntheticIndexJS())
	if err := os.WriteFile(asarPath, origAsar, 0644); err != nil {
		t.Fatalf("write synthetic asar: %v", err)
	}

	p := NewAsarPatcher("test-asar", asarPath, "10.6.7")
	st := p.Status()
	if st.State != StateUnpatched {
		t.Fatalf("initial Status = %+v, want unpatched", st)
	}

	if err := p.Apply(); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	st = p.Status()
	if st.State != StatePatched || !st.HasBackup {
		t.Fatalf("patched Status = %+v, want patched with backup", st)
	}

	if err := p.Apply(); err != nil {
		t.Fatalf("second Apply: %v", err)
	}

	p2 := NewAsarPatcher("test-asar", asarPath, "10.6.6")
	st = p2.Status()
	if st.State != StatePartial {
		t.Fatalf("different version Status = %+v, want partial", st)
	}
	if err := p2.Apply(); err != nil {
		t.Fatalf("Apply new legacy version: %v", err)
	}
	st = p2.Status()
	if st.State != StatePatched {
		t.Fatalf("updated version Status = %+v, want patched", st)
	}

	restored, err := p2.Restore()
	if err != nil || !restored {
		t.Fatalf("Restore = (%v, %v), want (true, nil)", restored, err)
	}
	got, err := os.ReadFile(asarPath)
	if err != nil {
		t.Fatalf("read restored asar: %v", err)
	}
	if !bytes.Equal(got, origAsar) {
		t.Fatal("restored ASAR does not match original byte-for-byte")
	}
}

func TestAsarPatcherPartialShortcutUpgrade(t *testing.T) {
	dir := t.TempDir()
	asarPath := filepath.Join(dir, "app.asar")
	p := NewAsarPatcher("test-asar", asarPath, "10.6.7")

	res, err := evalIndexRules(buildSyntheticIndexJS(), "10.6.7", true)
	if err != nil {
		t.Fatalf("evalIndexRules: %v", err)
	}
	var rule asarRule
	for _, r := range asarStaticRules {
		if r.name == "disable global Windows shortcuts" {
			rule = r
			break
		}
	}
	padded, err := padEqualBytes(rule.patched, len(rule.orig))
	if err != nil {
		t.Fatalf("padEqualBytes: %v", err)
	}
	partialIndex := bytes.Replace(res.updated, padded, []byte(rule.orig), 1)
	if err := os.WriteFile(asarPath, buildSyntheticAsar(t, partialIndex), 0644); err != nil {
		t.Fatalf("write partial asar: %v", err)
	}

	st := p.Status()
	if st.State != StatePartial {
		t.Fatalf("partial Status = %+v, want partial", st)
	}
	if err := p.Apply(); err != nil {
		t.Fatalf("upgrade Apply: %v", err)
	}
	st = p.Status()
	if st.State != StatePatched {
		t.Fatalf("upgraded Status = %+v, want patched", st)
	}
	idxView, uiView, err := loadAsarTargets(asarPath)
	if err != nil {
		t.Fatalf("loadAsarTargets: %v", err)
	}
	if bytes.Contains(idxView.data, []byte("globalShortcut.register")) {
		t.Fatal("patched index.js still contains globalShortcut.register")
	}
	if bytes.Contains(uiView.data, []byte(`id:"mipmap-bias"`)) || bytes.Contains(uiView.data, []byte(`id:"picoxr-devmode"`)) {
		t.Fatal("patched renderer still contains unsupported settings controls")
	}
}

func TestValidateLegacyVersion(t *testing.T) {
	for _, valid := range []string{"10.6.7", "10.6.6", "10.12.345"} {
		if err := ValidateLegacyVersion(valid); err != nil {
			t.Errorf("ValidateLegacyVersion(%q) unexpected error: %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "10.6", "10.6.7.8", "a.b.c", "+10.+6.+7", "-1.0.0", "123456.789012.3456"} {
		if err := ValidateLegacyVersion(invalid); err == nil {
			t.Errorf("ValidateLegacyVersion(%q) expected error, got nil", invalid)
		}
	}
}

func TestAsarNestedIndexAndMultiBlockIntegrity(t *testing.T) {
	dir := t.TempDir()
	asarPath := filepath.Join(dir, "app.asar")
	// Forces duplicate blocks and entry JSON > 1024 bytes.
	indexContent := append(bytes.Repeat([]byte(" "), 256), buildSyntheticIndexJS()...)
	nested := map[string]any{
		"a_subdir": map[string]any{
			"files": map[string]any{
				"index.js": map[string]any{
					"offset": "0",
					"size":   1,
				},
			},
		},
	}
	raw := buildSyntheticAsarWithEntries(t, indexContent, buildSyntheticRendererJS(), 128, nested)
	if err := os.WriteFile(asarPath, raw, 0644); err != nil {
		t.Fatalf("write nested asar: %v", err)
	}

	p := NewAsarPatcher("nested-asar", asarPath, "10.6.7")
	if st := p.Status(); st.State != StateUnpatched {
		t.Fatalf("initial Status = %+v, want unpatched", st)
	}
	if err := p.Apply(); err != nil {
		t.Fatalf("Apply on nested/multi-block ASAR: %v", err)
	}
	if st := p.Status(); st.State != StatePatched {
		t.Fatalf("patched Status = %+v, want patched", st)
	}
}

func TestAsarRejectsInvalidOffsetAndSize(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name   string
		header string
	}{
		{"negative-offset", `{"files":{"index.js":{"offset":"-4","size":4}}}`},
		{"oversized", `{"files":{"index.js":{"offset":"0","size":999999999}}}`},
	}
	for _, tc := range cases {
		p := filepath.Join(dir, tc.name+".asar")
		if err := os.WriteFile(p, wrapAsarHeader([]byte(tc.header), []byte("abcd")), 0644); err != nil {
			t.Fatalf("write %s: %v", tc.name, err)
		}
		if _, _, err := loadAsarTargets(p); err == nil {
			t.Errorf("%s: loadAsarTargets succeeded, want error", tc.name)
		}
	}
}

func TestAsarPatcherPartialRendererUpgrade(t *testing.T) {
	dir := t.TempDir()
	asarPath := filepath.Join(dir, "app.asar")
	idxRes, err := evalIndexRules(buildSyntheticIndexJS(), "10.6.7", true)
	if err != nil {
		t.Fatalf("evalIndexRules: %v", err)
	}
	raw := buildSyntheticAsarWithEntries(t, idxRes.updated, buildSyntheticRendererJS(), 4194304, nil)
	if err := os.WriteFile(asarPath, raw, 0644); err != nil {
		t.Fatalf("write partial renderer asar: %v", err)
	}

	p := NewAsarPatcher("test-asar", asarPath, "10.6.7")
	st := p.Status()
	if st.State != StatePartial || strings.Contains(st.Detail, "()") {
		t.Fatalf("partial renderer Status = %+v, want partial without empty parens", st)
	}
	if err := p.Apply(); err != nil {
		t.Fatalf("Apply renderer upgrade: %v", err)
	}
	if st = p.Status(); st.State != StatePatched {
		t.Fatalf("upgraded Status = %+v, want patched", st)
	}
}
