package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupWriteAndRestore(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sample.bin")
	orig := []byte("original-payload-0123456789")
	if err := os.WriteFile(target, orig, 0644); err != nil {
		t.Fatalf("write initial file: %v", err)
	}

	created, err := EnsureBackup(target)
	if err != nil || !created {
		t.Fatalf("first EnsureBackup = (%v, %v), want (true, nil)", created, err)
	}
	if !HasBackup(target) {
		t.Fatal("expected backup file to exist")
	}

	modified := []byte("patched--payload-0123456789")
	if err := WriteAtomic(target, modified); err != nil {
		t.Fatalf("WriteAtomic: %v", err)
	}

	created, err = EnsureBackup(target)
	if err != nil || created {
		t.Fatalf("second EnsureBackup = (%v, %v), want (false, nil)", created, err)
	}

	if err := WriteRanges(target, []RangeWrite{{Offset: 0, Data: []byte("RANGE")}}); err != nil {
		t.Fatalf("WriteRanges: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if !bytes.HasPrefix(got, []byte("RANGE")) {
		t.Fatalf("WriteRanges did not update prefix: %q", got)
	}

	restored, err := Restore(target)
	if err != nil || !restored {
		t.Fatalf("Restore = (%v, %v), want (true, nil)", restored, err)
	}
	if HasBackup(target) {
		t.Fatal("expected backup to be removed after restore")
	}
	got, err = os.ReadFile(target)
	if err != nil {
		t.Fatalf("read restored file: %v", err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("restored bytes = %q, want %q", got, orig)
	}

	restored, err = Restore(target)
	if err != nil || restored {
		t.Fatalf("second Restore = (%v, %v), want (false, nil)", restored, err)
	}
}
