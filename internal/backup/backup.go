package backup

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

const Suffix = ".picotmper.bak"

type RangeWrite struct {
	Offset int64
	Data   []byte
}

func BackupPath(path string) string {
	return path + Suffix
}

func HasBackup(path string) bool {
	info, err := os.Stat(BackupPath(path))
	return err == nil && !info.IsDir()
}

// Keep the initial unmodified backup across repeated applies.
func EnsureBackup(path string) (bool, error) {
	if HasBackup(path) {
		return false, nil
	}
	if err := copyFileAtomic(path, BackupPath(path)); err != nil {
		return false, fmt.Errorf("create backup for %s: %w", path, err)
	}
	return true, nil
}

func WriteAtomic(path string, data []byte) error {
	mode := os.FileMode(0644)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode()
	}
	return writeAtomicFrom(path, mode, func(f *os.File) error {
		_, err := f.Write(data)
		return err
	})
}

// Patch fixed-length ranges in place to avoid rewriting large archives.
func WriteRanges(path string, writes []RangeWrite) error {
	var f *os.File
	if err := retryTransient(func() error {
		var err error
		f, err = os.OpenFile(path, os.O_RDWR, 0)
		return err
	}); err != nil {
		return fmt.Errorf("open %s for update: %w", path, err)
	}
	for _, w := range writes {
		if _, err := f.WriteAt(w.Data, w.Offset); err != nil {
			_ = f.Close()
			return fmt.Errorf("write offset %d in %s: %w", w.Offset, path, err)
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}

func Restore(path string) (bool, error) {
	bak := BackupPath(path)
	if !HasBackup(path) {
		return false, nil
	}
	if err := copyFileAtomic(bak, path); err != nil {
		return false, fmt.Errorf("restore %s: %w", path, err)
	}
	if err := os.Remove(bak); err != nil && !errors.Is(err, os.ErrNotExist) {
		return true, fmt.Errorf("remove backup %s: %w", bak, err)
	}
	return true, nil
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	mode := os.FileMode(0644)
	if info, err := in.Stat(); err == nil {
		mode = info.Mode()
	}
	return writeAtomicFrom(dst, mode, func(out *os.File) error {
		_, err := io.Copy(out, in)
		return err
	})
}

func writeAtomicFrom(dst string, mode os.FileMode, writeFn func(*os.File) error) error {
	tmp := dst + ".picotmper.tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("create temp file %s: %w", tmp, err)
	}
	if err := writeFn(out); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp file %s: %w", tmp, err)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp file %s: %w", tmp, err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp file %s: %w", tmp, err)
	}
	if err := retryTransient(func() error { return os.Rename(tmp, dst) }); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace %s: %w", dst, err)
	}
	return nil
}

// Wait out transient Windows AV or image-section locks.
func retryTransient(fn func() error) error {
	const attempts = 8
	var err error
	for i := 0; i < attempts; i++ {
		if err = fn(); err == nil {
			return nil
		}
		if i < attempts-1 {
			time.Sleep(150 * time.Millisecond)
		}
	}
	return err
}
