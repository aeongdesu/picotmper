package patch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"picotmper/internal/backup"
	"picotmper/internal/peutil"
)

type State string

const (
	StateUnpatched State = "unpatched"
	StatePatched   State = "patched"
	StatePartial   State = "partial"
	StateUnknown   State = "unknown"
	StateMissing   State = "missing"
)

type StatusInfo struct {
	Name       string
	TargetPath string
	State      State
	HasBackup  bool
	Detail     string
}

type Patcher interface {
	Name() string
	TargetPath() string
	Status() StatusInfo
	Apply() error
	Restore() (bool, error)
}

type Config struct {
	ConnectDir     string
	ServiceDir     string
	LegacyVersion  string
	RestartService bool
}

func DefaultConfig() Config {
	return Config{
		ConnectDir:     `C:\Program Files\PICO Connect TMP`,
		ServiceDir:     `C:\Program Files\PICO Streaming Service`,
		LegacyVersion:  "10.6.7",
		RestartService: true,
	}
}

// Quoted value replaces l.app.getVersion() in place.
func ValidateLegacyVersion(version string) error {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return fmt.Errorf("version %q must use major.minor.patch format", version)
	}
	for _, p := range parts {
		if p == "" {
			return fmt.Errorf("version %q has empty segment", version)
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return fmt.Errorf("version %q has non-numeric segment %q", version, p)
			}
		}
	}
	if len(version)+2 > len("l.app.getVersion()") {
		return fmt.Errorf("version %q exceeds 16 characters", version)
	}
	return nil
}

func openPEStatus(name, path string) (StatusInfo, *peutil.Binary) {
	info := StatusInfo{
		Name:       name,
		TargetPath: path,
		HasBackup:  backup.HasBackup(path),
	}
	bin, err := peutil.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			info.State = StateMissing
			return info, nil
		}
		info.State = StateUnknown
		info.Detail = err.Error()
		return info, nil
	}
	return info, bin
}

func BuildPatchers(cfg Config) []Patcher {
	return []Patcher{
		NewUSBFilterPatcher(
			"ps_base (Streaming Service)",
			filepath.Join(cfg.ServiceDir, "ps_base.dll"),
		),
		NewUSBFilterPatcher(
			"ps_base (Connect App)",
			filepath.Join(cfg.ConnectDir, "ps_base.dll"),
		),
		NewUSBFilterPatcher(
			"ps_base (OpenVR Driver)",
			filepath.Join(cfg.ConnectDir, "openvr_driver", "bin", "win64", "ps_base.dll"),
		),
		NewUSBFilterPatcher(
			"ps_base (OpenXR Preview)",
			filepath.Join(cfg.ServiceDir, "openxr_runtime_pc", "PicoPreviewXRRuntime", "ps_base.dll"),
		),
		NewUSBFilterPatcher(
			"ps_base (OpenXR Streaming)",
			filepath.Join(cfg.ServiceDir, "openxr_runtime_pc", "PicoStreamingXRRuntime", "ps_base.dll"),
		),
		NewServicePatcher(
			"Streaming Service",
			filepath.Join(cfg.ServiceDir, "PICO Streaming Service.exe"),
		),
		NewRemoteControlPatcher(
			"Remote Control (Connect App)",
			filepath.Join(cfg.ConnectDir, "PICO Connect.Remote Control.exe"),
		),
		NewParfaitPatcher(
			"Parfait (Streaming Service)",
			filepath.Join(cfg.ServiceDir, "parfait.dll"),
		),
		NewParfaitPatcher(
			"Parfait (Connect App)",
			filepath.Join(cfg.ConnectDir, "parfait.dll"),
		),
		NewParfaitPatcher(
			"Parfait (OpenVR Driver)",
			filepath.Join(cfg.ConnectDir, "openvr_driver", "bin", "win64", "parfait.dll"),
		),
		NewCrashReporterPatcher(
			"Crash Reporter (Connect App)",
			filepath.Join(cfg.ConnectDir, "tt_crash_reporter_dylib.dll"),
		),
		NewAsarPatcher(
			"Connect App ASAR",
			filepath.Join(cfg.ConnectDir, "resources", "app.asar"),
			cfg.LegacyVersion,
		),
	}
}
