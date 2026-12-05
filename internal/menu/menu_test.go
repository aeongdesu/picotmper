package menu

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"picotmper/internal/patch"
)

type fakePatcher struct {
	name    string
	path    string
	state   patch.State
	backup  bool
	applied int
}

func (f *fakePatcher) Name() string       { return f.name }
func (f *fakePatcher) TargetPath() string { return f.path }
func (f *fakePatcher) Status() patch.StatusInfo {
	return patch.StatusInfo{
		Name:       f.name,
		TargetPath: f.path,
		State:      f.state,
		HasBackup:  f.backup,
	}
}
func (f *fakePatcher) Apply() error {
	f.state = patch.StatePatched
	f.backup = true
	f.applied++
	return nil
}
func (f *fakePatcher) Restore() (bool, error) {
	if !f.backup {
		return false, nil
	}
	f.state = patch.StateUnpatched
	f.backup = false
	return true, nil
}

type fakeService struct {
	running    bool
	prepared   int
	restarts   int
	prepareErr error
}

func (s *fakeService) IsElevated() bool        { return true }
func (s *fakeService) RelaunchElevated() error { return nil }
func (s *fakeService) ServiceState() string {
	if s.running {
		return "running"
	}
	return "stopped"
}
func (s *fakeService) PrepareForPatch(stopService bool) (bool, error) {
	s.prepared++
	if stopService && s.running {
		s.running = false
		return true, s.prepareErr
	}
	return false, s.prepareErr
}
func (s *fakeService) RestoreService(shouldStart bool) error {
	if shouldStart {
		s.running = true
		s.restarts++
	}
	return nil
}

func TestInteractiveApplySettingsAndRestore(t *testing.T) {
	fp := &fakePatcher{name: "Mock Target", path: "mock.bin", state: patch.StateUnpatched}
	svc := &fakeService{running: true}

	input := strings.Join([]string{
		"4", "3", "10.6.6", "0",
		"1", "y",
		"2", "y",
		"0",
	}, "\n") + "\n"

	var out bytes.Buffer
	app := New(patch.DefaultConfig(), strings.NewReader(input), &out, svc)
	app.BuildPatchers = func(cfg patch.Config) []patch.Patcher {
		return []patch.Patcher{fp}
	}

	if err := app.Run(); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if app.Config.LegacyVersion != "10.6.6" {
		t.Fatalf("LegacyVersion = %q, want 10.6.6", app.Config.LegacyVersion)
	}
	if fp.applied != 1 {
		t.Fatalf("Apply call count = %d, want 1", fp.applied)
	}
	if fp.state != patch.StateUnpatched || fp.backup {
		t.Fatalf("final patcher state = (%s, backup=%v), want (unpatched, false)", fp.state, fp.backup)
	}
	if svc.prepared != 2 || svc.restarts != 2 || !svc.running {
		t.Fatalf("service lifecycle = %+v, want prepared=2 restarts=2 running=true", svc)
	}
	text := out.String()
	if strings.Contains(text, "Admin:") {
		t.Fatalf("header should not contain Admin status:\n%s", text)
	}
	if !strings.Contains(text, "Apply complete: 1 applied") || !strings.Contains(text, "Restore complete: 1 restored") {
		t.Fatalf("unexpected menu output:\n%s", text)
	}
}

func TestApplyRestartsServiceWhenPrepareFailsAfterStop(t *testing.T) {
	fp := &fakePatcher{name: "Mock Target", path: "mock.bin", state: patch.StateUnpatched}
	svc := &fakeService{running: true, prepareErr: errors.New("worker stuck")}

	var out bytes.Buffer
	app := New(patch.DefaultConfig(), strings.NewReader("1\ny\n0\n"), &out, svc)
	app.BuildPatchers = func(cfg patch.Config) []patch.Patcher {
		return []patch.Patcher{fp}
	}

	if err := app.Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if fp.applied != 0 {
		t.Fatalf("Apply called %d times after prepare error, want 0", fp.applied)
	}
	if svc.restarts != 1 || !svc.running {
		t.Fatalf("service not restarted after prepare failure: %+v", svc)
	}
}

func TestApplySkipsServiceStopWhenNothingToPatch(t *testing.T) {
	fp := &fakePatcher{name: "Mock Target", path: "mock.bin", state: patch.StatePatched, backup: true}
	svc := &fakeService{running: true}

	var out bytes.Buffer
	app := New(patch.DefaultConfig(), strings.NewReader("1\n0\n"), &out, svc)
	app.BuildPatchers = func(cfg patch.Config) []patch.Patcher {
		return []patch.Patcher{fp}
	}

	if err := app.Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if svc.prepared != 0 || svc.restarts != 0 || !svc.running {
		t.Fatalf("service touched when already patched: %+v", svc)
	}
	if !strings.Contains(out.String(), "All targets are already patched.") {
		t.Fatalf("unexpected output:\n%s", out.String())
	}
}
