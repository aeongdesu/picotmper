package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

type stubController struct {
	elevated    bool
	relaunched  int
	relaunchErr error
}

func (s *stubController) IsElevated() bool { return s.elevated }
func (s *stubController) RelaunchElevated() error {
	s.relaunched++
	return s.relaunchErr
}
func (s *stubController) ServiceState() string                           { return "stopped" }
func (s *stubController) PrepareForPatch(stopService bool) (bool, error) { return false, nil }
func (s *stubController) RestoreService(shouldStart bool) error          { return nil }

func TestRunElevatesImmediatelyWhenNotAdmin(t *testing.T) {
	svc := &stubController{elevated: false}
	var out, errOut bytes.Buffer

	code := run(svc, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	if svc.relaunched != 1 {
		t.Fatalf("RelaunchElevated count = %d, want 1", svc.relaunched)
	}
	if out.Len() != 0 {
		t.Fatalf("expected no menu output before elevation, got:\n%s", out.String())
	}
}

func TestRunReturnsErrorOnUACFailure(t *testing.T) {
	svc := &stubController{elevated: false, relaunchErr: errors.New("cancelled")}
	var out, errOut bytes.Buffer

	code := run(svc, strings.NewReader(""), &out, &errOut)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "cancelled") {
		t.Fatalf("unexpected stderr: %q", errOut.String())
	}
}
