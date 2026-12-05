package svcctrl

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestMapServiceState(t *testing.T) {
	cases := []struct {
		in   svc.State
		want string
	}{
		{svc.Running, "running"},
		{svc.Stopped, "stopped"},
		{svc.StopPending, "stopping"},
		{svc.StartPending, "starting"},
		{svc.Paused, "unknown"},
	}
	for _, tc := range cases {
		if got := mapServiceState(tc.in); got != tc.want {
			t.Errorf("mapServiceState(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRunPrepareForPatchNoOpWhenDisabled(t *testing.T) {
	called := false
	ops := prepareOps{
		enableDebug: func() { called = true },
		terminate:   func(map[string]struct{}) { called = true },
		stopSvc:     func() (bool, error) { called = true; return true, nil },
		waitGone:    func(map[string]struct{}, time.Duration) (bool, error) { called = true; return true, nil },
		settle:      func(time.Duration) { called = true },
	}
	wasRunning, err := runPrepareForPatch(false, ops)
	if err != nil || wasRunning || called {
		t.Fatalf("runPrepareForPatch(false) = (%v, %v), called=%v; want (false, nil), false", wasRunning, err, called)
	}
}

func TestRunPrepareForPatchRetriesAndReturnsWasRunningOnTimeout(t *testing.T) {
	var termCalls, waitCalls int
	ops := prepareOps{
		enableDebug: func() {},
		terminate:   func(map[string]struct{}) { termCalls++ },
		stopSvc:     func() (bool, error) { return true, nil },
		waitGone: func(map[string]struct{}, time.Duration) (bool, error) {
			waitCalls++
			return waitCalls == 2, nil
		},
		settle: func(time.Duration) {},
	}
	wasRunning, err := runPrepareForPatch(true, ops)
	if err != nil || !wasRunning || termCalls != 2 || waitCalls != 2 {
		t.Fatalf("got (%v, %v) term=%d wait=%d, want (true, nil) term=2 wait=2", wasRunning, err, termCalls, waitCalls)
	}

	ops.waitGone = func(map[string]struct{}, time.Duration) (bool, error) { return false, nil }
	wasRunning, err = runPrepareForPatch(true, ops)
	if err == nil || !wasRunning {
		t.Fatalf("timeout got (%v, %v), want (true, non-nil)", wasRunning, err)
	}
}

func TestWaitWithFinderPropagatesSnapshotErrors(t *testing.T) {
	snapErr := errors.New("snapshot failed")
	gone, err := waitWithFinder(postStopProcesses, 5*time.Millisecond, time.Millisecond, func(map[string]struct{}) ([]uint32, error) {
		return nil, snapErr
	})
	if gone || !errors.Is(err, snapErr) {
		t.Fatalf("waitWithFinder = (%v, %v), want (false, %v)", gone, err, snapErr)
	}
}
