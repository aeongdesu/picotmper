package svcctrl

import (
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const ServiceName = "PICO Streaming Service V2"

// Stopped first so the UI does not restart the service.
var uiProcesses = map[string]struct{}{
	"pico connect tmp.exe":            {},
	"pico connect.remote control.exe": {},
}

// Terminated after SCM stop to release DLL locks; omit host.exe or SCM recovery restarts it.
var postStopProcesses = map[string]struct{}{
	"pico connect tmp.exe":                {},
	"pico connect.remote control.exe":     {},
	"pico streaming service.exe":          {},
	"pico streaming service.detector.exe": {},
	"parfait_crash_handler.exe":           {},
	"tt_crash_reporter.exe":               {},
}

type Controller interface {
	IsElevated() bool
	RelaunchElevated() error
	ServiceState() string
	PrepareForPatch(stopService bool) (wasRunning bool, err error)
	RestoreService(shouldStart bool) error
}

type WindowsController struct{}

func NewWindowsController() *WindowsController {
	return &WindowsController{}
}

func (c *WindowsController) IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func (c *WindowsController) RelaunchElevated() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		cwd = ""
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	var dir *uint16
	if cwd != "" {
		dir, err = windows.UTF16PtrFromString(cwd)
		if err != nil {
			return err
		}
	}
	if err := windows.ShellExecute(0, verb, file, nil, dir, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("launch elevated process: %w", err)
	}
	return nil
}

// Least-privilege handle allows status queries without elevation.
func (c *WindowsController) ServiceState() string {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "unknown"
	}
	defer func() { _ = windows.CloseServiceHandle(scm) }()

	name, err := windows.UTF16PtrFromString(ServiceName)
	if err != nil {
		return "unknown"
	}
	hSvc, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return "unknown"
	}
	defer func() { _ = windows.CloseServiceHandle(hSvc) }()

	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(hSvc, &st); err != nil {
		return "unknown"
	}
	return mapServiceState(svc.State(st.CurrentState))
}

func mapServiceState(state svc.State) string {
	switch state {
	case svc.Running:
		return "running"
	case svc.Stopped:
		return "stopped"
	case svc.StopPending:
		return "stopping"
	case svc.StartPending:
		return "starting"
	default:
		return "unknown"
	}
}

type prepareOps struct {
	enableDebug func()
	terminate   func(map[string]struct{})
	stopSvc     func() (bool, error)
	waitGone    func(map[string]struct{}, time.Duration) (bool, error)
	settle      func(time.Duration)
}

func defaultPrepareOps() prepareOps {
	return prepareOps{
		enableDebug: enableDebugPrivilege,
		terminate:   terminateMatchingProcesses,
		stopSvc:     func() (bool, error) { return transitionService(svc.Stopped) },
		waitGone:    waitProcessesGone,
		settle:      time.Sleep,
	}
}

func (c *WindowsController) PrepareForPatch(stopService bool) (bool, error) {
	return runPrepareForPatch(stopService, defaultPrepareOps())
}

func runPrepareForPatch(stopService bool, ops prepareOps) (bool, error) {
	if !stopService {
		return false, nil
	}
	ops.enableDebug()
	ops.terminate(uiProcesses)

	wasRunning, err := ops.stopSvc()
	if err != nil {
		return wasRunning, err
	}

	gone, err := ops.waitGone(postStopProcesses, 2*time.Second)
	if err != nil {
		return wasRunning, err
	}
	if !gone {
		ops.terminate(postStopProcesses)
		gone, err = ops.waitGone(postStopProcesses, 5*time.Second)
		if err != nil {
			return wasRunning, err
		}
		if !gone {
			return wasRunning, fmt.Errorf("some PICO processes are still running and locking target files")
		}
	}
	ops.settle(250 * time.Millisecond)
	return wasRunning, nil
}

func (c *WindowsController) RestoreService(shouldStart bool) error {
	if !shouldStart {
		return nil
	}
	_, err := transitionService(svc.Running)
	return err
}

func transitionService(target svc.State) (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, fmt.Errorf("connect SCM: %w", err)
	}
	defer func() { _ = m.Disconnect() }()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return false, fmt.Errorf("open service %q: %w", ServiceName, err)
	}
	defer func() { _ = s.Close() }()

	st, err := s.Query()
	if err != nil {
		return false, fmt.Errorf("query service %q: %w", ServiceName, err)
	}
	wasRunning := st.State == svc.Running || st.State == svc.StartPending
	if st.State == target {
		return target == svc.Running, nil
	}

	action := "start"
	pending := svc.StartPending
	if target == svc.Stopped {
		action = "stop"
		pending = svc.StopPending
	}
	if st.State != pending {
		var ctrlErr error
		if target == svc.Stopped {
			_, ctrlErr = s.Control(svc.Stop)
		} else {
			ctrlErr = s.Start()
		}
		if ctrlErr != nil {
			if cur, qerr := s.Query(); qerr != nil || cur.State != target {
				return wasRunning, fmt.Errorf("%s service %q: %w", action, ServiceName, ctrlErr)
			}
		}
	}

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		cur, err := s.Query()
		if err != nil {
			return wasRunning, fmt.Errorf("poll service %q %s: %w", ServiceName, action, err)
		}
		if cur.State == target {
			return wasRunning, nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return wasRunning, fmt.Errorf("timed out waiting for service %q to %s", ServiceName, action)
}

func enableDebugPrivilege() {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return
	}
	defer func() { _ = token.Close() }()

	privName, err := windows.UTF16PtrFromString("SeDebugPrivilege")
	if err != nil {
		return
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, privName, &luid); err != nil {
		return
	}
	tp := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges: [1]windows.LUIDAndAttributes{
			{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED},
		},
	}
	_ = windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil)
}

func findMatchingPIDs(targets map[string]struct{}) ([]uint32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("snapshot processes: %w", err)
	}
	defer func() { _ = windows.CloseHandle(snap) }()

	selfPID := uint32(os.Getpid())
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, fmt.Errorf("enumerate processes: %w", err)
	}
	var pids []uint32
	for {
		if entry.ProcessID != selfPID {
			exe := strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))
			if _, match := targets[exe]; match {
				pids = append(pids, entry.ProcessID)
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return pids, nil
}

func terminateMatchingProcesses(targets map[string]struct{}) {
	pids, err := findMatchingPIDs(targets)
	if err != nil {
		return
	}
	for _, pid := range pids {
		terminatePID(pid)
	}
}

func waitProcessesGone(targets map[string]struct{}, timeout time.Duration) (bool, error) {
	return waitWithFinder(targets, timeout, 150*time.Millisecond, findMatchingPIDs)
}

func waitWithFinder(
	targets map[string]struct{},
	timeout, interval time.Duration,
	finder func(map[string]struct{}) ([]uint32, error),
) (bool, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		pids, err := finder(targets)
		if err == nil {
			if len(pids) == 0 {
				return true, nil
			}
			lastErr = nil
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			if lastErr != nil {
				return false, lastErr
			}
			return false, nil
		}
		time.Sleep(interval)
	}
}

func terminatePID(pid uint32) {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return
	}
	defer func() { _ = windows.CloseHandle(h) }()

	if err := windows.TerminateProcess(h, 1); err == nil {
		_, _ = windows.WaitForSingleObject(h, 5000)
	}
}
