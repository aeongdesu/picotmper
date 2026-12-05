package menu

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"picotmper/internal/patch"
	"picotmper/internal/svcctrl"
)

type App struct {
	Config        patch.Config
	In            io.Reader
	Out           io.Writer
	Service       svcctrl.Controller
	BuildPatchers func(patch.Config) []patch.Patcher
}

func New(cfg patch.Config, in io.Reader, out io.Writer, svc svcctrl.Controller) *App {
	return &App{
		Config:        cfg,
		In:            in,
		Out:           out,
		Service:       svc,
		BuildPatchers: patch.BuildPatchers,
	}
}

func (a *App) Run() error {
	scanner := bufio.NewScanner(a.In)
	for {
		patchers := a.BuildPatchers(a.Config)
		statuses := collectStatuses(patchers)
		a.renderMain(statuses)

		choice, ok := readLine(scanner, a.Out, "Select option: ")
		if !ok {
			return scanner.Err()
		}

		switch strings.ToLower(choice) {
		case "1":
			a.applyAll(scanner, patchers, statuses)
		case "2":
			a.restoreAll(scanner, patchers, statuses)
		case "3":
			continue
		case "4":
			a.settingsLoop(scanner)
		case "0", "q", "quit", "exit":
			fmt.Fprintln(a.Out, "Bye.")
			return nil
		default:
			fmt.Fprintf(a.Out, "Unknown option %q.\n", choice)
		}
	}
}

func collectStatuses(patchers []patch.Patcher) []patch.StatusInfo {
	out := make([]patch.StatusInfo, len(patchers))
	for i, p := range patchers {
		out[i] = p.Status()
	}
	return out
}

func (a *App) renderMain(statuses []patch.StatusInfo) {
	svcState := "unknown"
	if a.Service != nil {
		svcState = a.Service.ServiceState()
	}

	fmt.Fprintln(a.Out)
	fmt.Fprintln(a.Out, "picotmper")
	fmt.Fprintf(a.Out, "Service: %s | Legacy version: %s | Auto restart: %s\n",
		svcState, a.Config.LegacyVersion, onOff(a.Config.RestartService))
	fmt.Fprintln(a.Out)
	fmt.Fprintf(a.Out, "  %-2s  %-10s  %-6s  %s\n", "#", "STATE", "BACKUP", "TARGET")

	for i, st := range statuses {
		bak := "no"
		if st.HasBackup {
			bak = "yes"
		}
		label := st.Name
		if st.Detail != "" {
			label = fmt.Sprintf("%s [%s]", st.Name, st.Detail)
		}
		fmt.Fprintf(a.Out, "  %2d  %-10s  %-6s  %s\n", i+1, st.State, bak, label)
	}

	fmt.Fprintln(a.Out)
	fmt.Fprintln(a.Out, "Actions:")
	fmt.Fprintln(a.Out, "  1) Apply patches")
	fmt.Fprintln(a.Out, "  2) Restore backups")
	fmt.Fprintln(a.Out, "  3) Refresh status")
	fmt.Fprintln(a.Out, "  4) Settings")
	fmt.Fprintln(a.Out, "  0) Exit")
}

func (a *App) withServiceStopped(fn func()) {
	if a.Service != nil {
		wasRunning, err := a.Service.PrepareForPatch(a.Config.RestartService)
		defer func() {
			if rerr := a.Service.RestoreService(wasRunning && a.Config.RestartService); rerr != nil {
				fmt.Fprintf(a.Out, "Warning: failed to restart service: %v\n", rerr)
			}
		}()
		if err != nil {
			fmt.Fprintf(a.Out, "Failed to prepare service: %v\n", err)
			return
		}
	}
	fn()
}

func (a *App) applyAll(scanner *bufio.Scanner, patchers []patch.Patcher, statuses []patch.StatusInfo) {
	if err := patch.ValidateLegacyVersion(a.Config.LegacyVersion); err != nil {
		fmt.Fprintf(a.Out, "Invalid legacy version setting: %v\n", err)
		return
	}

	hasPending := false
	hasPatched := false
	for _, st := range statuses {
		switch st.State {
		case patch.StateMissing:
		case patch.StatePatched:
			hasPatched = true
		default:
			hasPending = true
		}
	}
	if !hasPending {
		if hasPatched {
			fmt.Fprintln(a.Out, "All targets are already patched.")
		} else {
			fmt.Fprintln(a.Out, "No patchable targets found.")
		}
		return
	}

	ans, ok := readLine(scanner, a.Out, "Apply patches now? [y/N]: ")
	if !ok || (strings.ToLower(ans) != "y" && strings.ToLower(ans) != "yes") {
		fmt.Fprintln(a.Out, "Cancelled.")
		return
	}

	a.withServiceStopped(func() {
		applied, skipped, failed := 0, 0, 0
		for i, p := range patchers {
			st := statuses[i]
			if st.State == patch.StateMissing {
				fmt.Fprintf(a.Out, "  [SKIP] %s (file not found: %s)\n", p.Name(), p.TargetPath())
				skipped++
				continue
			}
			if st.State == patch.StatePatched {
				fmt.Fprintf(a.Out, "  [SKIP] %s (already patched)\n", p.Name())
				skipped++
				continue
			}
			if err := p.Apply(); err != nil {
				fmt.Fprintf(a.Out, "  [FAIL] %s: %v\n", p.Name(), err)
				failed++
				continue
			}
			fmt.Fprintf(a.Out, "  [OK]   %s\n", p.Name())
			applied++
		}
		fmt.Fprintf(a.Out, "Apply complete: %d applied, %d skipped, %d failed.\n", applied, skipped, failed)
	})
}

func (a *App) restoreAll(scanner *bufio.Scanner, patchers []patch.Patcher, statuses []patch.StatusInfo) {
	hasAnyBackup := false
	for _, st := range statuses {
		if st.HasBackup {
			hasAnyBackup = true
			break
		}
	}
	if !hasAnyBackup {
		fmt.Fprintln(a.Out, "No backup files found.")
		return
	}

	ans, ok := readLine(scanner, a.Out, "Restore original files from backups? [y/N]: ")
	if !ok || (strings.ToLower(ans) != "y" && strings.ToLower(ans) != "yes") {
		fmt.Fprintln(a.Out, "Cancelled.")
		return
	}

	a.withServiceStopped(func() {
		restored, skipped, failed := 0, 0, 0
		for _, p := range patchers {
			okRestored, err := p.Restore()
			if err != nil {
				fmt.Fprintf(a.Out, "  [FAIL] %s: %v\n", p.Name(), err)
				failed++
				continue
			}
			if !okRestored {
				skipped++
				continue
			}
			fmt.Fprintf(a.Out, "  [OK]   %s\n", p.Name())
			restored++
		}
		fmt.Fprintf(a.Out, "Restore complete: %d restored, %d skipped, %d failed.\n", restored, skipped, failed)
	})
}

func (a *App) settingsLoop(scanner *bufio.Scanner) {
	for {
		fmt.Fprintln(a.Out)
		fmt.Fprintln(a.Out, "Settings:")
		fmt.Fprintf(a.Out, "  1) PICO Connect dir  [%s]\n", a.Config.ConnectDir)
		fmt.Fprintf(a.Out, "  2) Streaming Svc dir [%s]\n", a.Config.ServiceDir)
		fmt.Fprintf(a.Out, "  3) Legacy version    [%s]\n", a.Config.LegacyVersion)
		fmt.Fprintf(a.Out, "  4) Restart service   [%s]\n", onOff(a.Config.RestartService))
		fmt.Fprintln(a.Out, "  0) Back")

		choice, ok := readLine(scanner, a.Out, "Select setting: ")
		if !ok {
			return
		}
		switch choice {
		case "1":
			val, ok := readLine(scanner, a.Out, "New PICO Connect dir (blank to keep): ")
			if ok && val != "" {
				a.Config.ConnectDir = val
			}
		case "2":
			val, ok := readLine(scanner, a.Out, "New Streaming Service dir (blank to keep): ")
			if ok && val != "" {
				a.Config.ServiceDir = val
			}
		case "3":
			val, ok := readLine(scanner, a.Out, "New legacy version (e.g. 10.6.7, blank to keep): ")
			if ok && val != "" {
				if err := patch.ValidateLegacyVersion(val); err != nil {
					fmt.Fprintf(a.Out, "Invalid version: %v\n", err)
				} else {
					a.Config.LegacyVersion = val
				}
			}
		case "4":
			a.Config.RestartService = !a.Config.RestartService
		case "0", "":
			return
		default:
			fmt.Fprintf(a.Out, "Unknown setting %q.\n", choice)
		}
	}
}

func readLine(scanner *bufio.Scanner, out io.Writer, prompt string) (string, bool) {
	fmt.Fprint(out, prompt)
	if !scanner.Scan() {
		return "", false
	}
	return strings.TrimSpace(scanner.Text()), true
}

func onOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
}
