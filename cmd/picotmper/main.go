package main

import (
	"fmt"
	"io"
	"os"

	"picotmper/internal/menu"
	"picotmper/internal/patch"
	"picotmper/internal/svcctrl"
)

func run(svc svcctrl.Controller, in io.Reader, out, errOut io.Writer) int {
	if !svc.IsElevated() {
		if err := svc.RelaunchElevated(); err != nil {
			fmt.Fprintf(errOut, "error: %v\n", err)
			return 1
		}
		return 0
	}

	app := menu.New(patch.DefaultConfig(), in, out, svc)
	if err := app.Run(); err != nil {
		fmt.Fprintf(errOut, "error: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(svcctrl.NewWindowsController(), os.Stdin, os.Stdout, os.Stderr))
}
