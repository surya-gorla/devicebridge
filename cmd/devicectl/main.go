// Command devicectl manages local Windows-protected signing identities and
// explicitly confirmed one-use approvals for the guarded fixture runner.
package main

import (
	"fmt"
	"os"
)

func main() {
	app := newApplication(os.Stdin, os.Stdout, os.Stderr)
	app.interactive = consoleAvailable(os.Stdin, os.Stderr)
	if err := app.run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "devicectl:", err)
		os.Exit(1)
	}
}
