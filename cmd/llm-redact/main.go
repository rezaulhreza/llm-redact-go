package main

import (
	"fmt"
	"io"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run dispatches one command and returns the process exit code.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)

		return 2
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], stderr)
	case "check":
		return runCheck(args[1:], stdin, stdout, stderr)
	case "version":
		_, _ = fmt.Fprintln(stdout, version)

		return 0
	case "help", "-h", "--help":
		usage(stdout)

		return 0
	}

	_, _ = fmt.Fprintf(stderr, "llm-redact: unknown command %q\n\n", args[0])
	usage(stderr)

	return 2
}

// usage prints the short help.
func usage(w io.Writer) {
	_, _ = io.WriteString(w, `llm-redact redacts personal data and credentials from model traffic.

Usage
  llm-redact serve [-config file] [-listen addr]
  llm-redact check [-config file] [-json] [file|-]
  llm-redact version

serve runs the local proxy. The default address is 127.0.0.1:8787.
check redacts a file, or standard input, and reports what it found.
`)
}
