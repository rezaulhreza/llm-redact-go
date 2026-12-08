package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
	"github.com/rezaulhreza/llm-redact-go/office"
)

// findingJSON is the command line form of one finding.
type findingJSON struct {
	Kind   string `json:"kind"`
	Action string `json:"action"`
	Label  string `json:"label,omitempty"`
	Start  int    `json:"start"`
	End    int    `json:"end"`
}

// runCheck redacts one input and reports what it found. It returns 0 when
// nothing was masked, 1 when a value was masked, and 2 when the input is not
// readable or the policy blocks it.
func runCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(stderr)

	configPath := flags.String("config", "", "YAML config file")
	asJSON := flags.Bool("json", false, "print findings as JSON on standard error")
	outputPath := flags.String("o", "", "write the result to a file")

	flags.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "Usage: llm-redact check [-config file] [-json] [-o out] [file|-]")

		flags.PrintDefaults()
	}

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}

		return 2
	}

	path := "-"
	rest := flags.Args()

	// The flag package stops at the first file name, so flags written after
	// it, as in "check report.docx -o out.docx", are parsed in a second pass.
	if len(rest) > 1 {
		if err := flags.Parse(rest[1:]); err != nil {
			return 2
		}

		rest = append(rest[:1:1], flags.Args()...)
	}

	if len(rest) > 1 {
		_, _ = fmt.Fprintln(stderr, "llm-redact check: take one file name, or - for standard input")

		return 2
	}

	if len(rest) == 1 {
		path = rest[0]
	}

	data, err := readInput(path, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "llm-redact check: %v\n", err)

		return 2
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "llm-redact check: %v\n", err)

		return 2
	}

	policy, err := cfg.policy()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "llm-redact check: %v\n", err)

		return 2
	}

	session := policy.Session()

	code := 0

	if format, isOffice := office.Detect(data); isOffice {
		_, _ = fmt.Fprintln(stderr, format)
		code = checkOffice(session, data, *outputPath, stderr)
	} else if officeName(path) {
		_, _ = fmt.Fprintf(stderr, "llm-redact check: %s is not a valid Office document\n", path)

		return 2
	} else {
		code = checkText(session, data, *outputPath, stdout, stderr)
	}

	if code != 0 {
		return code
	}

	findings := session.Findings()
	writeSummary(findings, *asJSON, stderr)

	if slices.ContainsFunc(findings, func(finding redact.Finding) bool {
		return finding.Action == redact.Mask
	}) {
		return 1
	}

	return 0
}

// officeName reports a file name that claims an Office format by suffix.
func officeName(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".docx", ".xlsx", ".pptx":
		return true
	}

	return false
}

// checkOffice redacts an Office document into the output file.
func checkOffice(session *redact.Session, data []byte, outputPath string, stderr io.Writer) int {
	if outputPath == "" {
		_, _ = fmt.Fprintln(stderr, "llm-redact check: an Office document needs an output path, use -o")

		return 2
	}

	if outputPath == "-" {
		_, _ = fmt.Fprintln(stderr, "llm-redact check: write an Office document to a file, not standard output")

		return 2
	}

	redacted, err := office.Redact(session, data)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "llm-redact check: %v\n", err)

		return 2
	}

	if err := writeOutput(outputPath, redacted); err != nil {
		_, _ = fmt.Fprintf(stderr, "llm-redact check: %v\n", err)

		return 2
	}

	return 0
}

// checkText redacts a text file into the output file or standard output.
func checkText(session *redact.Session, data []byte, outputPath string, stdout, stderr io.Writer) int {
	redacted, err := session.Text(string(data))

	var blocked *redact.BlockedError
	if errors.As(err, &blocked) {
		_, _ = fmt.Fprintf(stderr, "llm-redact check: %v\n", err)

		return 2
	}

	if err != nil {
		_, _ = fmt.Fprintf(stderr, "llm-redact check: %v\n", err)

		return 2
	}

	if outputPath != "" && outputPath != "-" {
		if err := writeOutput(outputPath, []byte(redacted)); err != nil {
			_, _ = fmt.Fprintf(stderr, "llm-redact check: %v\n", err)

			return 2
		}

		return 0
	}

	if _, err := io.WriteString(stdout, redacted); err != nil {
		_, _ = fmt.Fprintf(stderr, "llm-redact check: %v\n", err)

		return 1
	}

	return 0
}

// writeOutput writes a result with restrictive permissions.
func writeOutput(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}

// readInput reads the named file, or standard input for "-".
func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(stdin)
	}

	return os.ReadFile(path) //nolint:gosec // the user names the file to read
}

// writeSummary writes one line per kind, or the findings as JSON.
func writeSummary(findings []redact.Finding, asJSON bool, w io.Writer) {
	if asJSON {
		encoded := make([]findingJSON, len(findings))

		for index, finding := range findings {
			encoded[index] = findingJSON{
				Kind:   finding.Kind.String(),
				Action: finding.Action.String(),
				Label:  finding.Label,
				Start:  finding.Start,
				End:    finding.End,
			}
		}

		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(encoded)

		return
	}

	if len(findings) == 0 {
		_, _ = io.WriteString(w, "no findings\n")

		return
	}

	type count struct {
		kind   string
		action string
		total  int
	}

	counts := make([]count, 0, 4)

	for _, finding := range findings {
		kind := finding.Kind.String()
		action := finding.Action.String()
		found := false

		for index := range counts {
			if counts[index].kind == kind && counts[index].action == action {
				counts[index].total++
				found = true

				break
			}
		}

		if !found {
			counts = append(counts, count{kind: kind, action: action, total: 1})
		}
	}

	for _, each := range counts {
		_, _ = fmt.Fprintf(w, "%s: %d %s\n", each.kind, each.total, each.action)
	}
}
