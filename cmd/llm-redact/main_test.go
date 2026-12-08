package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// githubToken is a made-up token that the default policy blocks.
const githubToken = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"

// runCLI runs one command and returns its exit code and output.
func runCLI(t *testing.T, args []string, stdin string) (code int, stdout, stderr string) {
	t.Helper()

	var out, errOut bytes.Buffer

	code = run(args, strings.NewReader(stdin), &out, &errOut)

	return code, out.String(), errOut.String()
}

func TestVersion(t *testing.T) {
	t.Parallel()

	code, stdout, stderr := runCLI(t, []string{"version"}, "")
	if code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}

	if stdout != "dev\n" {
		t.Errorf("stdout = %q, want dev", stdout)
	}

	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}
}

func TestUsage(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{}, {"-h"}, {"--help"}, {"help"}} {
		code, stdout, stderr := runCLI(t, args, "")

		if len(args) == 0 {
			if code != 2 {
				t.Errorf("no arguments exit = %d, want 2", code)
			}

			if !strings.Contains(stderr, "Usage") {
				t.Errorf("stderr = %q, want the usage text", stderr)
			}

			continue
		}

		if code != 0 {
			t.Errorf("%v exit = %d, want 0", args, code)
		}

		if !strings.Contains(stdout, "llm-redact serve") {
			t.Errorf("%v stdout = %q, want the usage text", args, stdout)
		}
	}
}

func TestUnknownCommand(t *testing.T) {
	t.Parallel()

	code, _, stderr := runCLI(t, []string{"nope"}, "")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if !strings.Contains(stderr, `unknown command "nope"`) {
		t.Errorf("stderr = %q, want the command name", stderr)
	}
}

func TestCheckMasks(t *testing.T) {
	t.Parallel()

	code, stdout, stderr := runCLI(t, []string{"check"}, "my email is user@example.com\n")
	if code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}

	if stdout != "my email is [EMAIL_1]\n" {
		t.Errorf("stdout = %q, want the redacted text", stdout)
	}

	if !strings.Contains(stderr, "email: 1 mask") {
		t.Errorf("stderr = %q, want the summary", stderr)
	}
}

func TestCheckClean(t *testing.T) {
	t.Parallel()

	code, stdout, stderr := runCLI(t, []string{"check"}, "nothing to see\n")
	if code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}

	if stdout != "nothing to see\n" {
		t.Errorf("stdout = %q, want the input", stdout)
	}

	if stderr != "no findings\n" {
		t.Errorf("stderr = %q, want no findings", stderr)
	}
}

func TestCheckJSON(t *testing.T) {
	t.Parallel()

	code, stdout, stderr := runCLI(t, []string{"check", "-json"}, "my email is user@example.com\n")
	if code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}

	if stdout != "my email is [EMAIL_1]\n" {
		t.Errorf("stdout = %q, want the redacted text", stdout)
	}

	var findings []findingJSON
	if err := json.Unmarshal([]byte(stderr), &findings); err != nil {
		t.Fatalf("Unmarshal() error = %v, stderr = %q", err, stderr)
	}

	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}

	if findings[0].Kind != "email" || findings[0].Action != "mask" || findings[0].Label != "[EMAIL_1]" {
		t.Errorf("finding = %+v, want the email label", findings[0])
	}
}

func TestCheckBlocked(t *testing.T) {
	t.Parallel()

	code, stdout, stderr := runCLI(t, []string{"check"}, "token "+githubToken+"\n")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if stdout != "" {
		t.Errorf("stdout = %q, want empty for a blocked input", stdout)
	}

	if strings.Contains(stderr, githubToken) {
		t.Errorf("stderr holds the token: %q", stderr)
	}

	if !strings.Contains(stderr, "github_token") {
		t.Errorf("stderr = %q, want the kind name", stderr)
	}
}

func TestCheckFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "input.txt")
	if err := os.WriteFile(path, []byte("user@example.com"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	code, stdout, _ := runCLI(t, []string{"check", path}, "")
	if code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}

	if stdout != "[EMAIL_1]" {
		t.Errorf("stdout = %q, want the redacted text", stdout)
	}
}

func TestCheckFlagAfterFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "input.txt")
	if err := os.WriteFile(path, []byte("user@example.com"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	code, stdout, stderr := runCLI(t, []string{"check", path, "-json"}, "")
	if code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}

	if stdout != "[EMAIL_1]" {
		t.Errorf("stdout = %q, want the redacted text", stdout)
	}

	if !strings.Contains(stderr, `"email"`) {
		t.Errorf("stderr = %q, want the findings as JSON", stderr)
	}
}

func TestCheckMissingFile(t *testing.T) {
	t.Parallel()

	code, _, stderr := runCLI(t, []string{"check", filepath.Join(t.TempDir(), "missing.txt")}, "")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if !strings.Contains(stderr, "missing.txt") {
		t.Errorf("stderr = %q, want the file name", stderr)
	}
}

func TestCheckTooManyFiles(t *testing.T) {
	t.Parallel()

	code, _, stderr := runCLI(t, []string{"check", "a.txt", "b.txt"}, "")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if !strings.Contains(stderr, "one file") {
		t.Errorf("stderr = %q, want the usage hint", stderr)
	}
}

func TestCheckWithConfig(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, "policy:\n  default: mask\n  block: []\n  allow: [secrets]\n")

	code, stdout, stderr := runCLI(t, []string{"check", "-config", path}, "token "+githubToken+"\n")
	if code != 0 {
		t.Errorf("exit = %d, want 0 for an allowed token", code)
	}

	if !strings.Contains(stdout, githubToken) {
		t.Errorf("stdout = %q, want the token left alone", stdout)
	}

	if stderr != "no findings\n" {
		t.Errorf("stderr = %q, want no findings", stderr)
	}
}

func TestCheckBadConfig(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, "policy:\n  block: [not_a_kind]\n")

	code, _, stderr := runCLI(t, []string{"check", "-config", path}, "hello\n")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if !strings.Contains(stderr, "not_a_kind") {
		t.Errorf("stderr = %q, want the bad kind", stderr)
	}
}

func TestServeBadConfig(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, "listen: 0.0.0.0:8787\n")

	code, _, stderr := runCLI(t, []string{"serve", "-config", path}, "")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if !strings.Contains(stderr, "0.0.0.0") {
		t.Errorf("stderr = %q, want the bad address", stderr)
	}
}

func TestServeUnknownFlag(t *testing.T) {
	t.Parallel()

	code, _, stderr := runCLI(t, []string{"serve", "-nope"}, "")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if !strings.Contains(stderr, "flag") {
		t.Errorf("stderr = %q, want a flag error", stderr)
	}
}

func TestServeValidatesAfterListenOverride(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, "listen: 0.0.0.0:8787\nupstreams:\n  bad: \"ftp://example.com\"\n")

	code, _, stderr := runCLI(t, []string{"serve", "-config", path, "-listen", "127.0.0.1:0"}, "")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if strings.Contains(stderr, "0.0.0.0") {
		t.Errorf("stderr = %q, want the overridden address to pass validation", stderr)
	}

	if !strings.Contains(stderr, "http or https") {
		t.Errorf("stderr = %q, want the bad upstream error", stderr)
	}
}
