package main

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// buildDocx writes a minimal Word file with one paragraph.
func buildDocx(t *testing.T, text string) []byte {
	t.Helper()

	var buffer bytes.Buffer

	writer := zip.NewWriter(&buffer)

	entries := [][2]string{
		{"[Content_Types].xml", `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`},
		{"word/document.xml", `<w:document xmlns:w="x"><w:body><w:p><w:r><w:t>` + text + `</w:t></w:r></w:p></w:body></w:document>`},
	}

	for _, entry := range entries {
		file, err := writer.Create(entry[0])
		if err != nil {
			t.Fatalf("Create(%q) error = %v", entry[0], err)
		}

		if _, err := file.Write([]byte(entry[1])); err != nil {
			t.Fatalf("Write(%q) error = %v", entry[0], err)
		}
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	return buffer.Bytes()
}

// docxEntry reads one entry from a Word file.
func docxEntry(t *testing.T, document []byte, name string) string {
	t.Helper()

	reader, err := zip.NewReader(bytes.NewReader(document), int64(len(document)))
	if err != nil {
		t.Fatalf("NewReader() error = %v", err)
	}

	for _, file := range reader.File {
		if file.Name != name {
			continue
		}

		read, err := file.Open()
		if err != nil {
			t.Fatalf("Open(%q) error = %v", name, err)
		}

		data, err := io.ReadAll(read)
		_ = read.Close()

		if err != nil {
			t.Fatalf("ReadAll(%q) error = %v", name, err)
		}

		return string(data)
	}

	t.Fatalf("entry %q is missing", name)

	return ""
}

// writeDocx writes a Word file to a temporary path.
func writeDocx(t *testing.T, text string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "report.docx")
	if err := os.WriteFile(path, buildDocx(t, text), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	return path
}

func TestCheckOfficeNeedsOutput(t *testing.T) {
	t.Parallel()

	code, _, stderr := runCLI(t, []string{"check", writeDocx(t, "mail sam@example.com")}, "")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if !strings.Contains(stderr, "-o") {
		t.Errorf("stderr = %q, want the output flag", stderr)
	}
}

func TestCheckOfficeWritesOutput(t *testing.T) {
	t.Parallel()

	input := writeDocx(t, "mail sam@example.com")
	output := filepath.Join(t.TempDir(), "redacted.docx")

	code, stdout, stderr := runCLI(t, []string{"check", "-o", output, input}, "")
	if code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}

	if stdout != "" {
		t.Errorf("stdout = %q, want empty for an Office document", stdout)
	}

	for _, want := range []string{"Word document", "email: 1 mask"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	}

	written, err := os.ReadFile(output) //nolint:gosec // the test names the output
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	document := docxEntry(t, written, "word/document.xml")
	if strings.Contains(document, "sam@example.com") || !strings.Contains(document, "[EMAIL_1]") {
		t.Errorf("document = %s, want the label", document)
	}

	info, err := os.Stat(output)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}

	// Windows has no Unix permission bits and reports 0666 for any writable file.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 600", info.Mode().Perm())
	}
}

func TestCheckOfficeClean(t *testing.T) {
	t.Parallel()

	input := writeDocx(t, "nothing here")
	output := filepath.Join(t.TempDir(), "clean.docx")

	code, _, stderr := runCLI(t, []string{"check", "-o", output, input}, "")
	if code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}

	if !strings.Contains(stderr, "Word document") || !strings.Contains(stderr, "no findings") {
		t.Errorf("stderr = %q, want the format and no findings", stderr)
	}

	if _, err := os.Stat(output); err != nil {
		t.Errorf("output was not written: %v", err)
	}
}

func TestCheckOfficeBlocked(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, "policy:\n  block: [email]\n")
	input := writeDocx(t, "mail sam@example.com")
	output := filepath.Join(t.TempDir(), "blocked.docx")

	code, _, stderr := runCLI(t, []string{"check", "-config", path, "-o", output, input}, "")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if !strings.Contains(stderr, "blocked") {
		t.Errorf("stderr = %q, want the block message", stderr)
	}

	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Errorf("output exists after a blocked document: %v", err)
	}
}

func TestCheckOfficeRefusesStdout(t *testing.T) {
	t.Parallel()

	code, _, stderr := runCLI(t, []string{"check", "-o", "-", writeDocx(t, "mail sam@example.com")}, "")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if !strings.Contains(stderr, "not standard output") {
		t.Errorf("stderr = %q, want the refusal", stderr)
	}
}

func TestCheckTextWritesOutput(t *testing.T) {
	t.Parallel()

	input := filepath.Join(t.TempDir(), "input.txt")
	if err := os.WriteFile(input, []byte("mail sam@example.com"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	output := filepath.Join(t.TempDir(), "out.txt")

	code, stdout, _ := runCLI(t, []string{"check", "-o", output, input}, "")
	if code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}

	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}

	written, err := os.ReadFile(output) //nolint:gosec // the test names the output
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	if string(written) != "mail [EMAIL_1]" {
		t.Errorf("output = %q, want the redacted text", written)
	}
}

func TestCheckRejectsBrokenOfficeName(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "broken.docx")
	if err := os.WriteFile(path, []byte("not a zip"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	code, _, stderr := runCLI(t, []string{"check", path}, "")
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}

	if !strings.Contains(stderr, "not a valid Office document") {
		t.Errorf("stderr = %q, want the Office message", stderr)
	}
}
