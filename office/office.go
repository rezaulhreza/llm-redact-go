// Package office redacts personal data and secrets from an Office Open XML
// document.
//
// Word, Excel and PowerPoint files are zip archives of XML parts. The package
// reads only the parts that hold text, joins the runs of each paragraph or
// string, redacts every value in one session call, and writes each value back
// into the run it came from. Images, styles, relationships and every other
// entry keep their bytes.
//
// A document goes one way, to a model or a store, so this package does not
// restore values. It never extracts to disk.
package office

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// Format names one supported Office Open XML format.
type Format uint8

// The formats that this package reads.
const (
	Unknown Format = iota
	Word
	Excel
	PowerPoint
)

// Errors that a caller can test with errors.Is.
var (
	// ErrNotOffice reports a document that is not Word, Excel or PowerPoint.
	ErrNotOffice = errors.New("office: not an Office Open XML document")
	// ErrTooLarge reports an archive over the uncompressed size limit.
	ErrTooLarge = errors.New("office: document is too large")
	// ErrTooManyEntries reports an archive with too many entries.
	ErrTooManyEntries = errors.New("office: document has too many entries")
	// ErrUnsafePath reports an entry name that leaves the archive.
	ErrUnsafePath = errors.New("office: document has an unsafe entry path")
)

// Options limits the work on an untrusted archive. A zero field takes the
// default.
type Options struct {
	// MaxUncompressed is the total uncompressed size that the package will
	// read. Zero means 256 MiB.
	MaxUncompressed int64
	// MaxEntries is the number of zip entries allowed. Zero means 4096.
	MaxEntries int
}

// withDefaults fills the zero fields.
func (options Options) withDefaults() Options {
	if options.MaxUncompressed <= 0 {
		options.MaxUncompressed = 256 << 20
	}

	if options.MaxEntries <= 0 {
		options.MaxEntries = 4096
	}

	return options
}

// Detect reports the format of an Office Open XML document. It reads the
// content types and the main part, and returns false for anything else.
func Detect(document []byte) (Format, bool) {
	reader, err := openArchive(document, Options{})
	if err != nil {
		return Unknown, false
	}

	return detectFormat(reader)
}

// Redact returns a copy of the document with personal data and secrets
// replaced by labels. It detects the format from [Content_Types].xml.
//
// A document with no readable text is returned unchanged. A BlockedError
// comes from the session and means the policy stopped the document.
func Redact(session *redact.Session, document []byte) ([]byte, error) {
	return RedactWithOptions(session, document, Options{})
}

// RedactWithOptions is Redact with archive limits.
func RedactWithOptions(session *redact.Session, document []byte, options Options) ([]byte, error) {
	if session == nil {
		return nil, errors.New("office: a session is required")
	}

	options = options.withDefaults()

	reader, err := openArchive(document, options)
	if err != nil {
		return nil, err
	}

	if _, ok := detectFormat(reader); !ok {
		return nil, ErrNotOffice
	}

	parts, turns, err := collectParts(reader, options)
	if err != nil {
		return nil, err
	}

	if len(turns) == 0 {
		return document, nil
	}

	inputs := make([]string, len(turns))
	for index, turn := range turns {
		inputs[index] = turn.input
	}

	outputs, err := session.Turns(inputs)
	if err != nil {
		return nil, err
	}

	changed := false

	for index, turn := range turns {
		turn.output = outputs[index]
		if turn.output != turn.input {
			changed = true
			turn.part.changed = true
			turn.edits = editsForTurn(session, turn)
		}
	}

	if !changed {
		return document, nil
	}

	return writeArchive(reader, parts)
}

// part is one zip entry that holds text.
type part struct {
	file    *zip.File
	data    []byte
	turns   []*turn
	changed bool
}

// turn is one paragraph, string or numeric cell.
type turn struct {
	part   *part
	input  string
	output string
	text   []textElement
	cell   *numericCell
	edits  []edit
}

// openArchive checks the archive before any entry is read.
func openArchive(document []byte, options Options) (*zip.Reader, error) {
	reader, err := zip.NewReader(bytes.NewReader(document), int64(len(document)))
	if err != nil {
		return nil, ErrNotOffice
	}

	options = options.withDefaults()

	if len(reader.File) > options.MaxEntries {
		return nil, fmt.Errorf("%w: %d entries", ErrTooManyEntries, len(reader.File))
	}

	seen := make(map[string]bool, len(reader.File))
	limit := uint64(options.MaxUncompressed) //nolint:gosec // withDefaults makes it positive

	var total uint64

	for _, file := range reader.File {
		if err := checkEntryName(file.Name); err != nil {
			return nil, err
		}

		if seen[file.Name] {
			return nil, fmt.Errorf("%w: duplicate %q", ErrUnsafePath, file.Name)
		}

		seen[file.Name] = true

		if file.UncompressedSize64 > limit-total {
			return nil, ErrTooLarge
		}

		total += file.UncompressedSize64
	}

	return reader, nil
}

// checkEntryName rejects a name that is absolute, escapes the archive, or
// uses a separator that this package does not expect.
func checkEntryName(name string) error {
	if name == "" || strings.ContainsRune(name, 0) || strings.Contains(name, `\`) {
		return fmt.Errorf("%w: %q", ErrUnsafePath, name)
	}

	clean := path.Clean(name)
	if clean != name && clean+"/" != name {
		return fmt.Errorf("%w: %q", ErrUnsafePath, name)
	}

	if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("%w: %q", ErrUnsafePath, name)
	}

	return nil
}

// detectFormat reads the content types and the main part.
func detectFormat(reader *zip.Reader) (Format, bool) {
	var content []byte

	for _, file := range reader.File {
		if file.Name != "[Content_Types].xml" {
			continue
		}

		read, err := readFile(file, 8<<20)
		if err != nil {
			return Unknown, false
		}

		content = read

		break
	}

	if content == nil {
		return Unknown, false
	}

	switch {
	case hasEntry(reader, "word/document.xml") && bytes.Contains(content, []byte("wordprocessingml.document.main+xml")):
		return Word, true
	case hasEntry(reader, "xl/workbook.xml") && bytes.Contains(content, []byte("spreadsheetml.sheet.main+xml")):
		return Excel, true
	case hasEntry(reader, "ppt/presentation.xml") && bytes.Contains(content, []byte("presentationml.presentation.main+xml")):
		return PowerPoint, true
	}

	return Unknown, false
}

// hasEntry reports whether the archive holds a part.
func hasEntry(reader *zip.Reader, name string) bool {
	for _, file := range reader.File {
		if file.Name == name {
			return true
		}
	}

	return false
}

// readFile reads one entry with a limit.
func readFile(file *zip.File, limit int64) ([]byte, error) {
	reader, err := file.Open()
	if err != nil {
		return nil, fmt.Errorf("office: opening %q: %w", file.Name, err)
	}

	defer reader.Close() //nolint:errcheck // a read-only zip entry has nothing to flush

	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, fmt.Errorf("office: reading %q: %w", file.Name, err)
	}

	if int64(len(data)) > limit {
		return nil, ErrTooLarge
	}

	return data, nil
}

// collectParts reads every part that can hold text and parses its turns.
func collectParts(reader *zip.Reader, options Options) ([]*part, []*turn, error) {
	remaining := options.MaxUncompressed

	var parts []*part

	var turns []*turn

	for _, file := range reader.File {
		kind, isText := partKindFor(file.Name)
		if !isText {
			continue
		}

		data, err := readFile(file, remaining)
		if err != nil {
			return nil, nil, err
		}

		remaining -= int64(len(data))

		item := &part{file: file, data: data}

		item.turns, err = parsePart(item, kind)
		if err != nil {
			return nil, nil, err
		}

		parts = append(parts, item)
		turns = append(turns, item.turns...)
	}

	return parts, turns, nil
}

// writeArchive copies every entry in order. An entry that changed is written
// from its new bytes; every other entry is copied raw, so its bytes stay the
// same.
func writeArchive(reader *zip.Reader, parts []*part) ([]byte, error) {
	changed := make(map[string]*part, len(parts))

	for _, item := range parts {
		if item.changed {
			changed[item.file.Name] = item
		}
	}

	var buffer bytes.Buffer

	writer := zip.NewWriter(&buffer)

	for _, file := range reader.File {
		item, ok := changed[file.Name]
		if !ok {
			if err := writer.Copy(file); err != nil {
				return nil, fmt.Errorf("office: copying %q: %w", file.Name, err)
			}

			continue
		}

		header := file.FileHeader

		entry, err := writer.CreateHeader(&header)
		if err != nil {
			return nil, fmt.Errorf("office: writing %q: %w", file.Name, err)
		}

		if _, err := entry.Write(applyEdits(item.data, buildEdits(item))); err != nil {
			return nil, fmt.Errorf("office: writing %q: %w", file.Name, err)
		}
	}

	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("office: closing archive: %w", err)
	}

	return buffer.Bytes(), nil
}

// partKindFor reports whether a part holds text that this package reads.
func partKindFor(name string) (partKind, bool) {
	switch {
	case name == "word/document.xml",
		strings.HasPrefix(name, "word/header") && strings.HasSuffix(name, ".xml"),
		strings.HasPrefix(name, "word/footer") && strings.HasSuffix(name, ".xml"),
		name == "word/footnotes.xml",
		name == "word/endnotes.xml",
		name == "word/comments.xml":
		return partWord, true
	case strings.HasPrefix(name, "ppt/slides/slide") && strings.HasSuffix(name, ".xml"),
		strings.HasPrefix(name, "ppt/notesSlides/notesSlide") && strings.HasSuffix(name, ".xml"):
		return partPowerPoint, true
	case name == "xl/sharedStrings.xml":
		return partExcelStrings, true
	case strings.HasPrefix(name, "xl/worksheets/") && strings.HasSuffix(name, ".xml"):
		return partExcelSheet, true
	case name == "docProps/core.xml", name == "docProps/app.xml":
		return partProps, true
	}

	return 0, false
}
