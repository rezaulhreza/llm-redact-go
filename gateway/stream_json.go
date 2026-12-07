package gateway

import (
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// maxLabelLength is the longest label the redact package can write. A
// trailing fragment shorter than this can still become a label.
var maxLabelLength = func() int {
	longest := 0

	for _, kind := range redact.Kinds() {
		length := len(kind.String()) + len("[]_") + 20
		if length > longest {
			longest = length
		}
	}

	return longest
}()

// jsonRestorer restores labels inside text that is itself part of a JSON
// document, such as tool arguments.
//
// A value put back there must be escaped for the inner document. Escaping the
// whole fragment would also escape the escapes the model wrote, so only the
// value that replaces a label is escaped.
type jsonRestorer struct {
	session *redact.Session
	pending string
}

// newJSONRestorer returns a restorer for one inner JSON string.
func newJSONRestorer(session *redact.Session) *jsonRestorer {
	return &jsonRestorer{session: session}
}

// Write adds the next fragment and returns the escaped, restored text that is
// safe to pass on.
func (restorer *jsonRestorer) Write(piece string) string {
	text := restorer.pending + piece

	head, tail := splitPartialLabel(text)
	restorer.pending = tail

	return restorer.escapeLabels(head)
}

// Flush returns what is left and clears the buffer.
func (restorer *jsonRestorer) Flush() string {
	pending := restorer.pending
	restorer.pending = ""

	return restorer.escapeLabels(pending)
}

// escapeLabels replaces every known label with its escaped value. A label
// that this session did not write is left alone.
func (restorer *jsonRestorer) escapeLabels(text string) string {
	return restoreInnerJSON(restorer.session, text)
}

// splitPartialLabel splits text before a trailing fragment that could still
// grow into a label.
func splitPartialLabel(text string) (head, tail string) {
	start := strings.LastIndexByte(text, '[')
	if start < 0 {
		return text, ""
	}

	tail = text[start:]
	if len(tail) > maxLabelLength || !isLabelPrefix(tail[1:]) {
		return text, ""
	}

	return text[:start], tail
}

// isLabelPrefix reports whether every byte can appear inside a label after
// the opening bracket.
func isLabelPrefix(text string) bool {
	for index := range len(text) {
		character := text[index]

		isUpper := character >= 'A' && character <= 'Z'
		isDigit := character >= '0' && character <= '9'

		if !isUpper && !isDigit && character != '_' {
			return false
		}
	}

	return true
}

// escapeJSONString returns text with the escapes that a JSON string body
// needs, without the surrounding quotes.
func escapeJSONString(text string) string {
	return string(appendJSONEscaped(nil, text))
}
