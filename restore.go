package redact

import "strings"

// maxLabelDigits is the number of digits a label can hold. Labels are
// numbered from 1, so twenty digits is far more than any conversation needs,
// and a longer number is not treated as a label.
const maxLabelDigits = 20

// longestLabel is the length of the longest label this package can write,
// such as "[CARD_SECURITY_CODE_1]". StreamRestorer holds back a fragment that
// is shorter than this, because a label can still grow into it.
var longestLabel = func() int {
	longest := 0

	for _, kind := range Kinds() {
		length := len(strings.ToUpper(string(kind))) + len("[]_") + maxLabelDigits
		if length > longest {
			longest = length
		}
	}

	return longest
}()

// Restore returns text with the labels this session wrote replaced by the
// values they stand for. A label that this session did not write is left as
// it is.
//
// Use it on a reply from a model that repeats a label. The value comes back
// as it was first written in the conversation. A card number read out in
// pieces comes back as one number, and a value that was typed in capitals
// comes back in capitals.
//
// Restore reads the values kept in memory by the session, so a session that
// is no longer needed should be discarded.
func (session *Session) Restore(text string) string {
	session.mu.Lock()
	defer session.mu.Unlock()

	return restore(text, session.originals)
}

// restore replaces whole labels with their values. A '[' that does not start
// a known label is copied through, so text that uses brackets for something
// else is not damaged.
func restore(text string, originals map[string]string) string {
	if len(originals) == 0 || !strings.Contains(text, "[") {
		return text
	}

	var builder strings.Builder
	builder.Grow(len(text))

	for {
		start := strings.IndexByte(text, '[')
		if start < 0 {
			builder.WriteString(text)
			return builder.String()
		}

		builder.WriteString(text[:start])

		length := labelLength(text[start:])
		if length == 0 {
			builder.WriteByte('[')

			text = text[start+1:]

			continue
		}

		label := text[start : start+length]

		value, known := originals[label]
		if !known {
			builder.WriteString(label)

			text = text[start+length:]

			continue
		}

		builder.WriteString(value)

		text = text[start+length:]
	}
}

// labelLength returns the length of the label at the start of text, or zero
// when text does not start with a label-shaped run.
func labelLength(text string) int {
	if len(text) < 4 || text[0] != '[' {
		return 0
	}
	// Search no further than the longest label. A longer run cannot be one.
	tail := text[1:]
	if len(tail) > longestLabel-1 {
		tail = tail[:longestLabel-1]
	}

	for index := range len(tail) {
		if tail[index] == ']' {
			return index + 2
		}

		if !isLabelCharacter(tail[index]) {
			return 0
		}
	}

	return 0
}

// isLabelCharacter reports whether a character can appear inside a label.
// Labels hold the kind in capitals and a number, joined by an underscore.
func isLabelCharacter(character byte) bool {
	isUpper := character >= 'A' && character <= 'Z'
	isDigit := character >= '0' && character <= '9'

	return isUpper || isDigit || character == '_'
}
