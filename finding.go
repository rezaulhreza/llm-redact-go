package redact

import (
	"strings"
	"unicode/utf8"
)

// Finding reports one value that a call found.
//
// Start and End are byte offsets of the value in the text passed to
// Session.Text, or in the turn passed to Session.Turns. Findings are reported
// in text order, and a value that spans several turns gives one finding per
// turn. A Finding never holds the value itself.
type Finding struct {
	Kind Kind
	// Label is the label written in place of the value, such as "[EMAIL_1]".
	// It is empty when the value was not masked, which happens for the
	// Audit and Block actions.
	Label  string
	Action Action
	Start  int
	End    int
}

// BlockedError reports that a call was blocked, because the text held a kind
// that the policy blocks.
type BlockedError struct {
	// Kinds lists the blocked kinds, in the order they were found, without
	// repeats.
	Kinds []Kind
}

// Error returns a message such as "llm-redact blocked an email and a phone".
// The message never holds the value.
func (err *BlockedError) Error() string {
	switch len(err.Kinds) {
	case 0:
		return "llm-redact blocked a value"
	case 1:
		return "llm-redact blocked " + describeKind(err.Kinds[0])
	}

	parts := make([]string, len(err.Kinds))
	for index, kind := range err.Kinds {
		parts[index] = describeKind(kind)
	}

	return "llm-redact blocked " + joinWords(parts)
}

// describeKind names a kind with its article, such as "an email".
func describeKind(kind Kind) string {
	return article(kind.String()) + " " + kind.String()
}

// joinWords joins parts as "an email and a phone", or with commas when there
// are more than two.
func joinWords(parts []string) string {
	if len(parts) <= 1 {
		return strings.Join(parts, "")
	}

	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// article returns "a" or "an" for a kind name. A name that starts with "u" is
// read with a consonant sound, as in "a US SSN" or "a UK NI number".
func article(name string) string {
	first, size := utf8.DecodeRuneInString(name)
	if size == 0 {
		return "a"
	}

	if strings.ContainsRune("aeio", first) {
		return "an"
	}

	return "a"
}
