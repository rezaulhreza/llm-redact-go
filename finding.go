package redact

import "strings"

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

// Error returns a message such as "llm-redact blocked an email". The message
// never holds the value.
func (err *BlockedError) Error() string {
	names := make([]string, len(err.Kinds))
	for index, kind := range err.Kinds {
		names[index] = kind.String()
	}

	switch len(names) {
	case 0:
		return "llm-redact blocked a value"
	case 1:
		return "llm-redact blocked " + article(names[0]) + " " + names[0]
	}

	return "llm-redact blocked " + strings.Join(names, ", ")
}

// article returns "a" or "an" for a kind name. A name that starts with "u" is
// read with a consonant sound, as in "a US SSN" or "a UK NI number".
func article(name string) string {
	if name == "" {
		return "a"
	}

	if strings.ContainsRune("aeio", rune(name[0])) {
		return "an"
	}

	return "a"
}
