package redact

import "strings"

// labelPattern is built once from Kinds, so a new kind cannot leave it stale.
var labelPattern = func() string {
	names := make([]string, len(Kinds()))
	for index, kind := range Kinds() {
		names[index] = strings.ToUpper(kind.String())
	}

	return `\[(` + strings.Join(names, "|") + `)_([0-9]+)\]`
}()

// labelKind returns the kind part of a label, such as "email" for "[EMAIL_1]".
func labelKind(label string) string {
	end := strings.LastIndexByte(label, '_')
	if end < 2 {
		return ""
	}

	return strings.ToLower(label[1:end])
}

// LabelPattern returns a regular expression that matches every label this
// package writes, such as [EMAIL_1] or [CARD_NUMBER_2]. The first group holds
// the kind as it is written in the label, and the second holds the number.
//
// Use it to find labels in stored or redacted text, for example to count what
// was removed. The expression uses RE2 syntax only, which most SQL engines
// with POSIX-style regular expressions also accept, so it can be used in a
// query as well as in Go code. It is built from Kinds, so it covers every kind
// that this version writes.
func LabelPattern() string {
	return labelPattern
}
