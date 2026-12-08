package redact

import "strings"

// A value is often written after a label that names the field it belongs to,
// as in "Account Number: 12345678" or "SSN 123-45-6789". The phone and social
// security rules use that label to reject a number that the text says is
// another kind of identifier.

// fieldWordKind says what the nearest label before a value calls the value.
type fieldWordKind int

const (
	noField fieldWordKind = iota
	phoneField
	otherField
)

// fieldWindow is how far before a value the rule looks for a label.
const fieldWindow = 60

// phoneWords name a phone. A word is matched on its stem, so "called" and
// "contacted" count.
var phoneWords = []string{
	"phone", "tel", "mobile", "call", "ring", "contact", "whatsapp", "text", "fax",
}

// labelQualifiers are the words that turn a field word into a label, as in
// "account number" or "customer id".
var labelQualifiers = []string{"number", "no", "id", "code", "ref"}

// fieldWords name another kind of field. A word is matched on its stem, and it
// must be written as a label, with a qualifier such as "number" or a colon
// after it, so that "customer service" is not a label.
var fieldWords = []string{
	"account", "record", "customer", "reference", "ref", "order", "invoice",
	"polic", "member", "employee", "patient", "id", "ssn", "tax", "ni",
	"national", "routing", "licen", "passport", "sort",
}

// nearestField returns the last label before start, with the word as written.
// It reads the words from the value backwards and stops at the first label, so
// the usual sentence costs one word.
func nearestField(text string, start int) (string, fieldWordKind) {
	from := max(0, start-fieldWindow)

	for index := start - 1; index >= from; {
		if !isWordByte(text[index]) {
			index--

			continue
		}

		end := index + 1
		for index >= from && isWordByte(text[index]) {
			index--
		}

		candidate := text[index+1 : end]

		switch {
		case hasAnyPrefix(candidate, phoneWords):
			return candidate, phoneField
		case hasAnyPrefix(candidate, fieldWords) && isLabel(text, end):
			return candidate, otherField
		}
	}

	return "", noField
}

// hasAnyPrefix reports whether word starts with one of the names, without
// case.
func hasAnyPrefix(word string, names []string) bool {
	for _, name := range names {
		if hasPrefixFold(word, name) {
			return true
		}
	}

	return false
}

// isLabel reports whether the text after a field word is written as a label,
// with a qualifier such as "number", or a colon, a hash or a pipe. Markdown
// emphasis and spaces may sit between the word and the colon.
func isLabel(text string, from int) bool {
	for from < len(text) && isLabelPadding(text[from]) {
		from++
	}

	if from >= len(text) {
		return false
	}

	switch text[from] {
	case ':', '#', '|':
		return true
	}

	if isDigitByte(text[from]) {
		return true
	}

	for _, word := range labelQualifiers {
		end := from + len(word)
		if end > len(text) || !hasPrefixFold(text[from:end], word) {
			continue
		}

		if end == len(text) || !isWordByte(text[end]) {
			return true
		}
	}

	return false
}

// isLabelPadding reports whether a byte may sit between a label word and the
// text that makes it a label.
func isLabelPadding(character byte) bool {
	return character == ' ' || character == '\t' || character == '*' || character == '_'
}

// phoneFieldAllows reports whether the label before a number lets the phone
// rule take it. A number with no separator of its own needs a phone word,
// because a bare run of digits is also the shape of an account or a record
// number. A number with spaces, dashes or brackets needs only the absence of
// a label for another field.
func phoneFieldAllows(text string, start int, formatted bool) bool {
	_, kind := nearestField(text, start)
	if kind == otherField {
		return false
	}

	if kind == phoneField {
		return true
	}

	return formatted
}

// ssnFieldRejects reports whether the nearest label before a value names
// another identifier. A tax ID, a passport or a record number is not a social
// security number, even when its digits pass the social security check. The
// social security words are in the shared list for the phone rule, so the
// label itself decides whether it is the right field.
func ssnFieldRejects(text string, start int) bool {
	word, kind := nearestField(text, start)
	if kind != otherField {
		return false
	}

	return !hasPrefixFold(word, "ssn")
}

// unformatted reports whether value is digits with no phone separator, which
// is also the shape of an account, a record or a customer number.
func unformatted(value string) bool {
	for index := range len(value) {
		if !isDigitByte(value[index]) {
			return false
		}
	}

	return true
}

// stopAtField cuts an answer window at the first boundary between fields, so
// that the answer to a question never runs on into the next field of a form.
// The leading punctuation of the answer, such as a colon or a table pipe, is
// dropped first, and the returned offset is the number of bytes dropped.
func stopAtField(window string) (string, int) {
	start := 0
	for start < len(window) && strings.IndexByte(" \t:*_#|", window[start]) >= 0 {
		start++
	}

	window = window[start:]

	end := len(window)
	for index := range len(window) {
		if window[index] == '\n' || window[index] == '\r' || window[index] == ';' ||
			window[index] == '|' || window[index] == ':' {
			end = index

			break
		}
	}

	if cut := fieldWordAt(window); cut >= 0 && cut < end {
		end = cut
	}

	return window[:end], start
}

// fieldWordAt returns the offset of the first word in window that names a
// field other than the one the question asked for, or -1.
func fieldWordAt(window string) int {
	for index := 0; index < len(window); {
		if !isWordByte(window[index]) {
			index++

			continue
		}

		begin := index
		for index < len(window) && isWordByte(window[index]) {
			index++
		}

		word := window[begin:index]
		if hasPrefixFold(word, "routing") || hasPrefixFold(word, "customer") ||
			hasPrefixFold(word, "sort") {
			return begin
		}
	}

	return -1
}
