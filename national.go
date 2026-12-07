package redact

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// This file holds the national identifiers that this package finds. Each one
// has a rule with three parts. A pattern finds a candidate, a check decides
// whether the candidate is real, and a context word decides whether a bare
// number is sensitive. The check comes first, because a wrong check digit is
// the clearest sign that a number is not an identifier.
//
// A number that has no check digit, or only a weak one, needs a context word
// near it. Nine digits on their own appear in order numbers, invoice numbers
// and reference codes, so a bare number is only redacted when the text says
// what it is.

// contextWindow is how far before and after a value a context word may sit.
const contextWindow = 60

// idRule is one national identifier.
type idRule struct {
	kind Kind
	// pattern finds a candidate. Group 1 holds the value when the pattern
	// also matches surrounding text.
	pattern *regexp.Regexp
	group   int
	// normalise turns a candidate into the form that picks the label and is
	// passed to valid.
	normalise func(string) string
	// valid applies the official check digit and the structural rules.
	valid func(string) bool
	// context holds the words that make a bare number sensitive. A nil
	// context means the format is distinctive enough on its own.
	context *regexp.Regexp
	// groupedAlone is true when a number written with separators is
	// distinctive enough without a context word.
	groupedAlone bool
}

// nationalRules lists the identifiers in the order they are applied. A rule
// whose format overlaps an earlier one comes later, and the check decides
// which one is right. For example, an ITIN is a social security number with
// the area 900 or above, and the social security rule rejects it.
var nationalRules = []idRule{
	// A social security number with its dashes or spaces. The 3-2-4 grouping
	// is distinctive, so this form needs no context word.
	{
		kind:      USSocialSecurity,
		pattern:   regexp.MustCompile(`\b[0-9]{3}[- ][0-9]{2}[- ][0-9]{4}\b`),
		normalise: digitsOnly,
		valid:     usSocialSecurityValid,
	},
	// A social security number written as nine digits. It looks like any
	// other reference, so it needs a context word.
	{
		kind:      USSocialSecurity,
		pattern:   regexp.MustCompile(`\b[0-9]{9}\b`),
		normalise: digitsOnly,
		valid:     usSocialSecurityValid,
		context:   usSocialSecurityContext,
	},
	// An ITIN. The fourth and fifth digits are 70 to 88 and the area is 900
	// to 999, which no social security number uses.
	{
		kind:      USITIN,
		pattern:   regexp.MustCompile(`\b9[0-9]{2}-(?:7[0-9]|8[0-8])-[0-9]{4}\b`),
		normalise: digitsOnly,
		valid:     usITINValid,
	},
	{
		kind:      USITIN,
		pattern:   regexp.MustCompile(`\b9[0-9]{8}\b`),
		normalise: digitsOnly,
		valid:     usITINValid,
		context:   usITINContext,
	},
	// An employer identification number. It has no check digit and its
	// format is the same as any two groups of digits, so a context word is
	// always needed.
	{
		kind:      USEmployerID,
		pattern:   regexp.MustCompile(`\b[0-9]{2}-[0-9]{7}\b`),
		normalise: digitsOnly,
		valid:     usEmployerIDValid,
		context:   usEmployerIDContext,
	},
	// A Canadian social insurance number, in the 123 456 789 form or as nine
	// digits. It passes the Luhn check, like a card number, which on its own
	// is too weak a sign.
	{
		kind:      CanadaSIN,
		pattern:   regexp.MustCompile(`\b[0-9]{3}[ -]?[0-9]{3}[ -]?[0-9]{3}\b`),
		normalise: digitsOnly,
		valid:     canadaSINValid,
		context:   canadaSINContext,
	},
}

var (
	// "SSN", "social security number", "taxpayer identification number".
	usSocialSecurityContext = regexp.MustCompile(`(?i)\b(?:ssn|social\s+security|taxpayer)\b`)
	// "ITIN" and the words it stands for.
	usITINContext = regexp.MustCompile(`(?i)\b(?:itin|individual\s+taxpayer)\b`)
	// "EIN", "FEIN", "employer identification number", "federal tax id".
	usEmployerIDContext = regexp.MustCompile(`(?i)\b(?:ein|fein|employer\s+identification|federal\s+tax\s+id)\b`)
	// "SIN", "social insurance number", and the French name.
	canadaSINContext = regexp.MustCompile(`(?i)\b(?:sin|social\s+insurance|assurance\s+sociale)\b`)
)

// nationalIDs finds national identifiers in every turn.
func (st *scan) nationalIDs() {
	for turn := range st.turns {
		for _, rule := range nationalRules {
			st.findIDs(turn, rule)
		}
	}
}

// findIDs applies one rule to one turn. The text is read again for each rule,
// because a value that a rule found is masked for the next one.
func (st *scan) findIDs(turn int, rule idRule) {
	text := st.masked(turn)
	for _, match := range rule.pattern.FindAllStringSubmatchIndex(text, -1) {
		start, end := match[0], match[1]
		if rule.group > 0 {
			start, end = match[2*rule.group], match[2*rule.group+1]
			if start < 0 || end < 0 {
				continue
			}
		}

		value := rule.normalise(text[start:end])
		if !rule.valid(value) {
			continue
		}

		if !st.hasContext(text, start, end, rule) {
			continue
		}

		st.claim(turn, start, end, rule.kind, value)
	}
}

// hasContext reports whether the words around a value make it sensitive.
func (st *scan) hasContext(text string, start, end int, rule idRule) bool {
	if rule.context == nil {
		return true
	}

	if rule.groupedAlone && hasSeparator(text[start:end]) {
		return true
	}

	before := text[max(0, start-contextWindow):start]
	after := text[end:min(end+contextWindow, len(text))]

	return rule.context.MatchString(before) || rule.context.MatchString(after)
}

// hasSeparator reports whether a value holds a space, dash or dot. People
// write identifiers with separators, and a separated number is less likely to
// be an order code.
func hasSeparator(value string) bool {
	return strings.ContainsAny(value, " -. /")
}

// digitsOnly removes every character that is not a digit, so the separated
// and plain forms of a number share a label.
func digitsOnly(value string) string {
	var builder strings.Builder

	for _, character := range value {
		if character >= '0' && character <= '9' {
			builder.WriteRune(character)
		}
	}

	return builder.String()
}

// usSocialSecurityValid reports whether digits is a social security number
// that the SSA could have issued. The area cannot be 000, 666, or 900 and
// above, the group cannot be 00, and the serial cannot be 0000. See
// https://www.ssa.gov/history/ssn/geocard.html.
func usSocialSecurityValid(digits string) bool {
	if len(digits) != 9 || !isASCIIDigits(digits) {
		return false
	}

	area, _ := strconv.Atoi(digits[:3])
	group, _ := strconv.Atoi(digits[3:5])
	serial, _ := strconv.Atoi(digits[5:])
	areaValid := area != 0 && area != 666 && area < 900

	return areaValid && group != 0 && serial != 0
}

// usITINValid reports whether digits is an individual taxpayer
// identification number. The area is 900 to 999 and the group is 70 to 88.
func usITINValid(digits string) bool {
	if len(digits) != 9 || !isASCIIDigits(digits) {
		return false
	}

	area, _ := strconv.Atoi(digits[:3])
	group, _ := strconv.Atoi(digits[3:5])

	return area >= 900 && area <= 999 && group >= 70 && group <= 88
}

// usEmployerIDValid reports whether digits looks like an employer
// identification number. There is no check digit, so only the prefix rules
// apply. The prefix cannot be 00, 07, 08, 09, 17, 18, 19, 28, 29, 49, 69, 70,
// 78, 79 or 89, which the IRS never issued.
func usEmployerIDValid(digits string) bool {
	if len(digits) != 9 || !isASCIIDigits(digits) {
		return false
	}

	unused := []string{
		"00", "07", "08", "09", "17", "18", "19",
		"28", "29", "49", "69", "70", "78", "79", "89",
	}

	return !slices.Contains(unused, digits[:2])
}

// canadaSINValid reports whether digits passes the Luhn check that a social
// insurance number shares with a card number.
func canadaSINValid(digits string) bool {
	return len(digits) == 9 && isASCIIDigits(digits) && passesLuhn(digits)
}
