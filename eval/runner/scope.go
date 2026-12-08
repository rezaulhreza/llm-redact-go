package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// scopeMode selects which gold spans are scored.
type scopeMode int

const (
	// scopeRaw keeps every gold span, including values that no format rule
	// could accept as real.
	scopeRaw scopeMode = iota
	// scopeInScope keeps only gold values that this package's checks, or the
	// matching public rule, would accept.
	scopeInScope
)

// String returns the mode as text, as used by the -scope flag.
func (mode scopeMode) String() string {
	if mode == scopeInScope {
		return "in-scope"
	}

	return "raw"
}

// parseScope reads the -scope flag.
func parseScope(value string) (scopeMode, error) {
	switch value {
	case "", "raw":
		return scopeRaw, nil
	case "in-scope":
		return scopeInScope, nil
	}

	return scopeRaw, fmt.Errorf("unknown scope %q, want raw or in-scope", value)
}

// The rules below mirror the package checks. The package does not export the
// validators for IBAN, SSN, postcode and passport, and this runner is a
// separate package, so the small checks are repeated here with their own
// tests. IsCardNumber is exported, but the in-scope rule is the Luhn check
// alone, so that a card with an unusual brand prefix stays in scope and counts
// as a miss.

// luhnValid reports whether the digits pass the Luhn check. The length is 8 to
// 19, the same range the dataset card numbers are measured over.
func luhnValid(value string) bool {
	digits := digitsOnly(value)
	if len(digits) < 8 || len(digits) > 19 {
		return false
	}

	sum := 0
	double := false

	for index := len(digits) - 1; index >= 0; index-- {
		digit := int(digits[index] - '0')
		if double {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}

		sum += digit
		double = !double
	}

	return sum%10 == 0
}

// ibanValid reports whether value is an IBAN that passes the ISO 13616 mod-97
// check.
func ibanValid(value string) bool {
	compact := strings.ToUpper(strings.ReplaceAll(value, " ", ""))
	if len(compact) < 15 || len(compact) > 34 {
		return false
	}

	for index := range len(compact) {
		character := compact[index]
		isDigit := character >= '0' && character <= '9'

		isLetter := character >= 'A' && character <= 'Z'
		if !isDigit && !isLetter {
			return false
		}
	}

	remainder := 0

	for _, character := range compact[4:] + compact[:4] {
		value := strconv.Itoa(int(character-'A') + 10)
		if character >= '0' && character <= '9' {
			value = string(character)
		}

		for _, digit := range value {
			remainder = (remainder*10 + int(digit-'0')) % 97
		}
	}

	return remainder == 1
}

// usSSNValid reports whether digits is a social security number that the SSA
// could have issued. The area cannot be 000, 666 or 900 and above, the group
// cannot be 00, and the serial cannot be 0000.
func usSSNValid(value string) bool {
	digits := digitsOnly(value)
	if len(digits) != 9 {
		return false
	}

	area, _ := strconv.Atoi(digits[:3])
	group, _ := strconv.Atoi(digits[3:5])
	serial, _ := strconv.Atoi(digits[5:])

	return area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

// ukPostcodePattern is the pattern the package uses for a UK postcode.
var ukPostcodePattern = regexp.MustCompile(`(?i)\b(?:GIR ?0AA|[A-PR-UWYZ][A-HK-Y]?[0-9][A-HJKPSTUW0-9]? ?[0-9][ABD-HJLNP-UW-Z]{2})\b`)

// ukPostcodeValid reports whether value is a UK postcode. Other countries use
// a postcode too, but this package claims the UK form only.
func ukPostcodeValid(value string) bool {
	return ukPostcodePattern.MatchString(strings.TrimSpace(value))
}

// NANP forms that carry enough formatting to tell a phone number from a bare
// digit run. The area code is the three digits in the first three positions.
var nanpPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^\(\d{3}\) \d{3}-\d{4}$`),
	regexp.MustCompile(`^\d{3}-\d{3}-\d{4}$`),
	regexp.MustCompile(`^\d{3}\.\d{3}\.\d{4}$`),
}

// ukPhoneDigits is the package's rule for a UK number without its country
// code, or with it.
var ukPhoneDigits = regexp.MustCompile(`^(?:0[1-9][0-9]{8,9}|00[1-9][0-9]{7,12}|44[1-9][0-9]{8,9})$`)

// phoneInScope reports whether a gold phone number is written in a form that
// a rule can tell apart from an identifier. A plus sign, a formatted NANP
// number, or a UK number with separators is in scope. A bare digit run is not,
// because the package deliberately does not redact one without context.
func phoneInScope(value string) bool {
	trimmed := strings.TrimSpace(value)

	digits := digitsOnly(trimmed)
	if len(digits) < 8 || len(digits) > 15 {
		return false
	}

	if strings.HasPrefix(trimmed, "+") {
		return true
	}

	for _, pattern := range nanpPatterns {
		if pattern.MatchString(trimmed) {
			return true
		}
	}

	hasSeparator := strings.ContainsAny(trimmed, " -.()")

	return hasSeparator && ukPhoneDigits.MatchString(digits)
}

// passportValid reports whether value has the shape of a passport number. The
// package requires six to nine letters and digits, with at least one digit,
// after removing spaces, dots and dashes and folding to capitals.
func passportValid(value string) bool {
	compact := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", ".", "").Replace(value))
	if len(compact) < 6 || len(compact) > 9 {
		return false
	}

	hasDigit := false

	for index := range len(compact) {
		character := compact[index]
		if character >= '0' && character <= '9' {
			hasDigit = true
			continue
		}

		if character < 'A' || character > 'Z' {
			return false
		}
	}

	return hasDigit
}

// outOfScope returns the reason a gold value is outside the in-scope view, or
// an empty string when the value is in scope.
func outOfScope(kind redact.Kind, value string) string {
	switch kind { //nolint:exhaustive // every kind without a format rule stays in scope
	case redact.CardNumber:
		if !luhnValid(value) {
			return "card_number fails Luhn"
		}
	case redact.IBAN:
		if !ibanValid(value) {
			return "iban fails mod-97"
		}
	case redact.USSocialSecurity:
		if !usSSNValid(value) {
			return "us_ssn invalid SSA range"
		}
	case redact.Postcode:
		if !ukPostcodeValid(value) {
			return "postcode not UK"
		}
	case redact.Phone:
		if !phoneInScope(value) {
			return "phone bare digit run"
		}
	case redact.Passport:
		if !passportValid(value) {
			return "passport wrong shape"
		}
	default:
		// Every other kind has no check digit or format rule, so it stays in
		// scope.
	}

	return ""
}

// digitsOnly removes every character that is not an ASCII digit.
func digitsOnly(value string) string {
	var builder strings.Builder

	for _, character := range value {
		if character >= '0' && character <= '9' {
			builder.WriteRune(character)
		}
	}

	return builder.String()
}
