package redact

import (
	"regexp"
	"strings"
)

// This file finds passport numbers and the machine-readable zone that ICAO
// 9303 puts at the bottom of a passport page. A passport number has no check
// digit and its formats overlap with ordinary codes, so a number is only
// redacted near a word that names a passport. A machine-readable zone carries
// its own check digits, so it is redacted on sight.

// passportRule finds a passport number near a word that names a passport.
// The number is six to nine letters and digits, with at least one digit.
var passportRule = idRule{
	kind:         Passport,
	pattern:      regexp.MustCompile(`(?i)\b[A-Z0-9]{6,9}\b`),
	normalise:    compactID,
	valid:        passportNumberValid,
	contextWords: passportWords,
	wordBased:    true,
	gates:        []keyword{keywordPassport, keywordReisepass, keywordPasseport, keywordPasaporte, keywordPassaporto, keywordPaspoort, keywordPaszport},
}

// passportWords hold the word for a passport in the languages that a
// traveller is likely to type.
var passportWords = []keyword{
	keywordPassport, keywordReisepass, keywordPasseport, keywordPasaporte,
	keywordPassaporto, keywordPaspoort, keywordPaszport,
}

// travelDocuments finds passport numbers and machine-readable zones.
func (st *scan) travelDocuments() {
	st.passportMRZ()

	for turn := range st.turns {
		facts := st.factsOf(turn)
		if !facts.hasDigit || !facts.anyOf(passportRule.gates) {
			continue
		}

		text := st.masked(turn)
		for _, each := range st.mixedWordsOf(turn) {
			if hasLetterAndDigit(text[each.start:each.end]) {
				st.matchRule(turn, text, max(0, each.start-1), min(len(text), each.end+1), passportRule)
			}
		}
	}
}

// passportNumberValid reports whether value has the shape of a passport
// number. Six to nine letters and digits, and at least one digit. A value
// without a digit is a word, not a number.
func passportNumberValid(value string) bool {
	if len(value) < 6 || len(value) > 9 {
		return false
	}

	hasDigit := false

	for index := range len(value) {
		character := value[index]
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

// passportMRZPattern matches the two lines of a TD3 machine-readable zone, the
// form that a passport book uses. Line 1 is the type, the issuing state and
// the name. Line 2 is the document number, the nationality, the birth date,
// the sex and the expiry date, each followed by a check digit. A line copied
// from a Windows document ends with a carriage return, so the pattern allows
// one before the end of each line. See ICAO 9303 part 4 for the layout.
var passportMRZPattern = regexp.MustCompile(`(?m)^P[<A-Z][A-Z<]{3}[A-Z0-9<]{39}\r?\n[A-Z0-9<]{9}[0-9][A-Z<]{3}[0-9]{6}[0-9][MF<][0-9]{6}[0-9][A-Z0-9<]{14}[0-9][0-9]\r?$`)

// passportMRZ finds machine-readable zones that pass every check digit. A
// zone with one broken digit is left alone, because a person who types a
// passport page by hand often gets a digit wrong.
func (st *scan) passportMRZ() {
	for turn := range st.turns {
		if !strings.Contains(st.turns[turn].text, "P<") {
			continue
		}

		text := st.masked(turn)
		for _, match := range passportMRZPattern.FindAllStringIndex(text, -1) {
			block := text[match[0]:match[1]]
			if !passportMRZValid(block) {
				continue
			}

			st.claim(turn, match[0], match[1], PassportMRZ, block)
		}
	}
}

// passportMRZValid reports whether block is a TD3 machine-readable zone with
// valid check digits. The document number, the birth date, the expiry date and
// the composite all carry one.
func passportMRZValid(block string) bool {
	lines := strings.Split(block, "\n")
	if len(lines) != 2 {
		return false
	}

	second := strings.TrimSuffix(lines[1], "\r")
	if len(second) != 44 || len(strings.TrimSuffix(lines[0], "\r")) != 44 {
		return false
	}

	if icaoCheckDigit(second[0:9]) != mrzDigit(second[9]) {
		return false
	}

	birth := second[13:19]
	if !mrzDate(birth) || icaoCheckDigit(birth) != mrzDigit(second[19]) {
		return false
	}

	expiry := second[21:27]
	if !mrzDate(expiry) || icaoCheckDigit(expiry) != mrzDigit(second[27]) {
		return false
	}

	composite := second[0:10] + second[13:20] + second[21:43]

	return icaoCheckDigit(composite) == mrzDigit(second[43])
}

// icaoCheckDigit returns the check digit that ICAO 9303 defines. Each
// character is weighted 7, 3 or 1 in turn, a digit counts as its value, a
// letter counts as 10 more than its place in the alphabet, and the filler
// counts as zero.
func icaoCheckDigit(value string) int {
	weights := []int{7, 3, 1}

	sum := 0
	for index := range len(value) {
		sum += icaoValue(value[index]) * weights[index%3]
	}

	return sum % 10
}

// icaoValue returns the value of one character of a machine-readable zone.
func icaoValue(character byte) int {
	switch {
	case character >= '0' && character <= '9':
		return int(character - '0')
	case character >= 'A' && character <= 'Z':
		return int(character-'A') + 10
	}

	return 0
}

// mrzDigit returns the value of a check digit, or a number that no check can
// equal.
func mrzDigit(character byte) int {
	if character < '0' || character > '9' {
		return -1
	}

	return int(character - '0')
}

// mrzDate reports whether date holds a month and a day that exist. The year
// has two digits, so the century cannot be checked.
func mrzDate(date string) bool {
	if len(date) != 6 || !isASCIIDigits(date) {
		return false
	}

	month := int(date[2]-'0')*10 + int(date[3]-'0')
	day := int(date[4]-'0')*10 + int(date[5]-'0')

	return month >= 1 && month <= 12 && day >= 1 && day <= 31
}
