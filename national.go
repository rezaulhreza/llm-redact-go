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
	// minDigits and maxDigits are the length of the digits in a numeric
	// value. They let a run be skipped without trying the pattern.
	minDigits, maxDigits int
	// window is how many bytes either side of a run the pattern is tried. It
	// is larger for a value that starts or ends with a letter.
	window int
	// wordBased marks a value that is one word holding letters and digits,
	// such as a Spanish DNI. alsoWord marks a numeric value that can also be
	// written as one word, such as a National Insurance number without
	// spaces.
	wordBased bool
	alsoWord  bool
	// gates are the words that must appear before a word-based pattern is
	// worth running.
	gates []keyword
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
		minDigits: 9, maxDigits: 9,
		pattern:   regexp.MustCompile(`\b[0-9]{3}[- ][0-9]{2}[- ][0-9]{4}\b`),
		normalise: digitsOnly,
		valid:     usSocialSecurityValid,
	},
	// A social security number written as nine digits. It looks like any
	// other reference, so it needs a context word.
	{
		kind:      USSocialSecurity,
		minDigits: 9, maxDigits: 9,
		pattern:   regexp.MustCompile(`\b[0-9]{9}\b`),
		normalise: digitsOnly,
		valid:     usSocialSecurityValid,
		context:   usSocialSecurityContext,
	},
	// An ITIN. The fourth and fifth digits are 70 to 88 and the area is 900
	// to 999, which no social security number uses.
	{
		kind:      USITIN,
		minDigits: 9, maxDigits: 9,
		pattern:   regexp.MustCompile(`\b9[0-9]{2}-(?:7[0-9]|8[0-8])-[0-9]{4}\b`),
		normalise: digitsOnly,
		valid:     usITINValid,
	},
	{
		kind:      USITIN,
		minDigits: 9, maxDigits: 9,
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
		minDigits: 9, maxDigits: 9,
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
		minDigits: 9, maxDigits: 9,
		pattern:   regexp.MustCompile(`\b[0-9]{3}[ -]?[0-9]{3}[ -]?[0-9]{3}\b`),
		normalise: digitsOnly,
		valid:     canadaSINValid,
		context:   canadaSINContext,
	},
	// A UK National Insurance number, two letters, six digits and a final
	// letter. It has no check digit, but no other identifier uses this shape.
	{
		kind:      UKNationalInsurance,
		minDigits: 6, maxDigits: 6, window: 8, alsoWord: true,
		pattern:   regexp.MustCompile(`(?i)\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?[0-9]{2} ?[0-9]{2} ?[0-9]{2} ?[A-D]\b`),
		normalise: compactSpace,
		valid:     ukNationalInsuranceValid,
	},
	// A German tax identification number, eleven digits with an ISO 7064
	// MOD 11,10 check digit. Eleven digits alone are common, so a context
	// word is required. See https://www.bzst.de (Steueridentifikationsnummer).
	{
		kind:      GermanyTaxID,
		minDigits: 11, maxDigits: 11,
		pattern:   regexp.MustCompile(`\b[1-9][0-9]{10}\b`),
		normalise: digitsOnly,
		valid:     germanyTaxIDValid,
		context:   germanyTaxIDContext,
	},
	// A French social security number, thirteen digits and a two digit key
	// that is 97 minus the number modulo 97. The spaced form is distinctive,
	// and the plain form needs a context word. See the NIR description from
	// the French social security code.
	{
		kind:         FranceSocialSecurity,
		pattern:      regexp.MustCompile(`\b[1-48] ?[0-9]{2} ?[0-9]{2} ?[0-9]{2} ?[0-9]{3} ?[0-9]{3} ?[0-9]{2}\b`),
		normalise:    digitsOnly,
		valid:        franceNIRValid,
		context:      franceNIRContext,
		groupedAlone: true,
	},
	// A Spanish DNI or NIE, eight digits and a letter, where the letter is
	// the number modulo 23 in a fixed alphabet. The format is distinctive.
	{
		kind:      SpainDNI,
		wordBased: true,
		pattern:   regexp.MustCompile(`(?i)\b(?:[0-9]{8}|[XYZ][0-9]{7})[- ]?[A-Z]\b`),
		normalise: compactID,
		valid:     spainDNIValid,
	},
	// An Italian fiscal code, sixteen characters with a check letter. The
	// format is distinctive. See the codice fiscale rules of the Agenzia
	// delle Entrate.
	{
		kind:      ItalyFiscalCode,
		wordBased: true,
		pattern:   regexp.MustCompile(`(?i)\b[A-Z]{6}[0-9]{2}[A-EHLMPRST][0-9]{2}[A-Z][0-9]{3}[A-Z]\b`),
		normalise: compactID,
		valid:     italyFiscalCodeValid,
	},
	// A Dutch citizen service number, nine digits that pass the eleven test.
	// Nine digits alone are too common, so a context word is required.
	{
		kind:      NetherlandsBSN,
		minDigits: 9, maxDigits: 9,
		pattern:   regexp.MustCompile(`\b[0-9]{9}\b`),
		normalise: digitsOnly,
		valid:     netherlandsBSNValid,
		context:   netherlandsBSNContext,
	},
	// A Polish PESEL, eleven digits with a check digit and a date in the
	// first six. A context word is required.
	{
		kind:      PolandPESEL,
		minDigits: 11, maxDigits: 11,
		pattern:   regexp.MustCompile(`\b[0-9]{11}\b`),
		normalise: digitsOnly,
		valid:     polandPESELValid,
		context:   polandPESELContext,
	},
	// A Swedish personal identity number, ten digits with a dash or plus, or
	// twelve digits. The Luhn check and the date in the first six digits
	// make the separated form distinctive.
	{
		kind:      SwedenPersonalNumber,
		minDigits: 10, maxDigits: 10,
		pattern:   regexp.MustCompile(`\b[0-9]{6}[-+][0-9]{4}\b`),
		normalise: digitsOnly,
		valid:     swedenPersonalNumberValid,
	},
	{
		kind:      SwedenPersonalNumber,
		minDigits: 12, maxDigits: 12,
		pattern:   regexp.MustCompile(`\b(?:19|20)[0-9]{6}[-+]?[0-9]{4}\b`),
		normalise: digitsOnly,
		valid:     swedenPersonalNumberValid,
		context:   swedenPersonalNumberContext,
	},
	// A Belgian national number, eleven digits with a check number that is
	// the first nine modulo 97. The grouped form is distinctive, and the
	// plain form needs a context word.
	{
		kind:         BelgiumNationalNumber,
		pattern:      regexp.MustCompile(`\b[0-9]{2}[. ]?[0-9]{2}[. ]?[0-9]{2}[-. ]?[0-9]{3}[-. ]?[0-9]{2}\b`),
		normalise:    digitsOnly,
		valid:        belgiumNationalNumberValid,
		context:      belgiumNationalNumberContext,
		groupedAlone: true,
	},
	// An Australian tax file number, eight or nine digits with a weighted
	// check. It is often written as three groups, and the plain form needs a
	// context word. See the ATO specification for the tax file number.
	{
		kind:      AustraliaTFN,
		minDigits: 8, maxDigits: 9,
		pattern:   regexp.MustCompile(`\b[0-9]{3} ?[0-9]{3} ?[0-9]{2,3}\b`),
		normalise: digitsOnly,
		valid:     australiaTFNValid,
		context:   australiaTFNContext,
	},
	// An Australian Medicare number, usually ten digits with the issue digit
	// after them. The ninth digit is a check digit. Ten digits alone look
	// like a reference, so a context word is required.
	{
		kind:      AustraliaMedicare,
		minDigits: 10, maxDigits: 11,
		pattern:   regexp.MustCompile(`\b[2-6][0-9]{3} ?[0-9]{5} ?[0-9](?: ?[0-9])?\b`),
		normalise: digitsOnly,
		valid:     australiaMedicareValid,
		context:   australiaMedicareContext,
	},
	// An Australian business number in the written form, with spaces between
	// the groups. Eleven digits with a weighted check against modulus 89.
	// The grouping makes the number distinctive. See the ATO ABN
	// specification.
	{
		kind:      AustraliaABN,
		minDigits: 11, maxDigits: 11,
		pattern:   regexp.MustCompile(`\b[0-9]{2} [0-9]{3} [0-9]{3} [0-9]{3}\b`),
		normalise: digitsOnly,
		valid:     australiaABNValid,
	},
	// The same number written as eleven plain digits, which looks like any
	// other reference, so it needs a context word.
	{
		kind:      AustraliaABN,
		minDigits: 11, maxDigits: 11,
		pattern:   regexp.MustCompile(`\b[0-9]{11}\b`),
		normalise: digitsOnly,
		valid:     australiaABNValid,
		context:   australiaABNContext,
	},
	// An Indian Aadhaar number, twelve digits with a Verhoeff check digit.
	// Twelve digits alone are too common, so a context word is required.
	// See the UIDAI specification.
	{
		kind:      IndiaAadhaar,
		minDigits: 12, maxDigits: 12,
		pattern:   regexp.MustCompile(`\b[2-9][0-9]{3} ?[0-9]{4} ?[0-9]{4}\b`),
		normalise: digitsOnly,
		valid:     indiaAadhaarValid,
		context:   indiaAadhaarContext,
	},
	// An Indian permanent account number, five letters, four digits and a
	// letter. It has no check digit, but the shape is distinctive.
	{
		kind:      IndiaPAN,
		wordBased: true,
		pattern:   regexp.MustCompile(`(?i)\b[A-Z]{5}[0-9]{4}[A-Z]\b`),
		normalise: compactID,
		valid:     indiaPANValid,
	},
	// A Brazilian CPF in its written form, with dots and a dash.
	{
		kind:      BrazilCPF,
		minDigits: 11, maxDigits: 11,
		pattern:   regexp.MustCompile(`\b[0-9]{3}\.[0-9]{3}\.[0-9]{3}-[0-9]{2}\b`),
		normalise: digitsOnly,
		valid:     brazilCPFValid,
	},
	// A CPF written as eleven plain digits, which needs a context word.
	{
		kind:      BrazilCPF,
		minDigits: 11, maxDigits: 11,
		pattern:   regexp.MustCompile(`\b[0-9]{11}\b`),
		normalise: digitsOnly,
		valid:     brazilCPFValid,
		context:   brazilCPFContext,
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
	// "Steuer-ID", "Steueridentifikationsnummer", "Steuernummer", "tax id".
	germanyTaxIDContext = regexp.MustCompile(`(?i)\b(?:steuer-?id(?:entifikationsnummer)?|steuernummer|identifikationsnummer|tax\s+id)\b`)
	// The French names for the social security number and the health card.
	franceNIRContext = regexp.MustCompile(`(?i)\b(?:nir|s[ée]curit[ée]\s+sociale|assurance\s+maladie|carte\s+vitale)\b`)
	// "BSN", "burgerservicenummer", "sofinummer".
	netherlandsBSNContext = regexp.MustCompile(`(?i)\b(?:bsn|burgerservicenummer|sofi-?nummer)\b`)
	// "PESEL" and "numer PESEL".
	polandPESELContext = regexp.MustCompile(`(?i)\bpesel\b`)
	// "personnummer" and the coordination number.
	swedenPersonalNumberContext = regexp.MustCompile(`(?i)\b(?:personnummer|samordningsnummer)\b`)
	// "rijksregisternummer", "registre national", "national number".
	belgiumNationalNumberContext = regexp.MustCompile(`(?i)\b(?:rijksregisternummer|registre\s+national|national\s+number)\b`)
	// "TFN" and "tax file number".
	australiaTFNContext = regexp.MustCompile(`(?i)\b(?:tfn|tax\s+file\s+number)\b`)
	// "Medicare" and "Medicare number".
	australiaMedicareContext = regexp.MustCompile(`(?i)\bmedicare\b`)
	// "ABN" and "Australian Business Number".
	australiaABNContext = regexp.MustCompile(`(?i)\b(?:abn|australian\s+business\s+number)\b`)
	// "Aadhaar", "Aadhar" and "UIDAI".
	indiaAadhaarContext = regexp.MustCompile(`(?i)\b(?:aadhaar|aadhar|uidai)\b`)
	// "CPF".
	brazilCPFContext = regexp.MustCompile(`(?i)\bcpf\b`)
)

// numericRules groups the numeric rules by the length of their digits, so a
// run is only tried against the rules that can match its length.
var numericRules = func() [16][]idRule {
	var byLength [16][]idRule

	for _, rule := range nationalRules {
		if rule.wordBased {
			continue
		}

		for length := rule.minDigits; length <= rule.maxDigits && length < len(byLength); length++ {
			byLength[length] = append(byLength[length], rule)
		}
	}

	return byLength
}()

// nationalIDs finds national identifiers in every turn. A numeric value is
// tried around each run of digits, and a value that is one word is tried on
// each word that holds a letter and a digit. Only a short window is read for
// each candidate, so the cost follows the number of numbers in the text and
// not its length.
func (st *scan) nationalIDs() {
	for turn := range st.turns {
		if !st.hasNumbers(turn) {
			continue
		}

		text := st.masked(turn)

		for _, each := range st.runsOf(turn) {
			st.findIDsInRun(turn, text, each, digitsOf(each))
		}

		for _, each := range st.mixedWordsOf(turn) {
			if !hasLetterAndDigit(text[each.start:each.end]) {
				continue
			}

			st.findIDsInWord(turn, text, each)
		}
	}
}

// findIDsInRun tries the numeric rules on one run of digits.
func (st *scan) findIDsInRun(turn int, text string, each run, digits string) {
	for _, rule := range numericRules[min(len(digits), 15)] {
		if len(digits) < rule.minDigits || len(digits) > rule.maxDigits {
			continue
		}

		window := rule.window
		if window == 0 {
			window = 1
		}

		st.matchRule(turn, text, max(0, each.start-window), min(len(text), each.end+window), rule)
	}
}

// findIDsInWord tries the rules for values that are a single word on one word.
func (st *scan) findIDsInWord(turn int, text string, each word) {
	for _, rule := range nationalRules {
		if !rule.wordBased && !rule.alsoWord {
			continue
		}

		st.matchRule(turn, text, max(0, each.start-1), min(len(text), each.end+1), rule)
	}
}

// matchRule tries one rule on the window text[from:to], which is a slice of
// text, so the offsets in a match still point into the turn.
func (st *scan) matchRule(turn int, text string, from, to int, rule idRule) {
	if from >= to {
		return
	}

	window := text[from:to]

	for _, match := range rule.pattern.FindAllStringSubmatchIndex(window, -1) {
		start, end := match[0], match[1]
		if rule.group > 0 {
			start, end = match[2*rule.group], match[2*rule.group+1]
			if start < 0 || end < 0 {
				continue
			}
		}

		value := rule.normalise(window[start:end])
		if !rule.valid(value) {
			continue
		}

		if !st.hasContext(text, from+start, from+end, rule) {
			continue
		}

		st.claim(turn, from+start, from+end, rule.kind, value)
	}
}

// hasLetterAndDigit reports whether a word holds both, which is the shape of
// a passport number and of a fiscal code.
func hasLetterAndDigit(text string) bool {
	hasLetter, hasDigit := false, false

	for index := range len(text) {
		character := text[index]
		if character >= '0' && character <= '9' {
			hasDigit = true
		} else if character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' {
			hasLetter = true
		}
	}

	return hasLetter && hasDigit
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

// ukNationalInsuranceValid reports whether value is a National Insurance
// number. The prefix cannot be one of the pairs that HMRC never issues.
func ukNationalInsuranceValid(value string) bool {
	if len(value) != 9 {
		return false
	}

	unused := []string{"BG", "GB", "NK", "KN", "TN", "NT", "ZZ"}

	return !slices.Contains(unused, value[:2])
}

// germanyTaxIDValid reports whether digits is a German tax identification
// number. The check digit is the last of the eleven and uses ISO 7064
// MOD 11,10 over the first ten. The first digit cannot be zero.
func germanyTaxIDValid(digits string) bool {
	if len(digits) != 11 || !isASCIIDigits(digits) || digits[0] == '0' {
		return false
	}

	product := 10
	for index := range 10 {
		sum := (int(digits[index]-'0') + product) % 10
		if sum == 0 {
			sum = 10
		}

		product = (sum * 2) % 11
	}

	check := 11 - product
	if check == 10 {
		check = 0
	}

	return check == int(digits[10]-'0')
}

// franceNIRValid reports whether digits is a French social security number.
// The last two digits are 97 minus the first thirteen modulo 97, and the
// month field holds 01 to 12 or one of the codes for a special case.
func franceNIRValid(digits string) bool {
	if len(digits) != 15 || !isASCIIDigits(digits) {
		return false
	}

	month, _ := strconv.Atoi(digits[3:5])

	specialMonth := month == 20 || month == 30 || month == 40 || month == 50 || month == 99
	if !specialMonth && (month < 1 || month > 12) {
		return false
	}

	number, err := strconv.ParseInt(digits[:13], 10, 64)
	if err != nil {
		return false
	}

	key, _ := strconv.Atoi(digits[13:])

	return key == 97-int(number%97)
}

// spainDNIValid reports whether value is a Spanish DNI or NIE. The letter is
// the number modulo 23 in the alphabet "TRWAGMYFPDXBNJZSQVHLCKE". A number
// that starts with X, Y or Z is a NIE, and X, Y and Z count as 0, 1 and 2.
func spainDNIValid(value string) bool {
	const letters = "TRWAGMYFPDXBNJZSQVHLCKE"

	if len(value) != 9 {
		return false
	}

	digits := value[:8]
	switch value[0] {
	case 'X':
		digits = "0" + value[1:8]
	case 'Y':
		digits = "1" + value[1:8]
	case 'Z':
		digits = "2" + value[1:8]
	}

	number, err := strconv.Atoi(digits)
	if err != nil {
		return false
	}

	return value[8] == letters[number%23]
}

// italyOddValues holds the value of each character in an odd position of an
// Italian fiscal code. Even positions use the plain value, digits as 0 to 9
// and letters as 0 to 25.
var italyOddValues = map[byte]int{
	'0': 1, '1': 0, '2': 5, '3': 7, '4': 9, '5': 13, '6': 15, '7': 17, '8': 19, '9': 21,
	'A': 1, 'B': 0, 'C': 5, 'D': 7, 'E': 9, 'F': 13, 'G': 15, 'H': 17, 'I': 19, 'J': 21,
	'K': 2, 'L': 4, 'M': 18, 'N': 20, 'O': 11, 'P': 3, 'Q': 6, 'R': 8, 'S': 12, 'T': 14,
	'U': 16, 'V': 10, 'W': 22, 'X': 25, 'Y': 24, 'Z': 23,
}

// italyFiscalCodeValid reports whether code is an Italian fiscal code. The
// last character is a letter for the sum of the first fifteen modulo 26.
func italyFiscalCodeValid(code string) bool {
	if len(code) != 16 {
		return false
	}

	sum := 0

	for index := range 15 {
		character := code[index]
		if index%2 == 0 {
			value, known := italyOddValues[character]
			if !known {
				return false
			}

			sum += value

			continue
		}

		switch {
		case character >= '0' && character <= '9':
			sum += int(character - '0')
		case character >= 'A' && character <= 'Z':
			sum += int(character - 'A')
		default:
			return false
		}
	}

	return code[15] == byte('A'+sum%26)
}

// netherlandsBSNValid reports whether digits is a Dutch citizen service
// number. The eleven test multiplies the first eight digits by 9 down to 2,
// subtracts the last digit, and expects a multiple of 11.
func netherlandsBSNValid(digits string) bool {
	if len(digits) != 9 || !isASCIIDigits(digits) {
		return false
	}

	sum := 0
	for index := range 8 {
		sum += int(digits[index]-'0') * (9 - index)
	}

	sum -= int(digits[8] - '0')

	return sum > 0 && sum%11 == 0
}

// polandPESELValid reports whether digits is a Polish PESEL. The tenth digit
// is a check digit over the first ten with the weights 1, 3, 7, 9, 1, 3, 7,
// 9, 1, 3, and the date field must hold a real month and day.
func polandPESELValid(digits string) bool {
	if len(digits) != 11 || !isASCIIDigits(digits) {
		return false
	}

	weights := []int{1, 3, 7, 9, 1, 3, 7, 9, 1, 3}

	sum := 0
	for index, weight := range weights {
		sum += int(digits[index]-'0') * weight
	}

	if (10-sum%10)%10 != int(digits[10]-'0') {
		return false
	}

	month := int(digits[2]-'0')*10 + int(digits[3]-'0')
	day := int(digits[4]-'0')*10 + int(digits[5]-'0')
	monthValid := (month >= 1 && month <= 12) || (month >= 21 && month <= 32) ||
		(month >= 41 && month <= 52) || (month >= 61 && month <= 72) ||
		(month >= 81 && month <= 92)

	return monthValid && day >= 1 && day <= 31
}

// swedenPersonalNumberValid reports whether digits is a Swedish personal
// identity number. A twelve digit value keeps the century, which the Luhn
// check does not use.
func swedenPersonalNumberValid(digits string) bool {
	if len(digits) == 12 {
		digits = digits[2:]
	}

	if len(digits) != 10 || !isASCIIDigits(digits) {
		return false
	}

	month := int(digits[2]-'0')*10 + int(digits[3]-'0')

	day := int(digits[4]-'0')*10 + int(digits[5]-'0')
	if month < 1 || month > 12 || day < 1 || day > 31 {
		return false
	}

	return passesLuhn(digits)
}

// belgiumNationalNumberValid reports whether digits is a Belgian national
// number. The last two digits are the first nine modulo 97, and 97 stands in
// for a remainder of zero. For a person born from 2000 the first nine digits
// are preceded by a 2.
func belgiumNationalNumberValid(digits string) bool {
	if len(digits) != 11 || !isASCIIDigits(digits) {
		return false
	}

	check, _ := strconv.Atoi(digits[9:])

	base, err := strconv.ParseInt(digits[:9], 10, 64)
	if err != nil {
		return false
	}

	if matchesMod97(base, check) {
		return true
	}

	after2000, err := strconv.ParseInt("2"+digits[:9], 10, 64)

	return err == nil && matchesMod97(after2000, check)
}

// matchesMod97 reports whether check is the remainder of number divided by
// 97, with 97 for a remainder of zero.
func matchesMod97(number int64, check int) bool {
	remainder := int(number % 97)
	if remainder == 0 {
		remainder = 97
	}

	return remainder == check
}

// compactID removes the separators that people write inside an identifier
// and puts it in capitals.
func compactID(value string) string {
	return compact(value, idSeparator)
}

// compactSpace removes spaces and puts a value in capitals.
func compactSpace(value string) string {
	return compact(value, spaceSeparator)
}

// australiaTFNValid reports whether digits is an Australian tax file number.
// The weighted sum of the nine digits, with the weights 1, 4, 3, 7, 5, 8, 6,
// 9 and 10, is a multiple of 11. An eight digit number is read with a leading
// zero, which has no effect on the sum.
func australiaTFNValid(digits string) bool {
	if len(digits) != 8 && len(digits) != 9 {
		return false
	}

	if !isASCIIDigits(digits) {
		return false
	}

	digits = strings.Repeat("0", 9-len(digits)) + digits
	weights := []int{1, 4, 3, 7, 5, 8, 6, 9, 10}

	sum := 0
	for index, weight := range weights {
		sum += int(digits[index]-'0') * weight
	}

	return sum%11 == 0
}

// australiaMedicareValid reports whether digits is an Australian Medicare
// number. The ninth digit is a check digit over the first eight with the
// weights 1, 3, 7, 9, 1, 3, 7 and 9, so the first nine digits sum to a
// multiple of ten. A tenth digit is the issue number and a eleventh digit is
// the number of the person on the card.
func australiaMedicareValid(digits string) bool {
	if len(digits) != 10 && len(digits) != 11 {
		return false
	}

	if !isASCIIDigits(digits) {
		return false
	}

	weights := []int{1, 3, 7, 9, 1, 3, 7, 9, 1}

	sum := 0
	for index, weight := range weights {
		sum += int(digits[index]-'0') * weight
	}

	return sum%10 == 0
}

// australiaABNValid reports whether digits is an Australian business number.
// The first digit is reduced by one, then the digits are weighted by 10, 1, 3,
// 5, 7, 9, 11, 13, 15, 17 and 19, and the sum is a multiple of 89.
func australiaABNValid(digits string) bool {
	if len(digits) != 11 || !isASCIIDigits(digits) {
		return false
	}

	weights := []int{10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19}
	sum := 0

	for index, weight := range weights {
		digit := int(digits[index] - '0')
		if index == 0 {
			digit--
		}

		sum += digit * weight
	}

	return sum%89 == 0
}

// The Verhoeff tables. The check is a dihedral group of order 10, which
// catches every single digit error and every transposition of two digits.
var (
	verhoeffMultiplication = [10][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
		{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
		{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
		{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
		{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
		{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffPermutation = [8][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
		{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
		{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
		{7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
)

// indiaAadhaarValid reports whether digits is an Aadhaar number. The last
// digit is a Verhoeff check digit over the twelve digits, and the first digit
// cannot be zero or one.
func indiaAadhaarValid(digits string) bool {
	if len(digits) != 12 || !isASCIIDigits(digits) || digits[0] == '0' || digits[0] == '1' {
		return false
	}

	check := 0

	for index := range len(digits) {
		digit := int(digits[len(digits)-1-index] - '0')
		check = verhoeffMultiplication[check][verhoeffPermutation[index%8][digit]]
	}

	return check == 0
}

// indiaPANValid reports whether value has the shape of an Indian permanent
// account number, which is five letters, four digits and a letter. The format
// is the only check that a PAN has.
func indiaPANValid(value string) bool {
	if len(value) != 10 {
		return false
	}

	for index := range 5 {
		if value[index] < 'A' || value[index] > 'Z' {
			return false
		}
	}

	for index := 5; index < 9; index++ {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}

	return value[9] >= 'A' && value[9] <= 'Z'
}

// brazilCPFValid reports whether digits is a Brazilian CPF. The last two
// digits are check digits, each computed from the digits before it, and a
// number of eleven equal digits is not a CPF.
func brazilCPFValid(digits string) bool {
	if len(digits) != 11 || !isASCIIDigits(digits) || allSameDigit(digits) {
		return false
	}

	for _, length := range []int{9, 10} {
		sum := 0
		for index := range length {
			sum += int(digits[index]-'0') * (length + 1 - index)
		}

		check := sum * 10 % 11
		if check == 10 {
			check = 0
		}

		if check != int(digits[length]-'0') {
			return false
		}
	}

	return true
}

// allSameDigit reports whether every character of digits is the same, as in
// 11111111111.
func allSameDigit(digits string) bool {
	for index := 1; index < len(digits); index++ {
		if digits[index] != digits[0] {
			return false
		}
	}

	return true
}
