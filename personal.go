package redact

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// compactUpper removes spaces and puts a value in capitals, so two ways of
// writing one value share a label.
func compactUpper(value string) string {
	return strings.ToUpper(strings.ReplaceAll(value, " ", ""))
}

var (
	typedEmail  = regexp.MustCompile(`[\p{L}\p{N}._%+\-]+@[\p{L}\p{N}\-]+(?:\.[\p{L}\p{N}\-]+)*\.\p{L}{2,}`)
	spokenEmail = regexp.MustCompile(`(?i)\b[\p{L}\p{N}]+(?:\s+(?:dot|underscore|dash|hyphen)\s+[\p{L}\p{N}]+)*\s+at\s+[\p{L}\p{N}]+(?:\s+dot\s+[\p{L}\p{N}]+)*\s+dot\s+(?:com|uk|org|net|io|ie|me|info|biz|edu|gov)\b`)
	spokenParts = strings.NewReplacer(" dot ", ".", " at ", "@", " underscore ", "_", " dash ", "-", " hyphen ", "-")
	spaces      = regexp.MustCompile(`\s+`)
)

// emails replaces typed addresses, and addresses as speech-to-text writes
// them, such as "sam dot taylor at example dot com".
func (st *scan) emails() {
	for turn := range st.turns {
		text := st.masked(turn)
		for _, match := range typedEmail.FindAllStringIndex(text, -1) {
			st.claim(turn, match[0], match[1], Email, strings.ToLower(text[match[0]:match[1]]))
		}

		text = st.masked(turn)
		for _, match := range spokenEmail.FindAllStringIndex(text, -1) {
			st.claim(turn, match[0], match[1], Email, spokenEmailValue(text[match[0]:match[1]]))
		}
	}
}

// spokenEmailValue turns a spoken address into the address it stands for.
func spokenEmailValue(value string) string {
	return spokenParts.Replace(spaces.ReplaceAllString(strings.ToLower(value), " "))
}

// ibanCandidate is loose on purpose. A match can run on into the next word,
// and the checksum decides where the IBAN ends.
var ibanCandidate = regexp.MustCompile(`(?i)\b[a-z]{2}[0-9]{2}(?: ?[a-z0-9]){11,30}`)

// ibans removes IBANs that pass the IBAN checksum.
func (st *scan) ibans() {
	for turn := range st.turns {
		text := st.masked(turn)
		for _, match := range ibanCandidate.FindAllStringIndex(text, -1) {
			if compact, end, ok := validIBAN(text[match[0]:match[1]]); ok {
				st.claim(turn, match[0], match[0]+end, IBAN, compact)
			}
		}
	}
}

// validIBAN finds the longest prefix of a candidate that is a valid IBAN. It
// returns the compact value and the length of the prefix in the text.
func validIBAN(candidate string) (string, int, bool) {
	for end := len(candidate); end >= 15; end-- {
		trimmed := strings.TrimRight(candidate[:end], " ")

		compact := compactUpper(trimmed)
		if len(compact) >= 15 && len(compact) <= 34 && passesIBANChecksum(compact) {
			return compact, len(trimmed), true
		}
	}

	return "", 0, false
}

// passesIBANChecksum reports whether an IBAN in capitals, with no spaces,
// passes the ISO 13616 check (the remainder after dividing by 97 is 1).
func passesIBANChecksum(iban string) bool {
	remainder := 0

	for _, character := range iban[4:] + iban[:4] {
		var value string

		switch {
		case character >= '0' && character <= '9':
			value = string(character)
		case character >= 'A' && character <= 'Z':
			value = strconv.Itoa(int(character-'A') + 10)
		default:
			return false
		}

		for _, digit := range value {
			remainder = (remainder*10 + int(digit-'0')) % 97
		}
	}

	return remainder == 1
}

var phoneDigits = regexp.MustCompile(`^(?:0[1-9][0-9]{8,9}|00[1-9][0-9]{7,12}|44[1-9][0-9]{8,9})$`)
var ukCountryCode = regexp.MustCompile(`^(?:00)?44`)

// phones removes UK numbers (07700 900123, +44 7700 900123, 0044 …) and any
// number given with a leading +, typed or read out.
func (st *scan) phones() {
	for turn := range st.turns {
		text := st.masked(turn)
		for _, each := range runsIn(text) {
			found := windows(each.tokens, 8, 15, func(digits string, first int) bool {
				return (each.plus && first == 0) || phoneDigits.MatchString(digits)
			})
			for _, number := range found {
				start := each.tokens[number.first].start
				if each.plus && number.first == 0 {
					start--
				}

				st.claim(turn, start, each.tokens[number.last].end, Phone, ukCountryCode.ReplaceAllString(number.digits, "0"))
			}
		}
	}
}

var ukPostcode = regexp.MustCompile(`(?i)\b(?:GIR ?0AA|[A-PR-UWYZ][A-HK-Y]?[0-9][A-HJKPSTUW0-9]? ?[0-9][ABD-HJLNP-UW-Z]{2})\b`)

// postcodes removes UK postcodes.
func (st *scan) postcodes() {
	for turn := range st.turns {
		text := st.masked(turn)
		for _, match := range ukPostcode.FindAllStringIndex(text, -1) {
			st.claim(turn, match[0], match[1], Postcode, compactUpper(text[match[0]:match[1]]))
		}
	}
}

var (
	nationalInsuranceNumber = regexp.MustCompile(`(?i)\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?[0-9]{2} ?[0-9]{2} ?[0-9]{2} ?[A-D]\b`)
	unusedNIPrefixes        = []string{"BG", "GB", "NK", "KN", "TN", "NT", "ZZ"}
)

// nationalInsurance removes UK National Insurance numbers, skipping the
// prefixes HMRC never issues.
func (st *scan) nationalInsurance() {
	for turn := range st.turns {
		text := st.masked(turn)
		for _, match := range nationalInsuranceNumber.FindAllStringIndex(text, -1) {
			value := text[match[0]:match[1]]
			if slices.Contains(unusedNIPrefixes, strings.ToUpper(value[:2])) {
				continue
			}

			st.claim(turn, match[0], match[1], NationalInsurance, compactUpper(value))
		}
	}
}
