package redact

import (
	"regexp"
	"strconv"
	"strings"
)

// compact removes the characters in cut and puts value in capitals, so two
// ways of writing one value share a label.
func compact(value, cut string) string {
	if cut != "" {
		value = strings.Map(func(character rune) rune {
			if strings.ContainsRune(cut, character) {
				return -1
			}

			return character
		}, value)
	}

	return strings.ToUpper(value)
}

// The separators that people write inside an identifier.
const (
	spaceSeparator = " "
	idSeparator    = " -."
)

var (
	spokenEmail = regexp.MustCompile(`(?i)\b[\p{L}\p{N}]+(?:\s+(?:dot|underscore|dash|hyphen)\s+[\p{L}\p{N}]+)*\s+at\s+[\p{L}\p{N}]+(?:\s+dot\s+[\p{L}\p{N}]+)*\s+dot\s+(?:com|uk|org|net|io|ie|me|info|biz|edu|gov)\b`)
	spokenParts = strings.NewReplacer(" dot ", ".", " at ", "@", " underscore ", "_", " dash ", "-", " hyphen ", "-")
	spaces      = regexp.MustCompile(`\s+`)
)

// emails replaces typed addresses. An address written as speech-to-text
// writes it needs a word that names email, and askedFor finds that form. Only
// the bytes around each '@' are read, because an address is short and a
// pattern with Unicode classes over the whole text costs more than every
// address in it.
func (st *scan) emails() {
	for turn := range st.turns {
		if !st.factsOf(turn).hasAt {
			continue
		}

		text := st.masked(turn)
		for from := 0; from < len(text); {
			at := strings.IndexByte(text[from:], '@')
			if at < 0 {
				break
			}

			at += from
			st.matchEmail(turn, text, at)
			from = at + 1
		}
	}
}

// matchEmail finds the address around one '@'. The local part and the domain
// are read byte by byte, which costs a few tests instead of a regular
// expression over a window.
func (st *scan) matchEmail(turn int, text string, at int) {
	start := at
	for start > 0 && isEmailLocalByte(text[start-1]) {
		start--
	}

	end := at + 1
	for end < len(text) && isEmailDomainByte(text[end]) {
		end++
	}

	for end > at+1 && text[end-1] == '.' {
		end--
	}

	// The domain must hold a dot and end in at least two letters.
	dot := strings.LastIndexByte(text[at:end], '.')
	if dot <= 0 || end-(at+dot)-1 < 2 {
		return
	}

	if start == at || !isLetterByte(text[end-1]) {
		return
	}

	st.claim(turn, start, end, Email, strings.ToLower(text[start:end]))
}

// isEmailLocalByte reports whether a byte can appear before the '@'. Bytes
// from 128 up are letters in another script, such as "é".
func isEmailLocalByte(character byte) bool {
	if character >= 128 {
		return true
	}

	switch {
	case character >= '0' && character <= '9',
		character >= 'a' && character <= 'z',
		character >= 'A' && character <= 'Z':
		return true
	}

	return strings.IndexByte(emailPunctuation, character) >= 0
}

// emailPunctuation lists the punctuation that an address can hold.
const emailPunctuation = "._%+-"

// isEmailDomainByte reports whether a byte can appear after the '@'.
func isEmailDomainByte(character byte) bool {
	if character >= 128 {
		return true
	}

	switch {
	case character >= '0' && character <= '9',
		character >= 'a' && character <= 'z',
		character >= 'A' && character <= 'Z':
		return true
	}

	return character == '.' || character == '-'
}

// isLetterByte reports whether a byte is a letter.
func isLetterByte(character byte) bool {
	if character >= 128 {
		return true
	}

	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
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
		facts := st.factsOf(turn)
		if !facts.hasDigit || !facts.hasLetter {
			continue
		}

		text := st.masked(turn)
		for _, each := range st.mixedWordsOf(turn) {
			if !startsIBAN(text[each.start:each.end]) {
				continue
			}

			window := text[each.start:min(len(text), each.start+ibanWindow)]
			for _, match := range ibanCandidate.FindAllStringIndex(window, -1) {
				if compact, end, ok := validIBAN(window[match[0]:match[1]]); ok {
					st.claim(turn, each.start+match[0], each.start+match[0]+end, IBAN, compact)
				}
			}
		}
	}
}

// ibanWindow is enough bytes for the longest IBAN and the spaces people write
// between its groups.
const ibanWindow = 42

// startsIBAN reports whether a word starts with a country code and two check
// digits, which every IBAN does.
func startsIBAN(word string) bool {
	if len(word) < 4 {
		return false
	}

	first, second := word[0], word[1]
	isLetter := first >= 'a' && first <= 'z' || first >= 'A' && first <= 'Z'
	isLetter = isLetter && (second >= 'a' && second <= 'z' || second >= 'A' && second <= 'Z')

	return isLetter && word[2] >= '0' && word[2] <= '9' && word[3] >= '0' && word[3] <= '9'
}

// validIBAN finds the longest prefix of a candidate that is a valid IBAN. It
// returns the compact value and the length of the prefix in the text.
func validIBAN(candidate string) (string, int, bool) {
	for end := len(candidate); end >= 15; end-- {
		trimmed := strings.TrimRight(candidate[:end], " ")

		compact := compact(trimmed, spaceSeparator)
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

// phones removes UK numbers (07700 900123, +44 7700 900123, 0044 ...) and any
// number given with a leading +, typed or read out.
//
// The whole run is the candidate. A window of part of a run would redact part
// of a longer number and leave the rest in the text, so a run that is not a
// phone in full is not a phone at all. A run of dates is not a phone either. A
// run joins on dots and dashes, so a date range such as "01.02.2020 -
// 03.04.2021" comes out as one run, and ten of its digits look like a UK
// landline. A number written straight after an account question is an account
// number too, and the account rule takes only six to twelve digits, so a
// longer reference would otherwise be read as an international number that
// starts with 00.
func (st *scan) phones() {
	for turn := range st.turns {
		if !st.hasNumbers(turn) {
			continue
		}

		text := st.turns[turn].text
		askedForAccount := st.factsOf(turn).has(keywordAccount)

		for _, each := range st.runsOf(turn) {
			length := 0
			for _, number := range each.tokens {
				length += len(number.digits)
			}

			if length < 8 || length > 15 {
				continue
			}

			digits := digitsOf(each)

			accepted := each.plus || phoneDigits.MatchString(digits)
			if !accepted {
				continue
			}

			start := each.start
			if each.plus {
				start--
			}

			candidate := text[start:each.end]
			if spansDate(candidate) || isDateRange(candidate) || hasTwoYears(each.tokens) {
				continue
			}

			// A coordinate is never written with a leading plus, and a phone
			// number with one can hold two groups that look like a pair.
			if !each.plus && spansCoordinate(candidate) {
				continue
			}

			if askedForAccount && answersAccount(text, start) {
				continue
			}

			st.claim(turn, start, each.end, Phone, ukCountryCode.ReplaceAllString(digits, "0"))
		}
	}
}

// hasTwoYears reports whether a group of tokens holds two tokens of four
// digits in the range of years, which is a run of dates rather than a phone
// number. The values are compared as text, because four digits compare in
// order without reading them as numbers.
func hasTwoYears(tokens []token) bool {
	years := 0

	for _, each := range tokens {
		if len(each.digits) == 4 && each.digits >= "1900" && each.digits <= "2099" {
			years++
		}
	}

	return years >= 2
}

var ukPostcode = regexp.MustCompile(`(?i)\b(?:GIR ?0AA|[A-PR-UWYZ][A-HK-Y]?[0-9][A-HJKPSTUW0-9]? ?[0-9][ABD-HJLNP-UW-Z]{2})\b`)

// postcodes removes UK postcodes.
func (st *scan) postcodes() {
	for turn := range st.turns {
		facts := st.factsOf(turn)
		if !facts.hasDigit || !facts.hasLetter {
			continue
		}

		text := st.masked(turn)
		for _, each := range st.mixedWordsOf(turn) {
			if !hasLetterAndDigit(text[each.start:each.end]) {
				continue
			}

			window := text[each.start:min(len(text), each.end+postcodeWindow)]
			for _, match := range ukPostcode.FindAllStringIndex(window, -1) {
				st.claim(turn, each.start+match[0], each.start+match[1], Postcode, compact(window[match[0]:match[1]], spaceSeparator))
			}
		}
	}
}

// postcodeWindow is enough bytes after the first word of a postcode for the
// space and the second word, such as the " 1AA" of "SW1A 1AA".
const postcodeWindow = 9
