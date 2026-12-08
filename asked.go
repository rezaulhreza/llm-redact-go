package redact

import (
	"regexp"
	"strings"
)

// answer is a value found after a question.
type answer struct {
	start, end int
	value      string
}

// finder looks for one kind of answer in a piece of text.
type finder func(text string) (answer, bool)

// request is a question that makes the number after it personal data.
//
// Security codes, expiry dates, sort codes, account numbers and dates of
// birth have no check digit, and in isolation they look like any other
// number. A match is therefore accepted only near one of these questions.
// That is "security code" followed by "123", or a question in one turn that
// is answered in the next.
type request struct {
	kind Kind
	// words name the question. The same list builds the expression that is
	// matched and the pre-check that skips the request, so a word is written
	// once.
	words    []keyword
	question *regexp.Regexp
	finders  []finder
}

// How far after a question this package looks for the answer, and how much of
// the next turn it reads.
const (
	requestWindow = 80
	answerWindow  = 100
)

// monthPattern matches a month name or its common abbreviation, in English.
const monthPattern = `(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)`

// dayPattern matches a day as a number ("12th") or as a word ("twelfth",
// "twenty first").
const dayPattern = `(?:\b[0-9]{1,2}(?:st|nd|rd|th)?\b|\b(?:(?:twenty|thirty)[\s-]?)?(?:first|second|third|fourth|fifth|sixth|seventh|eighth|ninth)\b|\b(?:tenth|eleventh|twelfth|thirteenth|fourteenth|fifteenth|sixteenth|seventeenth|eighteenth|nineteenth|twentieth|thirtieth)\b)`

// requests lists the questions this package understands, in the order it
// applies them. A kind that appears twice would label the same answer twice,
// so each kind appears once.
var requests = []request{
	{
		kind: CardSecurityCode,
		// "security code", "CVV", "three-digit code", "digits on the back".
		words: []keyword{keywordSecurityCode, keywordCVV, keywordCodeDigits},
		// The code is three or four digits, and it is not worth guessing which
		// run after the question is meant beyond the first one of that length.
		finders: []finder{runOf(3, 4)},
	},
	{
		kind: CardExpiry,
		// "expiry", "expiration", "card expires", "valid until".
		words: []keyword{keywordExpiry},
		finders: []finder{
			// "12/27", the usual written form. A year after it is not part of
			// the date.
			matchOf(`\b[0-9]{1,2}\s*/\s*[0-9]{2,4}\b`, noYear),
			// "December 2027", a month that needs a year to be a date.
			matchOf(`(?i)\b`+monthPattern+`\b(?:\s+of)?`, needsYear),
			// "December twenty seven", a month and a spoken year.
			runOf(3, 6),
		},
	},
	{
		kind: SortCode,
		// "sort code", the six digits of a UK bank branch.
		words:   []keyword{keywordSortCode},
		finders: []finder{runOf(6, 6)},
	},
	{
		kind: AccountNumber,
		// "account number" or "acc no", six to twelve digits. A date after
		// the question is not the answer, as in "account number 12345678,
		// effective 15.08.2026".
		words:   []keyword{keywordAccount},
		finders: []finder{accountNumberFinder},
	},
	{
		kind: Email,
		// "email", "e-mail", "email address". A typed address needs no
		// question, but speech-to-text writes an address as words, and words
		// such as "at" and "dot" also appear in ordinary speech. The words
		// therefore only count as an address after a word that names email.
		words:   []keyword{keywordEmail},
		finders: []finder{spokenEmailFinder},
	},
	{
		kind: DateOfBirth,
		// "date of birth", "DOB", "born on".
		words: []keyword{keywordBirth, keywordDob},
		finders: []finder{
			// "12/03/1985", "12.03.1985", "12-03-1985".
			matchOf(`\b[0-9]{1,2}[/.\-][0-9]{1,2}[/.\-][0-9]{2,4}\b`, noYear),
			// "12th of March 1985", "twelfth of March".
			matchOf(`(?i)`+dayPattern+`\s+(?:of\s+)?`+monthPattern+`\b`, mayHaveYear),
			// "March the twelfth 1985", "March 1985".
			matchOf(`(?i)\b`+monthPattern+`\s+(?:the\s+)?`+dayPattern, mayHaveYear),
			// "March, nineteen eighty five".
			runOf(4, 8),
		},
	},
	// The national identifiers that need a context word, and a passport
	// number. A question names the kind, and the reply in the next turn is
	// the value. Each finder applies the country's check, so a number that
	// fails its check is not taken for an identifier.
	{kind: USSocialSecurity, words: ssnWords, finders: []finder{checkedRunOf(9, 9, usSocialSecurityValid)}},
	{kind: USITIN, words: itinWords, finders: []finder{checkedRunOf(9, 9, usITINValid)}},
	{kind: USEmployerID, words: einWords, finders: []finder{checkedRunOf(9, 9, usEmployerIDValid)}},
	{kind: CanadaSIN, words: sinWords, finders: []finder{checkedRunOf(9, 9, canadaSINValid)}},
	{kind: GermanyTaxID, words: deWords, finders: []finder{checkedRunOf(11, 11, germanyTaxIDValid)}},
	{kind: FranceSocialSecurity, words: frWords, finders: []finder{checkedRunOf(15, 15, franceNIRValid)}},
	{kind: NetherlandsBSN, words: nlWords, finders: []finder{checkedRunOf(9, 9, netherlandsBSNValid)}},
	{kind: PolandPESEL, words: plWords, finders: []finder{checkedRunOf(11, 11, polandPESELValid)}},
	{kind: SwedenPersonalNumber, words: seWords, finders: []finder{checkedRunOf(10, 12, swedenPersonalNumberValid)}},
	{kind: BelgiumNationalNumber, words: beWords, finders: []finder{checkedRunOf(11, 11, belgiumNationalNumberValid)}},
	{kind: AustraliaTFN, words: tfnWords, finders: []finder{checkedRunOf(8, 9, australiaTFNValid)}},
	{kind: AustraliaMedicare, words: medicareWords, finders: []finder{checkedRunOf(10, 11, australiaMedicareValid)}},
	{kind: IndiaAadhaar, words: aadhaarWords, finders: []finder{checkedRunOf(12, 12, indiaAadhaarValid)}},
	{kind: BrazilCPF, words: cpfWords, finders: []finder{checkedRunOf(11, 11, brazilCPFValid)}},
	{kind: Passport, words: passportWords, finders: []finder{passportFinder}},
}

// accountQuestion holds the words that ask for an account number. The phone
// rule reads it too, because a number written straight after the question is
// an account number even when it is too long to be one.
var accountQuestion = wordRegexp(keywordAccount)

// runOf finds the first run with between minimum and maximum digits.
func runOf(minimum, maximum int) finder {
	return func(text string) (answer, bool) {
		for _, each := range runsIn(text) {
			digits := digitsOf(each)
			if len(digits) >= minimum && len(digits) <= maximum {
				return answer{each.start, each.end, digits}, true
			}
		}

		return answer{}, false
	}
}

// accountNumberFinder finds the first run of six to twelve digits that is
// neither a date nor an amount. An account number has no check digit and no
// fixed length, so a date or an amount in the words after the question, such
// as "account number 12345678, effective 15.08.2026" or "account number
// pending, balance 2,500.00", would otherwise be taken for the answer.
func accountNumberFinder(text string) (answer, bool) {
	for _, each := range runsIn(text) {
		digits := digitsOf(each)
		if len(digits) < 6 || len(digits) > 12 {
			continue
		}

		value := text[each.start:each.end]
		if spansDate(value) || spansAmount(value) {
			continue
		}

		return answer{each.start, each.end, digits}, true
	}

	return answer{}, false
}

// checkedRunOf finds the first run of digits with the length range whose
// value passes valid.
func checkedRunOf(minimum, maximum int, valid func(string) bool) finder {
	return func(text string) (answer, bool) {
		for _, each := range runsIn(text) {
			digits := digitsOf(each)
			if len(digits) >= minimum && len(digits) <= maximum && valid(digits) {
				return answer{each.start, each.end, digits}, true
			}
		}

		return answer{}, false
	}
}

// passportFinder finds the first word that has the shape of a passport
// number. A word without a digit is skipped, because the question itself is
// a word.
func passportFinder(text string) (answer, bool) {
	for _, match := range passportRule.pattern.FindAllStringIndex(text, -1) {
		value := compactID(text[match[0]:match[1]])
		if passportNumberValid(value) {
			return answer{match[0], match[1], value}, true
		}
	}

	return answer{}, false
}

// year says whether a match takes the short run right after it, as in
// "March, 1985" or "December twenty seven".
type year int

const (
	noYear year = iota
	mayHaveYear
	needsYear
)

// matchOf finds the first match of a pattern, with a year after it when the
// rule asks for one.
func matchOf(pattern string, rule year) finder {
	compiled := regexp.MustCompile(pattern)

	return func(text string) (answer, bool) {
		match := compiled.FindStringIndex(text)
		if match == nil {
			return answer{}, false
		}

		end := match[1]
		if rule != noYear {
			gap := len(text[end:]) - len(strings.TrimLeft(text[end:], " ,"))

			runs := runsIn(text[end:])
			if len(runs) > 0 && runs[0].start == gap && len(digitsOf(runs[0])) <= 4 {
				end += runs[0].end
			} else if rule == needsYear {
				return answer{}, false
			}
		}

		value := strings.ToLower(text[match[0]:end])
		if digits := digitsIn(value); digits != "" {
			value = digits
		}

		return answer{match[0], end, value}, true
	}
}

// askedFor removes values that are personal data only because of what was
// asked for, such as a three-digit security code. The value can follow the
// question in the same turn, or be the whole reply in the next turn.
func (st *scan) askedFor() {
	for _, asked := range requests {
		for turn := range st.turns {
			if !st.factsOf(turn).anyOf(asked.words) {
				continue
			}

			st.askedInTurn(asked, turn)
		}
	}
}

// askedInTurn answers the questions that one request finds in one turn.
func (st *scan) askedInTurn(asked request, turn int) {
	text := st.masked(turn)
	for _, question := range asked.question.FindAllStringIndex(text, -1) {
		after := question[1]
		region := st.windowAfter(turn, after, requestWindow)
		// A label that this session wrote means the value is already
		// redacted, so the answer is not looked at again. A label the user
		// typed does not count, because the session does not know its value.
		if st.wroteLabelIn(asked.kind, slice(st.turns[turn].text, after, after+requestWindow)) {
			continue
		}

		if found, ok := firstAnswer(region, asked.finders); ok {
			st.claim(turn, after+found.start, after+found.end, asked.kind, found.value)
			continue
		}

		st.answerInNextTurn(asked, turn)
	}
}

// windowAfter returns the text after a question up to size bytes, but never
// in the middle of a run of numbers. A finder that reads part of a run can
// take nine digits of a phone number for a social security number, so the
// window always ends where the run ends.
func (st *scan) windowAfter(turn, from, size int) string {
	end := from + size

	for _, each := range st.runsOf(turn) {
		if each.start < end && end < each.end {
			end = each.end
			break
		}
	}

	return slice(st.masked(turn), from, end)
}

// answersAccount reports whether the number at start is the answer to an
// account question, with no other word between the two. A number written
// straight after the label is an account number, while a phone number later in
// the sentence is not.
func answersAccount(text string, start int) bool {
	before := text[max(0, start-contextWindow):start]

	found := accountQuestion.FindAllStringIndex(before, -1)
	if len(found) == 0 {
		return false
	}

	return !hasLetter(before[found[len(found)-1][1]:])
}

// hasLetter reports whether text holds a letter.
func hasLetter(text string) bool {
	for index := range len(text) {
		if isLetterByte(text[index]) {
			return true
		}
	}

	return false
}

// answerInNextTurn removes the reply to a question asked in the turn before.
func (st *scan) answerInNextTurn(asked request, turn int) {
	if turn+1 >= len(st.turns) {
		return
	}

	next := st.windowAfter(turn+1, 0, answerWindow)
	if st.wroteLabelIn(asked.kind, slice(st.turns[turn+1].text, 0, answerWindow)) {
		return
	}

	found, ok := firstAnswer(next, asked.finders)
	if !ok {
		return
	}

	st.claim(turn+1, found.start, found.end, asked.kind, found.value)
}

// spokenEmailFinder finds the first address written as speech-to-text writes
// it, such as "sam dot taylor at example dot com".
func spokenEmailFinder(text string) (answer, bool) {
	match := spokenEmail.FindStringIndex(text)
	if match == nil {
		return answer{}, false
	}

	value := spokenEmailValue(text[match[0]:match[1]])

	return answer{match[0], match[1], value}, true
}

// firstAnswer returns the answer of the first finder that finds one.
func firstAnswer(text string, finders []finder) (answer, bool) {
	for _, find := range finders {
		if found, ok := find(text); ok {
			return found, true
		}
	}

	return answer{}, false
}

// slice returns text[from:to], clamped to the length of text.
func slice(text string, from, to int) string {
	return text[min(from, len(text)):min(to, len(text))]
}
