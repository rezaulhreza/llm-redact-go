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
	kind     Kind
	question *regexp.Regexp
	finders  []finder
	// gates are the words that must appear before the question is worth
	// looking for. They are the same words as the question, shortened to the
	// prefix that sets them apart.
	gates []keyword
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
		kind:  CardSecurityCode,
		gates: []keyword{keywordSecurityCode, keywordCVV},
		// "security code", "CVV", "CVC", "three-digit code", "digits on the
		// back".
		question: regexp.MustCompile(`(?i)\b(?:security\s+code|cvv2?|cvc2?|cv2|card\s+verification|(?:three|3|four|4)[\s-]digit\s+code|digits\s+on\s+the\s+back)\b`),
		// The code is three or four digits, and it is not worth guessing which
		// run after the question is meant beyond the first one of that length.
		finders: []finder{runOf(3, 4)},
	},
	{
		kind:  CardExpiry,
		gates: []keyword{keywordExpiry},
		// "expiry", "expiration", "card expires", "valid until".
		question: regexp.MustCompile(`(?i)\b(?:expiry|expiration|card\s+expires|valid\s+(?:until|thru|through))\b`),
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
		kind:  SortCode,
		gates: []keyword{keywordSortCode},
		// "sort code", the six digits of a UK bank branch.
		question: regexp.MustCompile(`(?i)\bsort[\s-]?code\b`),
		finders:  []finder{runOf(6, 6)},
	},
	{
		kind:  AccountNumber,
		gates: []keyword{keywordAccount},
		// "account number" or "acc no", six to twelve digits.
		question: regexp.MustCompile(`(?i)\b(?:account\s+(?:number|no)|acc\s+no)\b`),
		finders:  []finder{runOf(6, 12)},
	},
	{
		kind:  Email,
		gates: []keyword{keywordEmail},
		// "email", "e-mail", "email address". A typed address needs no
		// question, but speech-to-text writes an address as words, and words
		// such as "at" and "dot" also appear in ordinary speech. The words
		// therefore only count as an address after a word that names email.
		question: regexp.MustCompile(`(?i)\b(?:e-?mail|email\s+address)\b`),
		finders:  []finder{spokenEmailFinder},
	},
	{
		kind:  DateOfBirth,
		gates: []keyword{keywordBirth, keywordDob},
		// "date of birth", "DOB", "born on".
		question: regexp.MustCompile(`(?i)\b(?:date\s+of\s+birth|d\.?o\.?b|born\s+on)\b`),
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
	{kind: USSocialSecurity, gates: []keyword{keywordSSN, keywordSocial, keywordTaxpayer}, question: usSocialSecurityContext, finders: []finder{checkedRunOf(9, 9, usSocialSecurityValid)}},
	{kind: USITIN, gates: []keyword{keywordITIN, keywordTaxpayer}, question: usITINContext, finders: []finder{checkedRunOf(9, 9, usITINValid)}},
	{kind: USEmployerID, gates: []keyword{keywordEIN, keywordEmployer, keywordFederal}, question: usEmployerIDContext, finders: []finder{checkedRunOf(9, 9, usEmployerIDValid)}},
	{kind: CanadaSIN, gates: []keyword{keywordSIN, keywordSocial, keywordAssurance}, question: canadaSINContext, finders: []finder{checkedRunOf(9, 9, canadaSINValid)}},
	{kind: GermanyTaxID, gates: []keyword{keywordSteuer, keywordIdentifikation, keywordTaxID}, question: germanyTaxIDContext, finders: []finder{checkedRunOf(11, 11, germanyTaxIDValid)}},
	{kind: FranceSocialSecurity, gates: []keyword{keywordNIR, keywordSecurite, keywordAssurance, keywordVitale}, question: franceNIRContext, finders: []finder{checkedRunOf(15, 15, franceNIRValid)}},
	{kind: NetherlandsBSN, gates: []keyword{keywordBSN, keywordBurgerservice, keywordSofi}, question: netherlandsBSNContext, finders: []finder{checkedRunOf(9, 9, netherlandsBSNValid)}},
	{kind: PolandPESEL, gates: []keyword{keywordPESEL}, question: polandPESELContext, finders: []finder{checkedRunOf(11, 11, polandPESELValid)}},
	{kind: SwedenPersonalNumber, gates: []keyword{keywordPersonnummer, keywordSamordning}, question: swedenPersonalNumberContext, finders: []finder{checkedRunOf(10, 12, swedenPersonalNumberValid)}},
	{kind: BelgiumNationalNumber, gates: []keyword{keywordRijks, keywordRegistre, keywordNationalNumber}, question: belgiumNationalNumberContext, finders: []finder{checkedRunOf(11, 11, belgiumNationalNumberValid)}},
	{kind: AustraliaTFN, gates: []keyword{keywordTFN, keywordTaxFile}, question: australiaTFNContext, finders: []finder{checkedRunOf(8, 9, australiaTFNValid)}},
	{kind: AustraliaMedicare, gates: []keyword{keywordMedicare}, question: australiaMedicareContext, finders: []finder{checkedRunOf(10, 11, australiaMedicareValid)}},
	{kind: IndiaAadhaar, gates: []keyword{keywordAadhaar, keywordAadhar, keywordUIDAI}, question: indiaAadhaarContext, finders: []finder{checkedRunOf(12, 12, indiaAadhaarValid)}},
	{kind: BrazilCPF, gates: []keyword{keywordCPF}, question: brazilCPFContext, finders: []finder{checkedRunOf(11, 11, brazilCPFValid)}},
	{kind: Passport, gates: []keyword{keywordPassport, keywordReisepass, keywordPasseport, keywordPasaporte, keywordPassaporto, keywordPaspoort, keywordPaszport}, question: passportContext, finders: []finder{passportFinder}},
}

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
			if !st.factsOf(turn).anyOf(asked.gates) {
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
		region := slice(text, after, after+requestWindow)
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

// answerInNextTurn removes the reply to a question asked in the turn before.
func (st *scan) answerInNextTurn(asked request, turn int) {
	if turn+1 >= len(st.turns) {
		return
	}

	next := slice(st.masked(turn+1), 0, answerWindow)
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
