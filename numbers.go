package redact

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file finds runs of numbers in text, typed as digits or spoken as words
// ("four one one one", "double seven", "twenty seven"), so that a number read
// out on a call is found the same way as one typed in a chat.
//
// The number words a run can hold.
var (
	unitWords = map[string]string{
		"zero": "0", "oh": "0", "o": "0", "one": "1", "two": "2", "three": "3", "four": "4",
		"five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
	}
	teenWords = map[string]string{
		"ten": "10", "eleven": "11", "twelve": "12", "thirteen": "13", "fourteen": "14",
		"fifteen": "15", "sixteen": "16", "seventeen": "17", "eighteen": "18", "nineteen": "19",
	}
	tensWords = map[string]string{
		"twenty": "2", "thirty": "3", "forty": "4", "fifty": "5",
		"sixty": "6", "seventy": "7", "eighty": "8", "ninety": "9",
	}
	repeatWords = map[string]int{"double": 2, "triple": 3}
)

// token is one number in a run, with its place in the text as byte offsets.
// "double four" is one token with the digits "44".
type token struct {
	start, end int
	digits     string
}

// run is a group of number tokens joined only by spaces, dots, commas, dashes
// or brackets. Slashes and colons end a run, so dates and times are not joined
// to the numbers around them. plus is true when a "+" comes right before the
// run, as in a phone number.
type run struct {
	start, end int
	plus       bool
	tokens     []token
}

// word is a group of letters, digits and underscores. A word is never split,
// so "AB123", and the "1" inside a "[CARD_NUMBER_1]" label, are not numbers.
type word struct {
	start, end int
}

// maxKeywordWord is the length of the longest number word, "seventeen". A
// longer word cannot be one, so its case is never folded.
const maxKeywordWord = 9

// folded copies a word into buf with ASCII letters folded to lower case. It
// returns nil for a word that is too long to be a keyword. The result is only
// valid until the next call with the same buffer, which keeps the scan free of
// allocations.
func folded(text string, each word, buf *[maxKeywordWord]byte) []byte {
	length := each.end - each.start
	if length > maxKeywordWord {
		return nil
	}

	for index := range length {
		character := text[each.start+index]
		if character >= 'A' && character <= 'Z' {
			character += 'a' - 'A'
		}

		buf[index] = character
	}

	return buf[:length]
}

// wordCharacters marks the bytes that belong inside a word. Bytes from 128 up
// are part of a multi-byte character, which counts as a word character. A
// table keeps the scan of a large text to one array read per byte.
var wordCharacters = func() [256]bool {
	var table [256]bool

	for character := range 128 {
		switch {
		case character >= '0' && character <= '9',
			character >= 'a' && character <= 'z',
			character >= 'A' && character <= 'Z',
			character == '_':
			table[character] = true
		}
	}

	for character := 128; character < 256; character++ {
		table[character] = true
	}

	return table
}()

// isWordCharacter reports whether a byte belongs inside a word.
func isWordCharacter(character byte) bool {
	return wordCharacters[character]
}

// wordContinues reports whether the byte at index continues the word before
// it. An ASCII digit and a byte from another script never share a word, so a
// digit run that touches a CJK character ends at that character, and the
// letters around the run stay whole. The caller passes an index whose byte and
// whose previous byte are both word characters, and only calls this for a
// digit or a byte from another script, so the common letter costs one compare.
func wordContinues(text string, index int) bool {
	previous, current := text[index-1], text[index]

	if current >= '0' && current <= '9' {
		return previous < 128
	}

	if previous >= '0' && previous <= '9' {
		return current < 128
	}

	return true
}

// splitsWord reports whether the byte at index starts a new word inside what
// would otherwise be one word. Only a digit next to a byte from another script
// does, which keeps the check away from the usual letter.
func splitsWord(text string, index int) bool {
	current := text[index]
	if current < 128 && (current < '0' || current > '9') {
		return false
	}

	return !wordContinues(text, index)
}

// wordsIn returns every word in text, in order.
func wordsIn(text string) []word {
	words := make([]word, 0, len(text)/6)
	start := -1

	for offset := range len(text) {
		if !isWordCharacter(text[offset]) {
			if start >= 0 {
				words = append(words, word{start: start, end: offset})
				start = -1
			}

			continue
		}

		if start < 0 {
			start = offset

			continue
		}

		if splitsWord(text, offset) {
			words = append(words, word{start: start, end: offset})
			start = offset
		}
	}

	if start >= 0 {
		words = append(words, word{start: start, end: len(text)})
	}

	return words
}

// mixedWords returns the words of text that hold both a letter and a digit,
// which is the shape of a passport number, a fiscal code and the first word of
// a postcode. Only those words are kept, so no list of every word is built.
func mixedWords(text string) []word {
	var mixed []word

	start := -1

	endWord := func(end int) {
		if start >= 0 && hasLetterAndDigit(text[start:end]) {
			mixed = append(mixed, word{start: start, end: end})
		}

		start = -1
	}

	for offset := range len(text) {
		if !isWordCharacter(text[offset]) {
			endWord(offset)

			continue
		}

		if start < 0 {
			start = offset

			continue
		}

		if splitsWord(text, offset) {
			endWord(offset)
			start = offset
		}
	}

	endWord(len(text))

	return mixed
}

// isNumberWord reports whether a word can be part of a run. A word of digits
// is one whatever its length. A spoken word is folded first, and only a word
// no longer than the longest number word is folded at all.
func isNumberWord(text string, each word, buf *[maxKeywordWord]byte) bool {
	first := text[each.start]
	if !couldStartNumberWord(first) {
		return false
	}

	if isASCIIDigits(text[each.start:each.end]) {
		return true
	}

	key := folded(text, each, buf)
	if len(key) == 0 {
		return false
	}

	_, unit := unitWords[string(key)]
	_, teen := teenWords[string(key)]
	_, tens := tensWords[string(key)]
	_, repeat := repeatWords[string(key)]

	return unit || teen || tens || repeat
}

// couldStartNumberWord reports whether a byte can start a number word or a
// number. Most words fail this test, which keeps the map lookups away from
// ordinary prose.
func couldStartNumberWord(character byte) bool {
	if character >= '0' && character <= '9' {
		return true
	}

	switch character {
	case 'z', 'Z', 'o', 'O', 't', 'T', 'f', 'F', 's', 'S', 'e', 'E', 'n', 'N', 'd', 'D', 'r', 'R':
		return true
	}

	return false
}

// isASCIIDigits reports whether text is one or more of the digits 0 to 9.
func isASCIIDigits(text string) bool {
	return isDigitsBytes([]byte(text))
}

// isDigitsBytes reports whether bytes holds one or more digits and nothing
// else.
func isDigitsBytes(bytes []byte) bool {
	if len(bytes) == 0 {
		return false
	}

	for _, character := range bytes {
		if character < '0' || character > '9' {
			return false
		}
	}

	return true
}

// joinsRun reports whether the text between two number words keeps them in one
// run. A line break ends the run, and so does a full stop with a space after
// it. The number after either is a new number, such as the "2" of a numbered
// list, and joining the two would redact text that is not the value.
func joinsRun(gap string) bool {
	var previous rune

	for _, character := range gap {
		if character == '\n' || character == '\r' || character == '\v' || character == '\f' {
			return false
		}

		if previous == '.' && unicode.IsSpace(character) {
			return false
		}

		if !unicode.IsSpace(character) && !strings.ContainsRune(".,-()", character) {
			return false
		}

		previous = character
	}

	return true
}

// runsIn returns every run of numbers in text, in order. The text is read
// once and no word list is built, because a megabyte of prose holds about two
// hundred thousand words and a slice of them costs more than the scan.
func runsIn(text string) []run {
	var (
		runs    []run
		current []word
		buf     [maxKeywordWord]byte
		start   = -1
	)

	finish := func(end int) {
		if len(current) > 0 {
			if tokens := tokensOf(text, current); len(tokens) > 0 {
				first := current[0].start
				runs = append(runs, run{
					start:  first,
					end:    current[len(current)-1].end,
					plus:   first > 0 && text[first-1] == '+',
					tokens: tokens,
				})
			}
		}

		current = nil
	}

	endWord := func(end int) {
		each := word{start: start, end: end}
		start = -1

		if !isNumberWord(text, each, &buf) {
			finish(end)

			return
		}

		if len(current) > 0 && !joinsRun(text[current[len(current)-1].end:each.start]) {
			finish(each.start)
		}

		current = append(current, each)
	}

	for offset := range len(text) {
		if !isWordCharacter(text[offset]) {
			if start >= 0 {
				endWord(offset)
			}

			continue
		}

		if start < 0 {
			start = offset

			continue
		}

		if splitsWord(text, offset) {
			endWord(offset)
			start = offset
		}
	}

	if start >= 0 {
		endWord(len(text))
	}

	finish(len(text))

	return runs
}

// tokensOf turns the words of one run into number tokens.
func tokensOf(text string, words []word) []token {
	var (
		tokens      []token
		keyBuf      [maxKeywordWord]byte
		nextKeyBuf  [maxKeywordWord]byte
		repeat      int
		repeatStart int
	)

	for index := 0; index < len(words); index++ {
		current := words[index]
		raw := text[current.start:current.end]
		key := folded(text, current, &keyBuf)

		if times, ok := repeatWords[string(key)]; ok {
			repeat, repeatStart = times, current.start
			continue
		}

		start, end := current.start, current.end

		var digits string

		switch {
		case isASCIIDigits(raw):
			digits = raw
		case unitWords[string(key)] != "":
			digits = unitWords[string(key)]
		case teenWords[string(key)] != "":
			digits = teenWords[string(key)]
		default:
			digits = tensWords[string(key)] + "0"
			// "twenty seven" is 27, not 2, 0 and 7.
			if index+1 < len(words) {
				next := folded(text, words[index+1], &nextKeyBuf)
				if unit := unitWords[string(next)]; unit != "" && unit != "0" {
					digits = tensWords[string(key)] + unit
					end = words[index+1].end
					index++
				}
			}
		}

		if repeat > 0 {
			if len(digits) == 1 {
				digits = strings.Repeat(digits, repeat)
			}

			start, repeat = repeatStart, 0
		}

		tokens = append(tokens, token{start: start, end: end, digits: digits})
	}

	return tokens
}

// digitsIn returns all the digits in text, spoken numbers included.
func digitsIn(text string) string {
	var builder strings.Builder

	for _, each := range runsIn(text) {
		builder.WriteString(digitsOf(each))
	}

	return builder.String()
}

// digitsOf joins the digits of one run.
func digitsOf(each run) string {
	var builder strings.Builder

	for _, number := range each.tokens {
		builder.WriteString(number.digits)
	}

	return builder.String()
}

// window is a group of neighbouring tokens. It holds the first and last token,
// and their digits joined.
type window struct {
	first, last int
	digits      string
}

// windows finds groups of neighbouring tokens whose digits pass accept,
// without overlaps. From each starting token it prefers the longest group.
// accept is given the digits and the indexes of the first and last tokens, so
// it can read the text of the group to reject a group that is not one number.
func windows(tokens []token, minimum, maximum int, accept func(digits string, first, last int) bool) []window {
	var found []window

	for first := 0; first < len(tokens); first++ {
		var candidates []window

		digits := ""

		for last := first; last < len(tokens) && len(digits)+len(tokens[last].digits) <= maximum; last++ {
			digits += tokens[last].digits
			if len(digits) >= minimum {
				candidates = append(candidates, window{first: first, last: last, digits: digits})
			}
		}

		for _, candidate := range slices.Backward(candidates) {
			if accept(candidate.digits, candidate.first, candidate.last) {
				found = append(found, candidate)
				first = candidate.last

				break
			}
		}
	}

	return found
}

// dateInRun matches a date written with dots or dashes. A run joins on those
// bytes, so a date, and a range of dates, come out as one run whose digits can
// look like a phone number or an account number.
//
// The year must be four digits and in the 1900s or the 2000s, and the whole
// date must stand alone, because a phone number holds the same shapes. For
// example, "2-10-13" is the middle of 62-10-134-6842, and 09.529.6123 is part
// of a phone number written with dots.
var dateInRun = regexp.MustCompile(
	`\b(?:(?:19|20)[0-9]{2}[-.](?:0[1-9]|1[0-2])[-.](?:0[1-9]|[12][0-9]|3[01])` +
		`|(?:0?[1-9]|[12][0-9]|3[01])[-.](?:0?[1-9]|1[0-2])[-.](?:19|20)[0-9]{2})\b`,
)

// spansDate reports whether value holds a date. The date needs a dot or a
// dash, so the byte test keeps the expression away from the usual phone
// number.
func spansDate(value string) bool {
	if !strings.ContainsAny(value, ".-") {
		return false
	}

	return dateInRun.MatchString(value)
}

// isDateRange reports whether value is written as a range, with a dash that
// has a space on both sides, or two separators in a row. A phone number is
// never written that way, and a range of dates always is.
func isDateRange(value string) bool {
	return strings.Contains(value, " - ") || strings.Contains(value, "--")
}

// spansCoordinate reports whether value holds a latitude and a longitude, or
// a signed decimal. Both are decimal numbers, and a phone number is written
// with dots as group separators, so a phone has no signed part and its whole
// parts are longer than three digits.
func spansCoordinate(value string) bool {
	for point := range len(value) {
		if value[point] != '.' {
			continue
		}

		start, end, ok := decimalPoint(value, point)
		if !ok {
			continue
		}

		if start > 0 && value[start-1] == '-' {
			return true
		}

		if startsSecondDecimal(value, end) {
			return true
		}
	}

	return false
}

// decimalPoint returns the bounds of the decimal number whose point is at
// index. A coordinate has a whole part of one to three digits and a fraction
// of two to seven, which a phone number never has.
func decimalPoint(value string, point int) (start, end int, ok bool) {
	start = point
	for start > 0 && isDigitByte(value[start-1]) {
		start--
	}

	end = point + 1
	for end < len(value) && isDigitByte(value[end]) {
		end++
	}

	whole, fraction := point-start, end-point-1
	if whole < 1 || whole > 3 || fraction < 2 || fraction > 7 {
		return 0, 0, false
	}

	return start, end, true
}

// startsSecondDecimal reports whether the text after end, past a comma or
// spaces and an optional minus sign, is another decimal. Two decimals in that
// form are a latitude and a longitude.
func startsSecondDecimal(value string, end int) bool {
	next := end
	for next < len(value) && (value[next] == ' ' || value[next] == '\t' || value[next] == ',') {
		next++
	}

	if next == end {
		return false
	}

	if next < len(value) && value[next] == '-' {
		next++
	}

	return startsDecimal(value, next)
}

// startsDecimal reports whether text[from:] starts with a decimal number whose
// whole part is one to three digits and whose fraction is two to seven.
func startsDecimal(text string, from int) bool {
	digits := 0

	for from < len(text) && isDigitByte(text[from]) {
		from++
		digits++
	}

	if digits < 1 || digits > 3 || from >= len(text) || text[from] != '.' {
		return false
	}

	from++
	digits = 0

	// The fraction must have two to seven digits.
	for from < len(text) && isDigitByte(text[from]) {
		from++
		digits++
	}

	return digits >= 2 && digits <= 7
}

// isDigitByte reports whether a byte is one of the digits 0 to 9.
func isDigitByte(character byte) bool {
	return character >= '0' && character <= '9'
}

// amountInRun matches a number written as an amount of money: a group of three
// digits after a comma, or a full stop and two digits at the end. An account
// number is written with neither, and an amount placed near an account label
// is easily taken for one.
var amountInRun = regexp.MustCompile(`,[0-9]{3}|[.,][0-9]{2}$`)

// spansAmount reports whether value is written as an amount of money.
func spansAmount(value string) bool {
	if !strings.ContainsAny(value, ",.") {
		return false
	}

	return amountInRun.MatchString(value)
}

// wordCount returns how many words text holds.
func wordCount(text string) int {
	count, inside := 0, false

	for len(text) > 0 {
		character, size := utf8.DecodeRuneInString(text)
		text = text[size:]

		letterOrDigit := unicode.IsLetter(character) || unicode.IsDigit(character)
		if letterOrDigit && !inside {
			count++
		}

		inside = letterOrDigit
	}

	return count
}
