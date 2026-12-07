package redact

import (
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
	lower      string
}

// isWordCharacter reports whether a character belongs inside a word.
func isWordCharacter(character rune) bool {
	return unicode.IsLetter(character) || unicode.IsDigit(character) || character == '_'
}

// wordsIn returns every word in text, in order.
func wordsIn(text string) []word {
	var words []word

	start := -1

	for offset, character := range text {
		inside := isWordCharacter(character)
		switch {
		case inside && start < 0:
			start = offset
		case !inside && start >= 0:
			words = append(words, word{start: start, end: offset, lower: strings.ToLower(text[start:offset])})
			start = -1
		}
	}

	if start >= 0 {
		words = append(words, word{start: start, end: len(text), lower: strings.ToLower(text[start:])})
	}

	return words
}

// isNumberWord reports whether a word can be part of a run.
func isNumberWord(lower string) bool {
	if isASCIIDigits(lower) {
		return true
	}

	_, unit := unitWords[lower]
	_, teen := teenWords[lower]
	_, tens := tensWords[lower]
	_, repeat := repeatWords[lower]

	return unit || teen || tens || repeat
}

// isASCIIDigits reports whether text is one or more of the digits 0 to 9.
func isASCIIDigits(text string) bool {
	if text == "" {
		return false
	}

	for index := range len(text) {
		if text[index] < '0' || text[index] > '9' {
			return false
		}
	}

	return true
}

// joinsRun reports whether the text between two number words keeps them in one
// run.
func joinsRun(gap string) bool {
	for _, character := range gap {
		if !unicode.IsSpace(character) && !strings.ContainsRune(".,-()", character) {
			return false
		}
	}

	return true
}

// runsIn returns every run of numbers in text, in order.
func runsIn(text string) []run {
	var (
		runs    []run
		current []word
	)

	finish := func() {
		if tokens := tokensOf(current); len(tokens) > 0 {
			start := current[0].start
			runs = append(runs, run{
				start:  start,
				end:    current[len(current)-1].end,
				plus:   start > 0 && text[start-1] == '+',
				tokens: tokens,
			})
		}

		current = nil
	}

	for _, each := range wordsIn(text) {
		if !isNumberWord(each.lower) {
			finish()
			continue
		}

		if len(current) > 0 && !joinsRun(text[current[len(current)-1].end:each.start]) {
			finish()
		}

		current = append(current, each)
	}

	finish()

	return runs
}

// tokensOf turns the words of one run into number tokens.
func tokensOf(words []word) []token {
	var tokens []token

	repeat, repeatStart := 0, 0

	for index := 0; index < len(words); index++ {
		current := words[index]
		if times, ok := repeatWords[current.lower]; ok {
			repeat, repeatStart = times, current.start
			continue
		}

		start, end := current.start, current.end

		var digits string

		switch {
		case isASCIIDigits(current.lower):
			digits = current.lower
		case unitWords[current.lower] != "":
			digits = unitWords[current.lower]
		case teenWords[current.lower] != "":
			digits = teenWords[current.lower]
		default:
			digits = tensWords[current.lower] + "0"
			// "twenty seven" is 27, not 2, 0 and 7.
			if index+1 < len(words) {
				if unit := unitWords[words[index+1].lower]; unit != "" && unit != "0" {
					digits = tensWords[current.lower] + unit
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
// accept is given the digits and the index of the first token.
func windows(tokens []token, minimum, maximum int, accept func(digits string, first int) bool) []window {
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
			if accept(candidate.digits, first) {
				found = append(found, candidate)
				first = candidate.last

				break
			}
		}
	}

	return found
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
