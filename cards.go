package redact

import (
	"regexp"
	"slices"
	"strings"
)

// cardBrand is the digits a card brand's numbers start with, and the lengths
// the brand issues.
type cardBrand struct {
	prefix  *regexp.Regexp
	lengths []int
}

var cardBrands = []cardBrand{
	{regexp.MustCompile(`^4`), []int{13, 16, 19}},
	{regexp.MustCompile(`^(5[1-5]|2(22[1-9]|2[3-9][0-9]|[3-6][0-9]{2}|7[01][0-9]|720))`), []int{16}},
	{regexp.MustCompile(`^3[47]`), []int{15}},
	{regexp.MustCompile(`^3(0[0-5]|[689])`), []int{14, 15, 16, 17, 18, 19}},
	{regexp.MustCompile(`^35(2[89]|[3-8][0-9])`), []int{16, 17, 18, 19}},
	{regexp.MustCompile(`^(6011|64[4-9]|65|62)`), []int{16, 17, 18, 19}},
	{regexp.MustCompile(`^(5[06-9]|6[0-9])`), []int{13, 14, 15, 16, 17, 18, 19}},
}

// IsCardNumber reports whether digits are a valid card number. They must pass
// the Luhn check and match a card brand's start and length.
func IsCardNumber(digits string) bool {
	if !isASCIIDigits(digits) || !passesLuhn(digits) {
		return false
	}

	for _, brand := range cardBrands {
		if brand.prefix.MatchString(digits) && slices.Contains(brand.lengths, len(digits)) {
			return true
		}
	}

	return false
}

// passesLuhn reports whether digits pass the Luhn check that every card
// number passes.
func passesLuhn(digits string) bool {
	sum, double := 0, false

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

// cardNumberDigits is the shortest and longest card number this package
// looks for.
const (
	cardMinDigits = 13
	cardMaxDigits = 19
)

// fillerTurns is how many short replies ("yes", "go on") can come between the
// pieces of a card number read out over several turns.
const fillerTurns = 2

// link is one run in a chain, with its turn.
type link struct {
	turn int
	run  run
}

// numberedToken is a token with the turn it came from.
type numberedToken struct {
	token
	turn int
}

// turnSpan is the part of one turn that a value covers.
type turnSpan struct {
	start, end int
}

// cardNumbers finds card numbers, including ones read out in pieces over
// several turns, such as "4111 1111", then "yes", then "1111 1111".
func (st *scan) cardNumbers() {
	runs := make([][]run, len(st.turns))

	texts := make([]string, len(st.turns))
	for index := range st.turns {
		if !st.hasNumbers(index) {
			continue
		}

		texts[index] = st.masked(index)
		runs[index] = st.runsOf(index)
	}

	for _, chain := range chains(texts, runs) {
		tokens, spans := chainTokens(chain)

		accept := func(digits string, _ int, _ int) bool { return IsCardNumber(digits) }
		for _, found := range windows(tokens, cardMinDigits, cardMaxDigits, accept) {
			st.claimCard(spans[found.first:found.last+1], found.digits)
		}
	}
}

// chainTokens joins the tokens of a chain, and keeps the turn each token came
// from.
func chainTokens(chain []link) ([]token, []numberedToken) {
	plain := make([]token, 0, len(chain))

	spans := make([]numberedToken, 0, len(chain))
	for _, each := range chain {
		for _, number := range each.run.tokens {
			plain = append(plain, number)
			spans = append(spans, numberedToken{token: number, turn: each.turn})
		}
	}

	return plain, spans
}

// claimCard records one card number, which may cover several turns.
func (st *scan) claimCard(tokens []numberedToken, digits string) {
	action, label := st.plan(CardNumber, digits)
	spans := map[int]turnSpan{}

	var order []int

	for _, each := range tokens {
		span := spans[each.turn]
		if span.end == 0 {
			span.start = each.start
			order = append(order, each.turn)
		}

		span.end = each.end
		spans[each.turn] = span
	}

	for turn, span := range spans {
		st.place(turn, span.start, span.end, CardNumber, action, label)
	}

	if action != Mask {
		return
	}
	// Keep the text exactly as it was written, so Restore puts the dashes,
	// spaces or spoken words back. A number split over turns is joined by a
	// single space.
	parts := make([]string, len(order))
	for index, turn := range order {
		span := spans[turn]
		parts[index] = st.turns[turn].text[span.start:span.end]
	}

	st.remember(label, strings.Join(parts, " "))
}

// chains groups the runs that may be one number read out in pieces. That is a
// run that ends one turn, then a run that starts a later turn, with at most
// fillerTurns short replies between them. Every other run is a chain of its
// own.
func chains(texts []string, runs [][]run) [][]link {
	var (
		all  [][]link
		open []link
	)

	fillers := 0
	closeOpen := func() {
		if open != nil {
			all = append(all, open)
			open = nil
		}
	}

	for turn, text := range texts {
		rest := runs[turn]
		if len(rest) == 0 {
			if open != nil && fillers < fillerTurns && wordCount(text) <= 4 {
				fillers++
				continue
			}

			closeOpen()

			continue
		}

		if open != nil && wordCount(text[:rest[0].start]) <= 3 {
			open = append(open, link{turn, rest[0]})
			first := rest[0]

			rest = rest[1:]
			if len(rest) == 0 && wordCount(text[first.end:]) <= 3 {
				fillers = 0
				continue
			}
		}

		closeOpen()

		for index, each := range rest {
			if index == len(rest)-1 && wordCount(text[each.end:]) <= 3 {
				open = []link{{turn, each}}
				fillers = 0
			} else {
				all = append(all, []link{{turn, each}})
			}
		}
	}

	closeOpen()

	return all
}
