package redact

import (
	"slices"
	"testing"
)

// TestRunsIn checks how spoken and typed numbers are grouped into runs.
func TestRunsIn(t *testing.T) {
	t.Parallel()

	cases := []struct {
		input  string
		digits []string
	}{
		{input: "four one one one", digits: []string{"4111"}},
		{input: "double seven", digits: []string{"77"}},
		{input: "triple four", digits: []string{"444"}},
		{input: "twenty seven", digits: []string{"27"}},
		{input: "twenty", digits: []string{"20"}},
		{input: "one, two and three", digits: []string{"12", "3"}},
		{input: "01/02/2026", digits: []string{"01", "02", "2026"}},
		{input: "10:30", digits: []string{"10", "30"}},
		{input: "1.5", digits: []string{"15"}},
		{input: "12. 34", digits: []string{"12", "34"}},
		{input: "12.\n34", digits: []string{"12", "34"}},
		{input: "12\n34", digits: []string{"12", "34"}},
		{input: "123番地", digits: []string{"123"}},
		{input: "番地123", digits: []string{"123"}},
		{input: "AB123", digits: []string(nil)},
		{input: "[CARD_NUMBER_1]", digits: []string(nil)},
		{input: "nothing here", digits: []string(nil)},
	}
	for _, test := range cases {
		var got []string
		for _, each := range runsIn(test.input) {
			got = append(got, digitsOf(each))
		}

		if len(got) == 0 {
			got = nil
		}

		if !slices.Equal(got, test.digits) {
			t.Errorf("runsIn(%q) gives %v, want %v", test.input, got, test.digits)
		}
	}
}

// TestWindowsPrefersTheLongestGroup checks that a group of tokens is taken
// whole when the longest form is accepted.
func TestWindowsPrefersTheLongestGroup(t *testing.T) {
	t.Parallel()

	const digits = "1 2 3 4"

	tokens := tokensOf(digits, wordsIn(digits))

	found := windows(tokens, 2, 4, func(string, int, int) bool { return true })
	if len(found) != 1 {
		t.Fatalf("got %d windows, want 1", len(found))
	}

	if found[0].digits != "1234" {
		t.Errorf("window holds %q, want 1234", found[0].digits)
	}
}

// TestWordsInCountsLettersAndDigits checks that an underscore keeps a label
// in one word, so the number in it is never read as a phone or card.
func TestWordsInCountsLettersAndDigits(t *testing.T) {
	t.Parallel()

	const input = "send [EMAIL_1] to AB123"

	words := wordsIn(input)
	if len(words) != 4 {
		t.Fatalf("got %d words, want 4", len(words))
	}

	if got := input[words[1].start:words[1].end]; got != "EMAIL_1" {
		t.Errorf("second word is %q, want EMAIL_1", got)
	}
}

// TestWordCount checks the count used to judge short replies between the
// pieces of a card number.
func TestWordCount(t *testing.T) {
	t.Parallel()

	cases := map[string]int{
		"":                        0,
		"Yes, go on.":             3,
		"one two three four five": 5,
		"4111 1111":               2,
	}
	for input, want := range cases {
		if got := wordCount(input); got != want {
			t.Errorf("wordCount(%q) = %d, want %d", input, got, want)
		}
	}
}
