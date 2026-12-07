package redact

import (
	"crypto/rand"
	"math/big"
	"slices"
	"strings"
	"testing"
)

// TestIsCardNumber checks the Luhn check, the brand prefixes and the lengths.
func TestIsCardNumber(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"4111111111111111": true,  // Visa, 16 digits
		"378282246310005":  true,  // American Express, 15 digits
		"5555555555554444": true,  // Mastercard, 16 digits
		"6011111111111117": true,  // Discover, 16 digits
		"4111111111111112": false, // a broken Luhn check
		"1234567812345670": false, // a Luhn number, but no brand starts like this
		"4111":             false, // too short
		"":                 false, // empty
	}
	for digits, want := range cases {
		if got := IsCardNumber(digits); got != want {
			t.Errorf("IsCardNumber(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestCardNumbersAreRemovedHoweverTheyAreWritten checks typed, spaced,
// dashed and spoken card numbers.
func TestCardNumbersAreRemovedHoweverTheyAreWritten(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"My card is 4111 1111 1111 1111.": "My card is [CARD_NUMBER_1].",
		"Card 5555-5555-5555-4444 please": "Card [CARD_NUMBER_1] please",
		"378282246310005":                 "[CARD_NUMBER_1]",
		"four one one one, one one one one, one one one one, one one one one":       "[CARD_NUMBER_1]",
		"four double one one, one one one one, one one one one, one one one one":    "[CARD_NUMBER_1]",
		"it is four one one one one one one one one one one one one one one one ok": "it is [CARD_NUMBER_1] ok",
	}
	for input, want := range cases {
		if got := mustText(t, input); got != want {
			t.Errorf("Text(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestTheSameValueKeepsItsLabel checks that a repeated value gets the same
// label and a new value gets the next number.
func TestTheSameValueKeepsItsLabel(t *testing.T) {
	t.Parallel()

	got := mustText(t, "4111111111111111, then 4111 1111 1111 1111, then 5555555555554444")
	if want := "[CARD_NUMBER_1], then [CARD_NUMBER_1], then [CARD_NUMBER_2]"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestACardNumberReadOutOverSeveralTurnsIsRemoved checks a number given in two
// pieces with a short reply between them.
func TestACardNumberReadOutOverSeveralTurnsIsRemoved(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Session()

	got, err := session.Turns([]string{
		"Can I take the long number on the card?",
		"4111 1111",
		"Yes, go on.",
		"1111 1111",
		"Thank you.",
	})
	if err != nil {
		t.Fatalf("Turns returned %v", err)
	}

	want := []string{
		"Can I take the long number on the card?",
		"[CARD_NUMBER_1]",
		"Yes, go on.",
		"[CARD_NUMBER_1]",
		"Thank you.",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestACardNumberIsNotJoinedAcrossALongReply checks that two card numbers in
// separate turns with a long reply between them keep their own labels.
func TestACardNumberIsNotJoinedAcrossALongReply(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Session()
	turns := []string{
		"4111 1111",
		"Thank you, that is the first card and here is a much longer reply with an order 1234 5678 9012 3456 in it",
		"1111 1111",
	}

	got, err := session.Turns(turns)
	if err != nil {
		t.Fatalf("Turns returned %v", err)
	}

	if !slices.Equal(got, turns) {
		t.Fatalf("got %q, want the fragments left alone", got)
	}
}

// TestOrdinaryNumbersAreLeftAlone checks that order numbers, tracking codes,
// money, dates, times and small numbers in speech are not changed.
func TestOrdinaryNumbersAreLeftAlone(t *testing.T) {
	t.Parallel()

	for _, input := range []string{
		"Order 1234 5678 9012 3456 has shipped.",
		"Tracking 1Z999AA10123456784",
		"We refunded 1,234.56 on 3 March, callback 01/02/2026 at 10:30.",
		"I have 2 orders, one at desk 4, back at 3 tomorrow, Mr O'Brien.",
		"Part AB12345678901234567 is in stock.",
	} {
		if got := Text(input); got != input {
			t.Errorf("Text(%q) = %q, want the input unchanged", input, got)
		}
	}
}

// TestContainsCardNumber checks the last check before text leaves the
// process.
func TestContainsCardNumber(t *testing.T) {
	t.Parallel()

	if !Contains("3. Customer: 4111 1111 1111 1111", CardNumber) {
		t.Error("a card number was not found")
	}

	if Contains("3. Customer: order 1234 5678 9012 3456, [CARD_NUMBER_1]", CardNumber) {
		t.Error("an order number or a label was taken for a card number")
	}

	if Contains("nothing to see") {
		t.Error("Contains with no kinds found something")
	}
}

// TestFewRandomNumbersLookLikeCards measures how often a random 16-digit
// number passes as a card. The Luhn check alone lets one in ten through.
// With the brand check, about one in twenty-five does. That is the price of
// never letting a real card through.
func TestFewRandomNumbersLookLikeCards(t *testing.T) {
	t.Parallel()

	const tries = 20000

	passed := 0

	for range tries {
		var builder strings.Builder

		for range 16 {
			digit, err := rand.Int(rand.Reader, big.NewInt(10))
			if err != nil {
				t.Fatal(err)
			}

			builder.WriteString(digit.String())
		}

		if IsCardNumber(builder.String()) {
			passed++
		}
	}

	if share := float64(passed) / tries; share > 0.06 {
		t.Fatalf("%.3f of random numbers passed as cards", share)
	}
}

// mustText redacts text with a new session and fails the test on an error.
func mustText(t *testing.T, input string) string {
	t.Helper()

	got, err := NewPolicy().Session().Text(input)
	if err != nil {
		t.Fatalf("Text(%q) returned %v", input, err)
	}

	return got
}
