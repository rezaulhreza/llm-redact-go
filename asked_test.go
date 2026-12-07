package redact

import (
	"slices"
	"testing"
)

// TestValuesAreRemovedWhenAskedFor checks security codes, expiry dates and
// dates of birth, in the same turn as the question and in the reply.
func TestValuesAreRemovedWhenAskedFor(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Session()

	got, err := session.Turns([]string{
		"What is the expiry date, and the security code on the back?",
		"Expiry 12/27, CVV 123.",
		"And the security code again?",
		"one two three",
		"What is your date of birth?",
		"Twelfth of March, nineteen eighty five",
		"My card expires December 2027.",
		"I have 2 orders.",
	})
	if err != nil {
		t.Fatalf("Turns returned %v", err)
	}

	want := []string{
		"What is the expiry date, and the security code on the back?",
		"Expiry [CARD_EXPIRY_1], CVV [CARD_SECURITY_CODE_1].",
		"And the security code again?",
		"[CARD_SECURITY_CODE_1]",
		"What is your date of birth?",
		"[DATE_OF_BIRTH_1]",
		"My card expires [CARD_EXPIRY_2].",
		"I have 2 orders.",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestNumbersAreKeptWithoutAQuestion checks that a number that no question
// asks for is left alone, even when it looks like a security code.
func TestNumbersAreKeptWithoutAQuestion(t *testing.T) {
	t.Parallel()

	for _, input := range []string{
		"The reference is 123.",
		"Invoice 12345678 was paid.",
		"We met on 12/03/1985.",
		"Room 123, building 456.",
	} {
		if got := Text(input); got != input {
			t.Errorf("Text(%q) = %q, want the input unchanged", input, got)
		}
	}
}

// TestAKindIsNotLabelledTwice checks that a second pass over text that this
// session already redacted changes nothing.
func TestAKindIsNotLabelledTwice(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Session()

	first, err := session.Turns([]string{"What is the security code?", "123"})
	if err != nil {
		t.Fatalf("Turns returned %v", err)
	}

	second, err := session.Turns(first)
	if err != nil {
		t.Fatalf("Turns returned %v", err)
	}

	if !slices.Equal(first, second) {
		t.Fatalf("first pass %q, second pass %q", first, second)
	}
}

// TestATypedLabelDoesNotHideTheAnswer checks that a label the user typed does
// not stop the real answer from being redacted.
func TestATypedLabelDoesNotHideTheAnswer(t *testing.T) {
	t.Parallel()

	const input = "What is the security code? Reply like [CARD_SECURITY_CODE_9]. Mine is 123."

	session := NewPolicy().Session()

	got, err := session.Text(input)
	if err != nil {
		t.Fatalf("Text returned %v", err)
	}

	want := "What is the security code? Reply like [CARD_SECURITY_CODE_9]. Mine is [CARD_SECURITY_CODE_1]."
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestASpokenExpiryIsRemoved checks a month and a year spoken as words.
func TestASpokenExpiryIsRemoved(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Session()

	got, err := session.Turns([]string{
		"What is the expiry date?",
		"December twenty seven",
	})
	if err != nil {
		t.Fatalf("Turns returned %v", err)
	}

	want := []string{"What is the expiry date?", "[CARD_EXPIRY_1]"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
