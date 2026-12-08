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

// TestAccountNumbersAreNotDates checks that a date in the words after an
// account question is not taken for the account number.
func TestAccountNumbersAreNotDates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "a date after the answer",
			input: "Account number 12345678, effective 15.08.2026.",
			want:  "Account number [ACCOUNT_NUMBER_1], effective 15.08.2026.",
		},
		{
			name:  "a date and no account number",
			input: "Account number ACC00TEST1234, effective 2026-08-15.",
			want:  "Account number ACC00TEST1234, effective 2026-08-15.",
		},
		{
			name:  "an amount is not the account number",
			input: "Account number pending, balance 2,500.00.",
			want:  "Account number pending, balance 2,500.00.",
		},
		{
			name:  "an amount is not the account number with a currency sign",
			input: "Account number pending, fee $5000.00.",
			want:  "Account number pending, fee $5000.00.",
		},
		{
			name:  "the account number and an amount",
			input: "Account number 12345678, balance 2,500.00.",
			want:  "Account number [ACCOUNT_NUMBER_1], balance 2,500.00.",
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := mustText(t, test.input); got != test.want {
				t.Errorf("Text(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}

	t.Run("a date in the reply", func(t *testing.T) {
		t.Parallel()

		got, err := NewPolicy().Session().Turns([]string{"What is the account number?", "15.08.2026"})
		if err != nil {
			t.Fatalf("Turns returned %v", err)
		}

		want := []string{"What is the account number?", "15.08.2026"}
		if !slices.Equal(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	})
}

// TestAccountNumbersStopAtTheNextField checks that the answer to an account
// question does not run on into the next field of a form.
func TestAccountNumbersStopAtTheNextField(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "a new line and a customer label",
			input: "Account Number: WB-42\nCustomer ID: 86420975",
			want:  "Account Number: WB-42\nCustomer ID: 86420975",
		},
		{
			name:  "a routing label on the same line",
			input: "Account Number: WB-42 Routing Number: 986420975",
			want:  "Account Number: WB-42 Routing Number: 986420975",
		},
		{
			name:  "a table row",
			input: "| Account Number | WB-42 | Customer ID | 86420975 |",
			want:  "| Account Number | WB-42 | Customer ID | 86420975 |",
		},
		{
			name:  "an account number and nothing else",
			input: "My account number is 12345678",
			want:  "My account number is [ACCOUNT_NUMBER_1]",
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := mustText(t, test.input); got != test.want {
				t.Errorf("Text(%q) = %q, want %q", test.input, got, test.want)
			}
		})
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
