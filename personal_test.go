package redact

import (
	"slices"
	"testing"
)

// TestEmailsAreRemoved checks typed addresses, spoken addresses and shared
// labels.
func TestEmailsAreRemoved(t *testing.T) {
	t.Parallel()

	const input = "email sam.taylor@example.co.uk or sam dot taylor at example dot co dot uk"
	if got, want := mustText(t, input), "email [EMAIL_1] or [EMAIL_1]"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestSpokenEmailsNeedContext checks that words that only look like a spoken
// address are left alone.
func TestSpokenEmailsNeedContext(t *testing.T) {
	t.Parallel()

	for _, input := range []string{
		"My cat sat at home dot com",
		"Put the box at the back dot com",
	} {
		if got := Text(input); got != input {
			t.Errorf("Text(%q) = %q, want the input unchanged", input, got)
		}
	}

	session := NewPolicy().Session()

	got, err := session.Turns([]string{"What is your email address?", "sam dot taylor at example dot com"})
	if err != nil {
		t.Fatalf("Turns returned %v", err)
	}

	want := []string{"What is your email address?", "[EMAIL_1]"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestIBANsAreRemoved checks that the checksum decides where an IBAN ends.
func TestIBANsAreRemoved(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		// A published example IBAN for the United Kingdom.
		"IBAN GB29 NWBK 6016 1331 9268 19 please": "IBAN [IBAN_1] please",
		// A German example IBAN, which is longer than a UK one.
		"DE89 3704 0044 0532 0130 00": "[IBAN_1]",
		// A broken checksum, so the text is left alone.
		"IBAN GB29 NWBK 6016 1331 9268 18 please": "IBAN GB29 NWBK 6016 1331 9268 18 please",
	}
	for input, want := range cases {
		if got := mustText(t, input); got != want {
			t.Errorf("Text(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestPhonesAreRemoved checks UK and international numbers, and that an
// order number is not taken for one.
func TestPhonesAreRemoved(t *testing.T) {
	t.Parallel()

	const input = "07700 900123, +44 7700 900123 or +1 415 555 0100"
	if got, want := mustText(t, input), "[PHONE_1], [PHONE_1] or [PHONE_2]"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	// A dashed number is not a date, so the date rules must leave it alone.
	const dashed = "Call 0207-946-0958."
	if got, want := mustText(t, dashed), "Call [PHONE_1]."; got != want {
		t.Errorf("Text(%q) = %q, want %q", dashed, got, want)
	}

	for _, input := range []string{
		"Reference 20260101.",
		"Serial 99887766554433.",
	} {
		if got := Text(input); got != input {
			t.Errorf("Text(%q) = %q, want the input unchanged", input, got)
		}
	}
}

// TestPhonesAreNotDates checks that a range of dates, which a run of numbers
// joins into one group, is not read as a phone number.
func TestPhonesAreNotDates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
	}{
		{name: "a range with spaces", input: "The cover runs from 01.02.2020 - 03.04.2021."},
		{name: "a range without spaces", input: "The cover runs from 01.02.2020-03.04.2021."},
		{name: "a phase of a plan", input: "Phase 1 (22.07.2026 - 31.07.2026)"},
		{name: "a doubled separator", input: "The range is 2019-04-02--2019-11-30."},
		{name: "a run of years", input: "The years 2020 2021 2022 and 2023 were quiet."},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := Text(test.input); got != test.input {
				t.Errorf("Text(%q) = %q, want the input unchanged", test.input, got)
			}
		})
	}
}

// TestPhonesAreNotCoordinates checks that a latitude and a longitude, which
// are decimal numbers, are not taken for a phone number.
func TestPhonesAreNotCoordinates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
	}{
		{name: "a pair with a comma", input: "Position 44.1234, -89.5678 on the map."},
		{name: "a pair without a minus", input: "Position 44.1234, 20.5678 on the map."},
		{name: "a pair with two spaces", input: "Position 44.1234  -0.5678 on the map."},
		{name: "a single negative longitude", input: "The longitude is -0.1278."},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := Text(test.input); got != test.input {
				t.Errorf("Text(%q) = %q, want the input unchanged", test.input, got)
			}
		})
	}

	// Dots are group separators in a phone number, so a dotted number is
	// still a phone.
	const dotted = "Call 0207.946.0958."
	if got, want := mustText(t, dotted), "Call [PHONE_1]."; got != want {
		t.Errorf("Text(%q) = %q, want %q", dotted, got, want)
	}
}

// TestPhonesNeedAContextWhenBare checks that a run of digits with no phone
// separator needs a phone word, and that a label for another field keeps a
// number that has a separator too.
func TestPhonesNeedAContextWhenBare(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "a bare number with no phone word",
			input: "The reference is 02079460958.",
			want:  "The reference is 02079460958.",
		},
		{
			name:  "a bare number after a record label",
			input: "Medical Record Number: 0013572468",
			want:  "Medical Record Number: 0013572468",
		},
		{
			name:  "a bare number after a phone word",
			input: "Mobile 07700900123",
			want:  "Mobile [PHONE_1]",
		},
		{
			name:  "a separated number after a customer label",
			input: "Customer ID: 07700-900123",
			want:  "Customer ID: 07700-900123",
		},
		{
			name:  "a separated number after a reference label",
			input: "Ref: 07700 900123",
			want:  "Ref: 07700 900123",
		},
		{
			name:  "a separated number after a phone word",
			input: "Call 07700-900123.",
			want:  "Call [PHONE_1].",
		},
		{
			name:  "a customer team rather than a customer label",
			input: "Contact our customer service team at 0492 385 176.",
			want:  "Contact our customer service team at [PHONE_1].",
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

// TestPhonesAreNotAccountNumbers checks that a reference after an account
// question is left to the account rule, and that a phone number later in the
// same sentence is still found.
func TestPhonesAreNotAccountNumbers(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "a longer reference is not a phone",
			input: "Account Number: 006-1357924680",
			want:  "Account Number: 006-1357924680",
		},
		{
			name:  "a phone after the account number is still a phone",
			input: "For the account number 12345678, call 07700 900123.",
			want:  "For the account number [ACCOUNT_NUMBER_1], call [PHONE_1].",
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

// TestPostcodesAreRemoved checks UK postcodes in both forms.
func TestPostcodesAreRemoved(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"Deliver to SW1A 1AA": "Deliver to [POSTCODE_1]",
		"Deliver to sw1a1aa":  "Deliver to [POSTCODE_1]",
		"We ship 1000 items.": "We ship 1000 items.",
		"UK postcode M1 1AE.": "UK postcode [POSTCODE_1].",
	}
	for input, want := range cases {
		if got := mustText(t, input); got != want {
			t.Errorf("Text(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestBankContactAndIdentityDetailsAreRemoved checks every kind that needs no
// question before it.
func TestBankContactAndIdentityDetailsAreRemoved(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"Sort code 12-34-56, account number 12345678": "Sort code [SORT_CODE_1], account number [ACCOUNT_NUMBER_1]",
		"Born on 12th of March 1985 in London":        "Born on [DATE_OF_BIRTH_1] in London",
		"My date of birth is 12/03/1985":              "My date of birth is [DATE_OF_BIRTH_1]",
	}
	for input, want := range cases {
		if got := mustText(t, input); got != want {
			t.Errorf("Text(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestRedactingTwiceChangesNothing checks that clean text stays the same.
// Importers often redact text once to check it, then again to store it.
func TestRedactingTwiceChangesNothing(t *testing.T) {
	t.Parallel()

	turns := []string{
		"Card 4111 1111 1111 1111, expiry 12/27, CVV 123, email sam@example.com.",
		"What is the security code?",
		"one two three",
		"Call me on 07700 900123.",
	}
	session := NewPolicy().Session()

	once, err := session.Turns(turns)
	if err != nil {
		t.Fatalf("Turns returned %v", err)
	}

	twice, err := session.Turns(once)
	if err != nil {
		t.Fatalf("Turns returned %v", err)
	}

	if !slices.Equal(once, twice) {
		t.Fatalf("once %q, twice %q", once, twice)
	}
}
