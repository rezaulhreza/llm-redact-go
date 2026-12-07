package redact

import (
	"slices"
	"testing"
)

// TestEmailsAreRemoved checks typed addresses, spoken addresses and shared
// labels.
func TestEmailsAreRemoved(t *testing.T) {
	t.Parallel()

	const input = "sam.taylor@example.co.uk or sam dot taylor at example dot co dot uk"
	if got, want := mustText(t, input), "[EMAIL_1] or [EMAIL_1]"; got != want {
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

	for _, input := range []string{
		"Reference 20260101.",
		"Serial 99887766554433.",
	} {
		if got := Text(input); got != input {
			t.Errorf("Text(%q) = %q, want the input unchanged", input, got)
		}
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

// TestNationalInsuranceNumbersAreRemoved checks the allowed prefixes, and
// that the prefixes HMRC never issues are left alone.
func TestNationalInsuranceNumbersAreRemoved(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"NI number AB 12 34 56 C":                       "NI number [NI_NUMBER_1]",
		"NI number BG 12 34 56 C is never issued":       "NI number BG 12 34 56 C is never issued",
		"NI number QQ 12 34 56 C is not a valid prefix": "NI number QQ 12 34 56 C is not a valid prefix",
		"NI number ab123456c in lower case":             "NI number [NI_NUMBER_1] in lower case",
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
