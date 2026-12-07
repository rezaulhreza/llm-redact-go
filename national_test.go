package redact

import "testing"

// TestUSSocialSecurityValid checks the area, group and serial rules that the
// SSA publishes.
func TestUSSocialSecurityValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"123456789":   true,
		"123-45-6789": true,
		"000123456":   false,
		"666123456":   false,
		"900123456":   false,
		"123001234":   false,
		"123450000":   false,
		"12345678":    false,
	}
	for digits, want := range cases {
		if got := usSocialSecurityValid(digitsOnly(digits)); got != want {
			t.Errorf("usSocialSecurityValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestUSITINValid checks the area and group range of an ITIN.
func TestUSITINValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"912701234": true,
		"912881234": true,
		"912651234": false,
		"912891234": false,
		"812701234": false,
	}
	for digits, want := range cases {
		if got := usITINValid(digits); got != want {
			t.Errorf("usITINValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestCanadaSINValid checks the Luhn rule on the CRA's published example.
func TestCanadaSINValid(t *testing.T) {
	t.Parallel()

	if !canadaSINValid("046454286") {
		t.Error("the published example SIN did not pass")
	}

	for _, digits := range []string{"046454287", "04645428", ""} {
		if canadaSINValid(digits) {
			t.Errorf("canadaSINValid(%q) passed", digits)
		}
	}
}

// TestUSEmployerIDValid checks the prefix rules, which are the only rules an
// EIN has.
func TestUSEmployerIDValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"123456789": true,
		"001234567": false,
		"071234567": false,
		"891234567": false,
	}
	for digits, want := range cases {
		if got := usEmployerIDValid(digits); got != want {
			t.Errorf("usEmployerIDValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestNationalIdentifiersAreRemoved checks each identifier in text, with and
// without the context word it needs.
func TestNationalIdentifiersAreRemoved(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"My SSN is 123-45-6789.":                  "My SSN is [US_SSN_1].",
		"SSN 123 45 6789":                         "SSN [US_SSN_1]",
		"My social security number is 123456789.": "My social security number is [US_SSN_1].",
		"Reference 123456789 was paid.":           "Reference 123456789 was paid.",
		"An ITIN of 912-70-1234":                  "An ITIN of [US_ITIN_1]",
		"EIN 12-3456789 on file":                  "EIN [US_EIN_1] on file",
		"Reference 12-3456789 on file":            "Reference 12-3456789 on file",
		"SIN 046 454 286":                         "SIN [CA_SIN_1]",
		"SIN 046 454 287":                         "SIN 046 454 287",
		"Reference 046454286 was paid.":           "Reference 046454286 was paid.",
	}
	for input, want := range cases {
		if got := mustText(t, input); got != want {
			t.Errorf("Text(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestInvalidCheckDigitsAreLeftAlone checks that a wrong check digit keeps a
// value in the text, even with a context word.
func TestInvalidCheckDigitsAreLeftAlone(t *testing.T) {
	t.Parallel()

	for _, input := range []string{
		"My SSN is 000-12-3456.",
		"My SSN is 666-12-3456.",
		"My social security number is 900-12-3456.",
		"SSN 123-00-6789",
		"SSN 123-45-0000",
		"An ITIN of 912-65-1234",
		"SIN 046 454 287",
	} {
		if got := Text(input); got != input {
			t.Errorf("Text(%q) = %q, want the input unchanged", input, got)
		}
	}
}

// TestTheSameNationalIDKeepsItsLabel checks that the dashed and plain forms
// of one number share a label.
func TestTheSameNationalIDKeepsItsLabel(t *testing.T) {
	t.Parallel()

	const input = "SSN 123-45-6789 and again 123456789."
	if got, want := mustText(t, input), "SSN [US_SSN_1] and again [US_SSN_1]."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
