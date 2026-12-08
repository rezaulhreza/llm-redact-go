package redact

import (
	"fmt"
	"strings"
	"testing"
)

// TestNationalInsuranceNumbersAreRemoved checks the allowed prefixes, and
// that the prefixes HMRC never issues are left alone.
func TestNationalInsuranceNumbersAreRemoved(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"NI number AB 12 34 56 C":                       "NI number [UK_NI_NUMBER_1]",
		"NI number BG 12 34 56 C is never issued":       "NI number BG 12 34 56 C is never issued",
		"NI number QQ 12 34 56 C is not a valid prefix": "NI number QQ 12 34 56 C is not a valid prefix",
		"NI number ab123456c in lower case":             "NI number [UK_NI_NUMBER_1] in lower case",
	}
	for input, want := range cases {
		if got := mustText(t, input); got != want {
			t.Errorf("Text(%q) = %q, want %q", input, got, want)
		}
	}
}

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

// TestAnIdentifierIsNotCutFromALongerRun checks that nine digits of a longer
// number are never taken for a social security number. The answer window ends
// at a fixed number of bytes, so a phone number that starts near the end is
// cut at a different point as the padding grows. No cut may leave nine digits
// that pass the social security check.
func TestAnIdentifierIsNotCutFromALongerRun(t *testing.T) {
	t.Parallel()

	for pad := range 24 {
		t.Run(fmt.Sprintf("padding %d", pad), func(t *testing.T) {
			t.Parallel()

			// The filler words only move the phone number across the end of
			// the window.
			input := "SSN on file" + strings.Repeat(" here", pad) + " and a phone to call 0207 946 0958."
			want := strings.Replace(input, "0207 946 0958", "[PHONE_1]", 1)

			if got := mustText(t, input); got != want {
				t.Errorf("Text(%q) = %q, want %q", input, got, want)
			}
		})
	}

	const input = "My SSN is 078-05-1120 and my phone is 0207 946 0958."

	want := "My SSN is [US_SSN_1] and my phone is [PHONE_1]."
	if got := mustText(t, input); got != want {
		t.Errorf("Text(%q) = %q, want %q", input, got, want)
	}
}

// TestASocialSecurityNumberKeepsToItsOwnLabel checks that a value under a
// label for another identifier is not taken for a social security number.
func TestASocialSecurityNumberKeepsToItsOwnLabel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "a tax id",
			input: "My tax ID is 246-80-1357.",
			want:  "My tax ID is 246-80-1357.",
		},
		{
			name:  "a national id",
			input: "National ID: 357-91-2468",
			want:  "National ID: 357-91-2468",
		},
		{
			name:  "a medical record number",
			input: "Medical Record Number: 456-78-9012",
			want:  "Medical Record Number: 456-78-9012",
		},
		{
			name:  "a passport number",
			input: "Passport number 567-89-0123",
			want:  "Passport number 567-89-0123",
		},
		{
			name:  "an ssn label",
			input: "My SSN is 246-80-1357.",
			want:  "My SSN is [US_SSN_1].",
		},
		{
			name:  "a social security label",
			input: "Social Security Number: 357-91-2468",
			want:  "Social Security Number: [US_SSN_1]",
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

// TestGermanyTaxIDValid checks the ISO 7064 MOD 11,10 check digit of a
// Steueridentifikationsnummer.
func TestGermanyTaxIDValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"65929970489": true,
		"65929970488": false,
		"05929970489": false,
		"6592997048":  false,
	}
	for digits, want := range cases {
		if got := germanyTaxIDValid(digits); got != want {
			t.Errorf("germanyTaxIDValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestFranceNIRValid checks the modulo 97 key and the month field of a French
// social security number.
func TestFranceNIRValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"185127512345688": true,
		"185127512345689": false,
		"185517512345646": false, // month 51 is not a real month
		"1851275123456":   false,
	}
	for digits, want := range cases {
		if got := franceNIRValid(digits); got != want {
			t.Errorf("franceNIRValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestSpainDNIValid checks the letter of a DNI and a NIE.
func TestSpainDNIValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"12345678Z": true,
		"12345678A": false,
		"X1234567L": true,
		"X1234567A": false,
		"1234567L":  false,
	}
	for value, want := range cases {
		if got := spainDNIValid(value); got != want {
			t.Errorf("spainDNIValid(%q) = %t, want %t", value, got, want)
		}
	}
}

// TestItalyFiscalCodeValid checks the check letter of a codice fiscale on a
// published example.
func TestItalyFiscalCodeValid(t *testing.T) {
	t.Parallel()

	if !italyFiscalCodeValid("RSSMRA85T10A562S") {
		t.Error("the published example fiscal code did not pass")
	}

	for _, code := range []string{
		"RSSMRA85T10A562A",
		"RSSMRA85T10A562",
		"RSSMRA85T10A5621",
	} {
		if italyFiscalCodeValid(code) {
			t.Errorf("italyFiscalCodeValid(%q) passed", code)
		}
	}
}

// TestNetherlandsBSNValid checks the eleven test.
func TestNetherlandsBSNValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"111222333": true,
		"123456782": true,
		"111222334": false,
		"000000000": false,
	}
	for digits, want := range cases {
		if got := netherlandsBSNValid(digits); got != want {
			t.Errorf("netherlandsBSNValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestPolandPESELValid checks the check digit and the date field of a PESEL.
func TestPolandPESELValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"44051401359": true,
		"44051401358": false,
		"44131401352": false, // month 13 is not real
	}
	for digits, want := range cases {
		if got := polandPESELValid(digits); got != want {
			t.Errorf("polandPESELValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestSwedenPersonalNumberValid checks the Luhn check and the date field of a
// personnummer.
func TestSwedenPersonalNumberValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"8112289874":   true,
		"198112289874": true,
		"8112289875":   false,
		"8113289874":   false, // month 13 is not real
	}
	for digits, want := range cases {
		if got := swedenPersonalNumberValid(digits); got != want {
			t.Errorf("swedenPersonalNumberValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestBelgiumNationalNumberValid checks the modulo 97 check number.
func TestBelgiumNationalNumberValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"85073003369": true,
		"85073003328": false,
		"8507300336":  false,
	}
	for digits, want := range cases {
		if got := belgiumNationalNumberValid(digits); got != want {
			t.Errorf("belgiumNationalNumberValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestEuropeanIdentifiersAreRemoved checks each identifier in text, with and
// without the context word it needs.
func TestEuropeanIdentifiersAreRemoved(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"Steuer-ID 65929970489":               "Steuer-ID [DE_TAX_ID_1]",
		"Steuer-ID 65929970488":               "Steuer-ID 65929970488",
		"Reference 65929970489":               "Reference 65929970489",
		"NIR 1 85 12 75 123 456 88":           "NIR [FR_NIR_1]",
		"NIR 1 85 12 75 123 456 89":           "NIR 1 85 12 75 123 456 89",
		"Reference 185127512345688":           "Reference 185127512345688",
		"DNI 12345678Z":                       "DNI [ES_DNI_1]",
		"DNI 12345678A":                       "DNI 12345678A",
		"NIE X1234567L":                       "NIE [ES_DNI_1]",
		"Codice fiscale RSSMRA85T10A562S":     "Codice fiscale [IT_FISCAL_CODE_1]",
		"Codice fiscale RSSMRA85T10A562A":     "Codice fiscale RSSMRA85T10A562A",
		"BSN 111222333":                       "BSN [NL_BSN_1]",
		"BSN 111222334":                       "BSN 111222334",
		"Reference 111222333":                 "Reference 111222333",
		"PESEL 44051401359":                   "PESEL [PL_PESEL_1]",
		"PESEL 44051401358":                   "PESEL 44051401358",
		"Reference 44051401359":               "Reference 44051401359",
		"Personnummer 811228-9874":            "Personnummer [SE_PERSONNUMMER_1]",
		"Personnummer 811228-9875":            "Personnummer 811228-9875",
		"Rijksregisternummer 85.07.30-033.69": "Rijksregisternummer [BE_NATIONAL_NUMBER_1]",
		"Rijksregisternummer 85.07.30-033.28": "Rijksregisternummer 85.07.30-033.28",
	}
	for input, want := range cases {
		if got := mustText(t, input); got != want {
			t.Errorf("Text(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestAustraliaTFNValid checks the weighted check of a tax file number, in
// both lengths.
func TestAustraliaTFNValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"123456782": true,
		"12345678":  false,
		"123456783": false,
	}
	for digits, want := range cases {
		if got := australiaTFNValid(digits); got != want {
			t.Errorf("australiaTFNValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestAustraliaMedicareValid checks the check digit of a Medicare number.
func TestAustraliaMedicareValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"2123456701": true,
		"2123456721": false,
		"1123456701": false, // a first digit outside the issued range
	}
	for digits, want := range cases {
		if got := australiaMedicareValid(digits); got != want {
			t.Errorf("australiaMedicareValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestAustraliaABNValid checks the modulus 89 check on the ATO's own
// published number.
func TestAustraliaABNValid(t *testing.T) {
	t.Parallel()

	if !australiaABNValid("51824753556") {
		t.Error("the published example ABN did not pass")
	}

	if australiaABNValid("51824753557") {
		t.Error("a broken ABN passed")
	}
}

// TestIndiaAadhaarValid checks the Verhoeff check digit.
func TestIndiaAadhaarValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"234567890124": true,
		"234567890120": false,
		"134567890124": false, // Aadhaar numbers do not start with 1
	}
	for digits, want := range cases {
		if got := indiaAadhaarValid(digits); got != want {
			t.Errorf("indiaAadhaarValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestIndiaPANValid checks the shape of a PAN.
func TestIndiaPANValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"ABCDE1234F": true,
		"ABCD1234F":  false,
		"ABCDE12345": false,
	}
	for value, want := range cases {
		if got := indiaPANValid(value); got != want {
			t.Errorf("indiaPANValid(%q) = %t, want %t", value, got, want)
		}
	}
}

// TestBrazilCPFValid checks the two check digits.
func TestBrazilCPFValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"11144477735": true,
		"11144477736": false,
		"00000000000": false,
	}
	for digits, want := range cases {
		if got := brazilCPFValid(digits); got != want {
			t.Errorf("brazilCPFValid(%q) = %t, want %t", digits, got, want)
		}
	}
}

// TestSouthernIdentifiersAreRemoved checks each identifier in text, with and
// without the context word it needs.
func TestSouthernIdentifiersAreRemoved(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"TFN 123 456 782":        "TFN [AU_TFN_1]",
		"TFN 123 456 783":        "TFN 123 456 783",
		"Reference 123456782":    "Reference 123456782",
		"Medicare 2123 45670 1":  "Medicare [AU_MEDICARE_1]",
		"Medicare 2123 45672 1":  "Medicare 2123 45672 1",
		"Reference 2123456701":   "Reference 2123456701",
		"ABN 51 824 753 556":     "ABN [AU_ABN_1]",
		"ABN 51 824 753 557":     "ABN 51 824 753 557",
		"Aadhaar 2345 6789 0124": "Aadhaar [IN_AADHAAR_1]",
		"Aadhaar 2345 6789 0120": "Aadhaar 2345 6789 0120",
		"Reference 234567890124": "Reference 234567890124",
		"PAN ABCDE1234F":         "PAN [IN_PAN_1]",
		"PAN ABCD1234F":          "PAN ABCD1234F",
		"CPF 111.444.777-35":     "CPF [BR_CPF_1]",
		"CPF 111.444.777-36":     "CPF 111.444.777-36",
		"Reference 11144477735":  "Reference 11144477735",
	}
	for input, want := range cases {
		if got := mustText(t, input); got != want {
			t.Errorf("Text(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestContainsNationalIdentifier checks the last check before text leaves the
// process for a kind that needs a context word.
func TestContainsNationalIdentifier(t *testing.T) {
	t.Parallel()

	if !Contains("My SSN is 123-45-6789.", USSocialSecurity) {
		t.Error("a social security number was not found")
	}

	if Contains("Reference 123456789.", USSocialSecurity) {
		t.Error("a bare reference was taken for a social security number")
	}

	if !Contains("Steuer-ID 65929970489", GermanyTaxID) {
		t.Error("a German tax id was not found")
	}

	if Contains("Steuer-ID 65929970489", USSocialSecurity) {
		t.Error("a German tax id was taken for a social security number")
	}
}
