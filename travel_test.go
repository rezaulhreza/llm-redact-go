package redact

import (
	"slices"
	"strings"
	"testing"
)

// specimenMRZ is the example machine-readable zone from ICAO 9303 part 6. It
// belongs to a made-up person, not to a real passport.
const specimenMRZ = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\n" +
	"L898902C36UTO7408122F1204159ZE184226B<<<<<10"

// TestPassportNumberValid checks the shape of a passport number.
func TestPassportNumberValid(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"AB1234567":  true,
		"123456789":  true,
		"C01X00T47":  true,
		"PASSPORT":   false,
		"AB123":      false,
		"AB12345678": false,
	}
	for value, want := range cases {
		if got := passportNumberValid(value); got != want {
			t.Errorf("passportNumberValid(%q) = %t, want %t", value, got, want)
		}
	}
}

// TestPassportNumbersAreRemoved checks that a number is only redacted near a
// word that names a passport, in any of the covered languages.
func TestPassportNumbersAreRemoved(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"My passport number is AB1234567.": "My passport number is [PASSPORT_1].",
		"Reisepass C01X00T47":              "Reisepass [PASSPORT_1]",
		"Passeport francais 12AB34567":     "Passeport francais [PASSPORT_1]",
		"Pasaporte 86420975":               "Pasaporte [PASSPORT_1]",
		"Reference AB1234567":              "Reference AB1234567",
		"Passport application received.":   "Passport application received.",
	}
	for input, want := range cases {
		if got := mustText(t, input); got != want {
			t.Errorf("Text(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestPassportMRZValid checks that the specimen zone passes and that one
// changed check digit is enough to reject it.
func TestPassportMRZValid(t *testing.T) {
	t.Parallel()

	if !passportMRZValid(specimenMRZ) {
		t.Fatal("the specimen zone did not pass")
	}

	cases := map[string]string{
		"document number check digit": strings.Replace(specimenMRZ, "L898902C36", "L898902C37", 1),
		"birth date check digit":      strings.Replace(specimenMRZ, "7408122F", "7408123F", 1),
		"expiry date check digit":     strings.Replace(specimenMRZ, "1204159Z", "1204158Z", 1),
		"composite check digit":       strings.Replace(specimenMRZ, "<<<<<10", "<<<<<11", 1),
		"a line that is too short":    specimenMRZ[:86],
	}
	for name, block := range cases {
		if passportMRZValid(block) {
			t.Errorf("the zone with a broken %s passed", name)
		}
	}
}

// TestPassportMRZIsRemoved checks that the two lines are replaced by one
// label.
func TestPassportMRZIsRemoved(t *testing.T) {
	t.Parallel()

	got := mustText(t, "Scan of the page.\n"+specimenMRZ)
	if want := "Scan of the page.\n[PASSPORT_MRZ_1]"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestBrokenPassportMRZIsLeftAlone checks that a zone with a bad check digit
// stays in the text.
func TestBrokenPassportMRZIsLeftAlone(t *testing.T) {
	t.Parallel()

	broken := strings.Replace(specimenMRZ, "L898902C36", "L898902C37", 1)
	if got := Text(broken); got != broken {
		t.Errorf("got %q, want the input unchanged", got)
	}
}

// TestPassportMRZKeepsItsLabel checks that the same zone keeps one label when
// it appears twice.
func TestPassportMRZKeepsItsLabel(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Session()

	got, err := session.Turns([]string{specimenMRZ, "and again\n" + specimenMRZ})
	if err != nil {
		t.Fatalf("Turns returned %v", err)
	}

	if !slices.Equal(got, []string{"[PASSPORT_MRZ_1]", "and again\n[PASSPORT_MRZ_1]"}) {
		t.Errorf("got %q", got)
	}
}

// TestPassportMRZWithCRLF checks a zone copied from a Windows document, where
// every line ends with a carriage return and a newline.
func TestPassportMRZWithCRLF(t *testing.T) {
	t.Parallel()

	block := "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\r\n" +
		"L898902C36UTO7408122F1204159ZE184226B<<<<<10\r\n"
	if got, want := mustText(t, block), "[PASSPORT_MRZ_1]\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
