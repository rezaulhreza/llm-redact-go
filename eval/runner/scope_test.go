package main

import (
	"testing"

	redact "github.com/rezaulhreza/llm-redact-go"
)

func TestLuhnValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "a known valid card", value: "4242 4242 4242 4242", want: true},
		{name: "a known invalid card", value: "4242 4242 4242 4241", want: false},
		{name: "the classic Luhn example", value: "79927398713", want: true},
		{name: "too short", value: "1234", want: false},
		{name: "letters are ignored", value: "4242-4242-4242-4242", want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := luhnValid(test.value); got != test.want {
				t.Errorf("luhnValid(%q) = %t, want %t", test.value, got, test.want)
			}
		})
	}
}

func TestIBANValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "the GB example", value: "GB82 WEST 1234 5698 7654 32", want: true},
		{name: "the same IBAN compact", value: "GB82WEST12345698765432", want: true},
		{name: "a broken check digit", value: "GB82WEST12345698765433", want: false},
		{name: "not an IBAN", value: "not an iban", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := ibanValid(test.value); got != test.want {
				t.Errorf("ibanValid(%q) = %t, want %t", test.value, got, test.want)
			}
		})
	}
}

func TestUSSSNValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "a possible SSN", value: "123-45-6789", want: true},
		{name: "a possible SSN without separators", value: "123456789", want: true},
		{name: "area 000", value: "000-12-3456", want: false},
		{name: "area 666", value: "666-12-3456", want: false},
		{name: "area 900", value: "900-12-3456", want: false},
		{name: "group 00", value: "123-00-3456", want: false},
		{name: "serial 0000", value: "123-45-0000", want: false},
		{name: "too short", value: "12345678", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := usSSNValid(test.value); got != test.want {
				t.Errorf("usSSNValid(%q) = %t, want %t", test.value, got, test.want)
			}
		})
	}
}

func TestUKPostcodeValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "a London postcode", value: "SW1A 1AA", want: true},
		{name: "a Manchester postcode", value: "M1 1AE", want: true},
		{name: "a Birmingham postcode", value: "B33 8TH", want: true},
		{name: "a Croydon postcode", value: "CR2 6XH", want: true},
		{name: "a GIR postcode", value: "GIR 0AA", want: true},
		{name: "a US ZIP code", value: "90210", want: false},
		{name: "a Canadian postcode", value: "K1A 0B1", want: false},
		{name: "a ZIP plus four", value: "12345-6789", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := ukPostcodeValid(test.value); got != test.want {
				t.Errorf("ukPostcodeValid(%q) = %t, want %t", test.value, got, test.want)
			}
		})
	}
}

func TestPhoneInScope(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "a UK number with a country code", value: "+44 7700 900123", want: true},
		{name: "a NANP number with a country code", value: "+1 (415) 555-0132", want: true},
		{name: "a NANP number in brackets", value: "(415) 555-0132", want: true},
		{name: "a NANP number with dashes", value: "415-555-0132", want: true},
		{name: "a NANP number with dots", value: "415.555.0132", want: true},
		{name: "a UK mobile with a space", value: "07700 900123", want: true},
		{name: "a UK landline with a space", value: "020 7946 0958", want: true},
		{name: "a bare UK mobile", value: "07700900123", want: false},
		{name: "a bare NANP number", value: "4155550132", want: false},
		{name: "a bare UK landline", value: "02079460958", want: false},
		{name: "too long", value: "1234567890123456", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := phoneInScope(test.value); got != test.want {
				t.Errorf("phoneInScope(%q) = %t, want %t", test.value, got, test.want)
			}
		})
	}
}

func TestPassportValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "a nine character passport", value: "RY0940565", want: true},
		{name: "six characters", value: "AB1234", want: true},
		{name: "with a space", value: "AB 1234", want: true},
		{name: "with a dash", value: "AB-1234", want: true},
		{name: "letters only", value: "ABCDEF", want: false},
		{name: "too long", value: "ABC1234567", want: false},
		{name: "a symbol", value: "AB/1234", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := passportValid(test.value); got != test.want {
				t.Errorf("passportValid(%q) = %t, want %t", test.value, got, test.want)
			}
		})
	}
}

func TestOutOfScope(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		kind  redact.Kind
		value string
		want  string
	}{
		{name: "a valid card", kind: redact.CardNumber, value: "4242 4242 4242 4242"},
		{name: "an invalid card", kind: redact.CardNumber, value: "4242 4242 4242 4241", want: "card_number fails Luhn"},
		{name: "a UK postcode", kind: redact.Postcode, value: "SW1A 1AA"},
		{name: "a US ZIP", kind: redact.Postcode, value: "90210", want: "postcode not UK"},
		{name: "a formatted phone", kind: redact.Phone, value: "(415) 555-0132"},
		{name: "a bare phone", kind: redact.Phone, value: "4155550132", want: "phone bare digit run"},
		{name: "a valid SSN", kind: redact.USSocialSecurity, value: "123-45-6789"},
		{name: "an invalid SSN", kind: redact.USSocialSecurity, value: "000-12-3456", want: "us_ssn invalid SSA range"},
		{name: "a valid passport", kind: redact.Passport, value: "RY0940565"},
		{name: "a word", kind: redact.Passport, value: "PASSPORT", want: "passport wrong shape"},
		{name: "a kind with no rule", kind: redact.Email, value: "sam@example.com"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := outOfScope(test.kind, test.value); got != test.want {
				t.Errorf("outOfScope(%s, %q) = %q, want %q", test.kind, test.value, got, test.want)
			}
		})
	}
}

func TestSplitSkipsExcludedGold(t *testing.T) {
	t.Parallel()

	score := &scorer{
		mapped:  map[redact.Kind]bool{redact.Email: true},
		extras:  map[redact.Kind]bool{},
		related: map[redact.Kind]bool{},
	}
	found := []span{
		{start: 0, end: 5, kind: redact.Email},
		{start: 20, end: 25, kind: redact.Email},
		{start: 40, end: 45, kind: redact.Phone},
	}
	excluded := []span{{start: 0, end: 5, kind: redact.Email}}

	scored, unscored := score.split(found, excluded)

	if len(scored) != 1 {
		t.Fatalf("got %d scored findings, want 1", len(scored))
	}

	if unscored[redact.Email] != 1 {
		t.Errorf("got %d unscored email findings, want 1", unscored[redact.Email])
	}

	if unscored[redact.Phone] != 1 {
		t.Errorf("got %d unscored phone findings, want 1", unscored[redact.Phone])
	}
}
