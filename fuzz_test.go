package redact

import (
	"testing"
	"unicode/utf8"
)

// FuzzSessionText checks that any text is redacted without a panic, that the
// output is valid text, and that Restore puts the input back when the session
// made one label for each value.
func FuzzSessionText(fuzz *testing.F) {
	fuzz.Add("4111 1111 1111 1111")
	fuzz.Add("Mail sam@example.com and call 07700 900123.")
	fuzz.Add("[CARD_NUMBER_1] 12/27")
	fuzz.Add("ünïcödé 4111")
	fuzz.Add("four one one one, double seven")

	fuzz.Fuzz(func(test *testing.T, input string) {
		if !utf8.ValidString(input) {
			return
		}

		session := NewPolicy().Session()

		masked, err := session.Text(input)
		if err != nil {
			test.Fatalf("Text(%q) returned %v", input, err)
		}

		if !utf8.ValidString(masked) {
			test.Fatalf("Text(%q) returned invalid text %q", input, masked)
		}

		restored := session.Restore(masked)
		if restored == input {
			return
		}
		// Two spellings of one value share a label, so the second spelling
		// comes back as the first. That is the design, not a fault.
		if hasRepeatedSpelling(session.Findings(), input) {
			return
		}

		test.Fatalf("Restore(Text(%q)) = %q", input, restored)
	})
}

// hasRepeatedSpelling reports whether one label covers two different spans of
// the input.
func hasRepeatedSpelling(findings []Finding, input string) bool {
	spellings := map[string]string{}

	for _, finding := range findings {
		if finding.Label == "" || finding.End > len(input) || finding.Start > finding.End {
			continue
		}

		literal := input[finding.Start:finding.End]
		if seen, ok := spellings[finding.Label]; ok && seen != literal {
			return true
		}

		spellings[finding.Label] = literal
	}

	return false
}
