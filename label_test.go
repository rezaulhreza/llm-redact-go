package redact

import (
	"regexp"
	"strings"
	"testing"
)

// TestLabelPatternMatchesEveryCorpusLabel checks every label that a corpus
// case writes. The case output must hold the label, and the pattern must match
// it whole. Ordinary brackets in the corpus inputs are covered by
// TestLabelPatternRejectsOtherBrackets.
func TestLabelPatternMatchesEveryCorpusLabel(t *testing.T) {
	t.Parallel()

	pattern := regexp.MustCompile(LabelPattern())
	checked := 0

	for _, test := range loadCorpus(t) {
		if test.Blocked {
			continue
		}

		single := len(decodeInputValue(test.Input)) == 1

		output := strings.Join(decodeOutput(t, test.Output, single), "\n")
		for _, finding := range test.Findings {
			if finding.Label == "" {
				continue
			}

			checked++

			if !strings.Contains(output, finding.Label) {
				t.Errorf("case %q does not hold the label %q in its output", test.Name, finding.Label)
			}

			if match := pattern.FindString(finding.Label); match != finding.Label {
				t.Errorf("case %q has the label %q, and the pattern matched %q", test.Name, finding.Label, match)
			}
		}
	}

	if checked < 10 {
		t.Fatalf("checked only %d labels", checked)
	}
}

// TestLabelPatternRejectsOtherBrackets checks that the pattern does not match
// text that only looks like a label.
func TestLabelPatternRejectsOtherBrackets(t *testing.T) {
	t.Parallel()

	pattern := regexp.MustCompile(LabelPattern())
	for _, input := range []string{
		"[]",
		"[123]",
		"[FOO_1]",
		"[EMAIL_1",
		"EMAIL_1]",
		"[EMAIL_]",
		"[EMAIL_ONE]",
		"[EMAIL_1x]",
		"[email_1]",
		"array[0]",
		"Use arr[0] and [NOT_A_LABEL].",
	} {
		if match := pattern.FindString(input); match != "" {
			t.Errorf("the pattern matched %q in %q", match, input)
		}
	}
}

// TestLabelPatternCoversEveryKind checks that a label of every kind matches,
// including the last one in the list.
func TestLabelPatternCoversEveryKind(t *testing.T) {
	t.Parallel()

	pattern := regexp.MustCompile(LabelPattern())

	for _, kind := range Kinds() {
		label := kind.label(7)
		if match := pattern.FindString(label); match != label {
			t.Errorf("the pattern did not match %q", label)
		}
	}
}

// TestLabelPatternGroups checks that a caller can read the kind and the
// number from a match, which is what a count by kind needs.
func TestLabelPatternGroups(t *testing.T) {
	t.Parallel()

	pattern := regexp.MustCompile(LabelPattern())

	tests := []struct {
		label, kind, number string
	}{
		{"[EMAIL_1]", "EMAIL", "1"},
		{"[CARD_NUMBER_12]", "CARD_NUMBER", "12"},
		{"[PASSPORT_MRZ_3]", "PASSPORT_MRZ", "3"},
		{"[UK_NI_NUMBER_2]", "UK_NI_NUMBER", "2"},
	}

	for _, test := range tests {
		match := pattern.FindStringSubmatch(test.label)
		if len(match) != 3 || match[1] != test.kind || match[2] != test.number {
			t.Errorf("FindStringSubmatch(%q) = %q, want kind %q and number %q", test.label, match, test.kind, test.number)
		}
	}
}
