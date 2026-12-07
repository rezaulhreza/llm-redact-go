package redact

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
)

// corpusCase is one entry of testdata/cases.json. Input and Output hold a
// string for a single piece of text, or an array of strings for a
// conversation with several turns.
type corpusCase struct {
	Name     string            `json:"name"`
	Input    json.RawMessage   `json:"input"`
	Policy   map[string]string `json:"policy"`
	Output   json.RawMessage   `json:"output"`
	Findings []corpusFinding   `json:"findings"`
	Blocked  bool              `json:"blocked"`
}

// corpusFinding is the part of a Finding that the corpus records. The value
// itself is never written to the file.
type corpusFinding struct {
	Kind  string `json:"kind"`
	Label string `json:"label"`
}

// TestCorpus runs every case in testdata/cases.json. The file is the shared
// test corpus for ports of this package to other languages, so the test adds
// no expectations of its own.
func TestCorpus(t *testing.T) {
	t.Parallel()

	for _, test := range loadCorpus(t) {
		t.Run(test.Name, func(t *testing.T) {
			t.Parallel()
			runCorpusCase(t, test)
		})
	}
}

// TestCorpusNamesAreUnique checks that a failing case can be named by a
// reader.
func TestCorpusNamesAreUnique(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}
	for _, test := range loadCorpus(t) {
		if seen[test.Name] {
			t.Errorf("the name %q appears twice", test.Name)
		}

		seen[test.Name] = true
	}
}

// runCorpusCase runs one case and compares the text, the findings and the
// block.
func runCorpusCase(t *testing.T, test corpusCase) {
	t.Helper()

	session := corpusPolicy(t, test).Session()
	output, err := corpusRun(session, test.Input)

	var blocked *BlockedError
	if errors.As(err, &blocked) {
		if !test.Blocked {
			t.Fatalf("the call was blocked by %v, want no block", blocked.Kinds)
		}

		if findings := session.Findings(); len(findings) != 0 {
			t.Errorf("a blocked call recorded %v", findings)
		}

		return
	}

	if err != nil {
		t.Fatalf("the call returned %v", err)
	}

	if test.Blocked {
		t.Fatal("the call was not blocked")
	}

	input := decodeInput(t, test.Input)
	if want := decodeOutput(t, test.Output, len(input) == 1); !slices.Equal(output, want) {
		t.Errorf("output is %q, want %q", output, want)
	}

	if got := corpusFindings(session.Findings()); !slices.Equal(got, test.Findings) {
		t.Errorf("findings are %v, want %v", got, test.Findings)
	}
}

// corpusPolicy builds the policy that the case asks for. Every kind that the
// case does not name keeps the default, which is Mask.
func corpusPolicy(t *testing.T, test corpusCase) *Policy {
	t.Helper()

	policy := NewPolicy()

	for name, action := range test.Policy {
		kind := Kind(name)

		switch action {
		case "allow":
			policy.Allow(kind)
		case "mask":
			policy.Mask(kind)
		case "block":
			policy.Block(kind)
		case "audit":
			policy.Audit(kind)
		default:
			t.Fatalf("policy action %q is not known", action)
		}
	}

	return policy
}

// loadCorpus reads and checks the corpus file.
func loadCorpus(t *testing.T) []corpusCase {
	t.Helper()

	raw, err := os.ReadFile("testdata/cases.json")
	if err != nil {
		t.Fatalf("reading the corpus: %v", err)
	}

	var cases []corpusCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("decoding the corpus: %v", err)
	}

	if len(cases) < 60 {
		t.Fatalf("the corpus holds %d cases, want at least 60", len(cases))
	}

	for _, test := range cases {
		for _, finding := range test.Findings {
			if !slices.Contains(Kinds(), Kind(finding.Kind)) {
				t.Fatalf("case %q names the unknown kind %q", test.Name, finding.Kind)
			}
		}
	}

	return cases
}

// corpusRun runs one case and returns the redacted text.
func corpusRun(session *Session, input json.RawMessage) ([]string, error) {
	turns := decodeInputValue(input)
	if len(turns) == 1 {
		text, err := session.Text(turns[0])
		return []string{text}, err
	}

	return session.Turns(turns)
}

// decodeInput returns the turns of a case.
func decodeInput(t *testing.T, input json.RawMessage) []string {
	t.Helper()
	return decodeInputValue(input)
}

// decodeInputValue turns a string or an array of strings into a slice.
func decodeInputValue(input json.RawMessage) []string {
	var text string
	if err := json.Unmarshal(input, &text); err == nil {
		return []string{text}
	}

	var turns []string
	if err := json.Unmarshal(input, &turns); err != nil {
		return nil
	}

	return turns
}

// decodeOutput returns the expected text as a slice, so a single piece of
// text and a conversation of one turn compare the same way.
func decodeOutput(t *testing.T, output json.RawMessage, single bool) []string {
	t.Helper()

	if single {
		var text string
		if err := json.Unmarshal(output, &text); err != nil {
			t.Fatalf("decoding the expected text: %v", err)
		}

		return []string{text}
	}

	var turns []string
	if err := json.Unmarshal(output, &turns); err != nil {
		t.Fatalf("decoding the expected turns: %v", err)
	}

	return turns
}

// corpusFindings reduces the findings of a call to the fields the corpus
// records.
func corpusFindings(findings []Finding) []corpusFinding {
	recorded := make([]corpusFinding, len(findings))
	for index, finding := range findings {
		recorded[index] = corpusFinding{Kind: finding.Kind.String(), Label: finding.Label}
	}

	return recorded
}
