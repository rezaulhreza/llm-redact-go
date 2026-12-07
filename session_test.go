package redact

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

// TestTextMasksPersonalData checks the kinds that need no question before
// them.
func TestTextMasksPersonalData(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"My card is 4111 1111 1111 1111.":                      "My card is [CARD_NUMBER_1].",
		"sam.taylor@example.co.uk":                             "[EMAIL_1]",
		"Call me on 07700 900123.":                             "Call me on [PHONE_1].",
		"Deliver to SW1A 1AA.":                                 "Deliver to [POSTCODE_1].",
		"NI number AB 12 34 56 C":                              "NI number [UK_NI_NUMBER_1]",
		"IBAN GB29 NWBK 6016 1331 9268 19 please":              "IBAN [IBAN_1] please",
		"Order 1234 5678 9012 3456 has shipped.":               "Order 1234 5678 9012 3456 has shipped.",
		"Tracking 1Z999AA10123456784 is on its way.":           "Tracking 1Z999AA10123456784 is on its way.",
		"We refunded 1,234.56 on 3 March at 10:30, Mr O'Brien": "We refunded 1,234.56 on 3 March at 10:30, Mr O'Brien",
	}

	for input, want := range cases {
		if got := Text(input); got != want {
			t.Errorf("Text(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestFindingsReportOffsets checks that each finding points at the value in
// the input, so a caller can show where the value was.
func TestFindingsReportOffsets(t *testing.T) {
	t.Parallel()

	const input = "Mail sam@example.com or call 07700 900123."

	findings := Scan(input)

	want := []Finding{
		{Kind: Email, Label: "[EMAIL_1]", Action: Mask, Start: 5, End: 20},
		{Kind: Phone, Label: "[PHONE_1]", Action: Mask, Start: 29, End: 41},
	}
	if !slices.Equal(findings, want) {
		t.Fatalf("Scan(%q) = %+v, want %+v", input, findings, want)
	}

	for _, finding := range findings {
		got := input[finding.Start:finding.End]
		if got != map[Kind]string{Email: "sam@example.com", Phone: "07700 900123"}[finding.Kind] {
			t.Errorf("%s finding covers %q", finding.Kind, got)
		}
	}
}

// TestAuditLeavesTextAndReports checks that Audit reports a value without
// changing the text or writing a label.
func TestAuditLeavesTextAndReports(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Audit(Email).Session()

	const input = "Mail sam@example.com."

	got, err := session.Text(input)
	if err != nil {
		t.Fatalf("Text returned %v", err)
	}

	if got != input {
		t.Errorf("got %q, want the input unchanged", got)
	}

	findings := session.Findings()
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}

	if findings[0].Kind != Email || findings[0].Action != Audit || findings[0].Label != "" {
		t.Errorf("finding is %+v, want an audit of an email with no label", findings[0])
	}

	if got := session.Restore(input); got != input {
		t.Errorf("Restore(%q) = %q, want the input unchanged", input, got)
	}
}

// TestAllowLeavesTextAndReportsNothing checks that Allow hides a kind from the
// detectors entirely.
func TestAllowLeavesTextAndReportsNothing(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Allow(Email).Session()

	const input = "Mail sam@example.com."

	got, err := session.Text(input)
	if err != nil {
		t.Fatalf("Text returned %v", err)
	}

	if got != input {
		t.Errorf("got %q, want the input unchanged", got)
	}

	if findings := session.Findings(); len(findings) != 0 {
		t.Errorf("got findings %+v, want none", findings)
	}
}

// TestBlockReturnsBlockedError checks that a blocked kind stops the call, and
// that the error names the kind without the value.
func TestBlockReturnsBlockedError(t *testing.T) {
	t.Parallel()

	const input = "Mail sam@example.com."

	session := NewPolicy().Block(Email).Session()

	got, err := session.Text(input)
	if err == nil {
		t.Fatal("Text returned no error")
	}

	if got != "" {
		t.Errorf("Text returned %q, want empty text", got)
	}

	var blocked *BlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("error is %T, want *BlockedError", err)
	}

	if !slices.Equal(blocked.Kinds, []Kind{Email}) {
		t.Errorf("blocked kinds are %v, want the email kind", blocked.Kinds)
	}

	if strings.Contains(err.Error(), "sam@example.com") {
		t.Errorf("error %q holds the value", err)
	}

	if want := "llm-redact blocked an email"; err.Error() != want {
		t.Errorf("error is %q, want %q", err, want)
	}
}

// TestBlockLeavesSessionUnchanged checks that a blocked call writes no label
// and records no finding.
func TestBlockLeavesSessionUnchanged(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Block(Phone).Session()
	if _, err := session.Text("Mail sam@example.com and call 07700 900123."); err == nil {
		t.Fatal("the call was not blocked")
	}

	if findings := session.Findings(); len(findings) != 0 {
		t.Fatalf("a blocked call recorded %+v", findings)
	}

	got, err := session.Text("Mail other@example.com.")
	if err != nil {
		t.Fatalf("Text returned %v", err)
	}

	if want := "Mail [EMAIL_1]."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestFindingsAreInTextOrder checks that findings follow the text, not the
// order in which the detectors run.
func TestFindingsAreInTextOrder(t *testing.T) {
	t.Parallel()

	findings := Scan("Mail sam@example.com, card 4111 1111 1111 1111, call 07700 900123.")

	got := make([]Kind, len(findings))
	for index, finding := range findings {
		got[index] = finding.Kind
	}

	want := []Kind{Email, CardNumber, Phone}
	if !slices.Equal(got, want) {
		t.Errorf("kinds are %v, want %v", got, want)
	}
}

// TestFindingsAccumulateAcrossCalls checks that a session keeps every finding
// it has made, in call order.
func TestFindingsAccumulateAcrossCalls(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Session()
	if _, err := session.Text("Mail sam@example.com."); err != nil {
		t.Fatalf("Text returned %v", err)
	}

	if _, err := session.Text("Mail sam@example.com."); err != nil {
		t.Fatalf("Text returned %v", err)
	}

	findings := session.Findings()
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2", len(findings))
	}

	if findings[0].Label != "[EMAIL_1]" || findings[1].Label != "[EMAIL_1]" {
		t.Errorf("labels are %q and %q, want the same label twice", findings[0].Label, findings[1].Label)
	}
}

// TestScanChangesNothing checks that Scan reports without writing anything.
func TestScanChangesNothing(t *testing.T) {
	t.Parallel()

	const input = "Mail sam@example.com."

	findings := Scan(input)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}

	if input != "Mail sam@example.com." {
		t.Fatal("Scan changed the input")
	}
}

// TestSessionIsSafeForConcurrentUse checks the mutex with the race detector
// on. A gateway can redact and restore from different goroutines.
func TestSessionIsSafeForConcurrentUse(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Session()

	const input = "Mail sam@example.com and call 07700 900123."

	var wait sync.WaitGroup
	for worker := range 8 {
		wait.Go(func() {
			for range 20 {
				got, err := session.Text(input)
				if err != nil {
					t.Errorf("Text returned %v", err)
					return
				}

				if got != "Mail [EMAIL_1] and call [PHONE_1]." {
					t.Errorf("worker %d got %q", worker, got)
					return
				}

				session.Restore(got)
				session.Findings()
			}
		})
	}

	wait.Wait()
}

// TestTurnsReportsOneFindingPerTurn checks that a value that spans two turns
// gives a finding in each turn.
func TestTurnsReportsOneFindingPerTurn(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Session()

	got, err := session.Turns([]string{"4111 1111", "1111 1111"})
	if err != nil {
		t.Fatalf("Turns returned %v", err)
	}

	want := []string{"[CARD_NUMBER_1]", "[CARD_NUMBER_1]"}
	if !slices.Equal(got, want) {
		t.Fatalf("Turns = %q, want %q", got, want)
	}

	findings := session.Findings()
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2", len(findings))
	}

	if findings[0].Start != 0 || findings[0].End != 9 || findings[1].Start != 0 || findings[1].End != 9 {
		t.Errorf("findings are %+v, want one span of 9 bytes in each turn", findings)
	}
}
