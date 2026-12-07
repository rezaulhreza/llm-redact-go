package redact

import (
	"strings"
	"testing"
)

// newRestoreSession returns a session that has masked an email address and a
// card number.
func newRestoreSession(t *testing.T) *Session {
	t.Helper()

	session := NewPolicy().Session()
	if _, err := session.Text("Mail sam.taylor@Example.co.uk and card 4111 1111 1111 1111."); err != nil {
		t.Fatalf("Text returned %v", err)
	}

	return session
}

// TestRestore checks that a label comes back as the value it stands for.
func TestRestore(t *testing.T) {
	t.Parallel()

	session := newRestoreSession(t)
	reply := "Reply to [EMAIL_1] about [CARD_NUMBER_1]."

	want := "Reply to sam.taylor@Example.co.uk about 4111 1111 1111 1111."
	if got := session.Restore(reply); got != want {
		t.Errorf("Restore(%q) = %q, want %q", reply, got, want)
	}
}

// TestRestoreLeavesUnknownLabels checks that a label from another session, or
// a bracket that is not a label at all, is copied through.
func TestRestoreLeavesUnknownLabels(t *testing.T) {
	t.Parallel()

	session := newRestoreSession(t)
	for _, input := range []string{
		"No labels here.",
		"An [EMAIL_9] from another session.",
		"An array element arr[0].",
		"[NOT_A_LABEL] stays.",
		"A stray [ bracket.",
	} {
		if got := session.Restore(input); got != input {
			t.Errorf("Restore(%q) = %q, want the input unchanged", input, got)
		}
	}
}

// TestRestorePutsBackTheWrittenForm checks that a value comes back in the
// form the conversation used, not the normalised form that picks the label.
func TestRestorePutsBackTheWrittenForm(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Session()

	masked, err := session.Text("Card 5555-5555-5555-4444 and IBAN GB29 NWBK 6016 1331 9268 19.")
	if err != nil {
		t.Fatalf("Text returned %v", err)
	}

	if masked != "Card [CARD_NUMBER_1] and IBAN [IBAN_1]." {
		t.Fatalf("masked text is %q", masked)
	}

	const reply = "Use [CARD_NUMBER_1] or [IBAN_1]."

	want := "Use 5555-5555-5555-4444 or GB29 NWBK 6016 1331 9268 19."
	if got := session.Restore(reply); got != want {
		t.Errorf("Restore(%q) = %q, want %q", reply, got, want)
	}
}

// TestStreamRestorerSplitsAtEveryPosition checks that a label split across
// two writes is restored, wherever the split falls.
func TestStreamRestorerSplitsAtEveryPosition(t *testing.T) {
	t.Parallel()

	session := newRestoreSession(t)
	reply := "Hello [EMAIL_1], your card [CARD_NUMBER_1] is fine, [EMAIL_1]."

	want := session.Restore(reply)
	if strings.Contains(want, "[EMAIL_1]") {
		t.Fatalf("Restore did not replace every label, got %q", want)
	}

	for split := range len(reply) + 1 {
		restorer := session.Restorer()

		got := restorer.Write(reply[:split]) + restorer.Write(reply[split:]) + restorer.Flush()
		if got != want {
			t.Fatalf("split at %d gives %q, want %q", split, got, want)
		}
	}
}

// TestStreamRestorerOneByteAtATime checks the same reply delivered one byte
// per write.
func TestStreamRestorerOneByteAtATime(t *testing.T) {
	t.Parallel()

	session := newRestoreSession(t)
	reply := "Hello [EMAIL_1], your card [CARD_NUMBER_1] is fine."
	want := session.Restore(reply)

	var got strings.Builder

	restorer := session.Restorer()
	for index := range len(reply) {
		got.WriteString(restorer.Write(reply[index : index+1]))
	}

	got.WriteString(restorer.Flush())

	if got.String() != want {
		t.Errorf("got %q, want %q", got.String(), want)
	}
}

// TestStreamRestorerHoldsABracket checks the holdback rule. A fragment from
// the last '[' is held while it could still become a label, and released by
// Flush.
func TestStreamRestorerHoldsABracket(t *testing.T) {
	t.Parallel()

	session := newRestoreSession(t)
	restorer := session.Restorer()

	if got := restorer.Write("Hello ["); got != "Hello " {
		t.Errorf("Write(\"Hello [\") = %q, want the bracket held back", got)
	}

	if got := restorer.Write("EMAIL_1"); got != "" {
		t.Errorf("Write(\"EMAIL_1\") = %q, want it still held", got)
	}

	if got := restorer.Write("] there"); got != "sam.taylor@Example.co.uk there" {
		t.Errorf("Write(\"] there\") = %q", got)
	}

	restorer = session.Restorer()
	if got := restorer.Write("trailing ["); got != "trailing " {
		t.Errorf("Write(\"trailing [\") = %q", got)
	}

	if got := restorer.Flush(); got != "[" {
		t.Errorf("Flush() = %q, want the bracket", got)
	}

	if got := restorer.Flush(); got != "" {
		t.Errorf("second Flush() = %q, want empty text", got)
	}
}

// TestStreamRestorerReleasesTextThatCannotBeALabel checks that a bracket
// which cannot start a label does not hold the stream back.
func TestStreamRestorerReleasesTextThatCannotBeALabel(t *testing.T) {
	t.Parallel()

	session := newRestoreSession(t)

	cases := []string{
		"array[0]",
		"[lowercase",
		"[EMAIL_1]",
		"a [ very long fragment that goes past the longest label",
	}
	for _, input := range cases {
		restorer := session.Restorer()

		got := restorer.Write(input) + restorer.Flush()
		if got != session.Restore(input) {
			t.Errorf("streaming %q gives %q, want %q", input, got, session.Restore(input))
		}
	}
}

// TestStreamRestorerAcrossTwoLabels checks that a write which completes one
// label and starts another holds only the second.
func TestStreamRestorerAcrossTwoLabels(t *testing.T) {
	t.Parallel()

	session := newRestoreSession(t)
	restorer := session.Restorer()

	got := restorer.Write("[EMAIL_1] and [CARD")
	if got != "sam.taylor@Example.co.uk and " {
		t.Errorf("got %q, want the first label restored and the second held", got)
	}

	got = restorer.Write("_NUMBER_1]")
	if got != "4111 1111 1111 1111" {
		t.Errorf("got %q, want the card number", got)
	}
}

func TestMaxLabelLength(t *testing.T) {
	t.Parallel()

	longest := 0

	for _, kind := range Kinds() {
		if length := len(kind.String()) + len("[]_") + maxLabelDigits; length > longest {
			longest = length
		}
	}

	if got := MaxLabelLength(); got != longest {
		t.Errorf("MaxLabelLength() = %d, want %d", got, longest)
	}

	if MaxLabelLength() <= len("[EMAIL_1]") {
		t.Errorf("MaxLabelLength() = %d, want room for a label with many digits", MaxLabelLength())
	}
}
