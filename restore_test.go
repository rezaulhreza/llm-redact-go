package redact

import "testing"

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
