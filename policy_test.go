package redact

import (
	"testing"
)

// TestNewPolicyMasksEverything checks that the zero policy is safe to use
// without configuration.
func TestNewPolicyMasksEverything(t *testing.T) {
	t.Parallel()

	policy := NewPolicy()
	for _, kind := range Kinds() {
		if got := policy.ActionFor(kind); got != Mask {
			t.Errorf("ActionFor(%s) = %v, want Mask", kind, got)
		}
	}
}

// TestPolicyActions checks every action, and the kind it does not touch.
func TestPolicyActions(t *testing.T) {
	t.Parallel()

	policy := NewPolicy().
		Allow(Email).
		Block(Phone).
		Audit(Postcode).
		Mask(CardNumber)

	cases := map[Kind]Action{
		Email:      Allow,
		Phone:      Block,
		Postcode:   Audit,
		CardNumber: Mask,
		IBAN:       Mask,
	}
	for kind, want := range cases {
		if got := policy.ActionFor(kind); got != want {
			t.Errorf("ActionFor(%s) = %v, want %v", kind, got, want)
		}
	}
}

// TestPolicySessionCopiesPolicy checks that changing a policy after a session
// exists does not change that session.
func TestPolicySessionCopiesPolicy(t *testing.T) {
	t.Parallel()

	policy := NewPolicy()
	session := policy.Session()
	policy.Allow(Email)

	got, err := session.Text("Mail sam@example.com.")
	if err != nil {
		t.Fatalf("Text returned %v", err)
	}

	if want := "Mail [EMAIL_1]."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestActionString checks the text of each action.
func TestActionString(t *testing.T) {
	t.Parallel()

	cases := map[Action]string{
		Allow: "allow",
		Mask:  "mask",
		Block: "block",
		Audit: "audit",
	}
	for action, want := range cases {
		if got := action.String(); got != want {
			t.Errorf("Action(%d).String() = %q, want %q", action, got, want)
		}
	}

	if got := Action(99).String(); got != "action(99)" {
		t.Errorf("Action(99).String() = %q", got)
	}
}

// TestKindsCoverEveryKind checks that the exported lists describe every kind
// exactly once.
func TestKindsCoverEveryKind(t *testing.T) {
	t.Parallel()

	kinds := Kinds()

	seen := map[Kind]bool{}
	for _, kind := range kinds {
		if seen[kind] {
			t.Errorf("%s appears twice", kind)
		}

		seen[kind] = true
		if kind.String() != string(kind) {
			t.Errorf("%s.String() = %q", kind, kind.String())
		}
	}

	for _, kind := range PersonalData() {
		if !seen[kind] {
			t.Errorf("personal kind %s is missing from Kinds", kind)
		}
	}

	for _, kind := range Secrets() {
		if !seen[kind] {
			t.Errorf("secret kind %s is missing from Kinds", kind)
		}
	}

	if len(kinds) != len(PersonalData())+len(Secrets()) {
		t.Errorf("Kinds has %d entries, want %d", len(kinds), len(PersonalData())+len(Secrets()))
	}
}

// TestKindListsReturnCopies checks that a caller cannot change a kind list
// through the slice it was given.
func TestKindListsReturnCopies(t *testing.T) {
	t.Parallel()

	lists := map[string]func() []Kind{
		"PersonalData":    PersonalData,
		"NationalIDs":     NationalIDs,
		"TravelDocuments": TravelDocuments,
		"Secrets":         Secrets,
		"Kinds":           Kinds,
	}
	for name, list := range lists {
		first := list()
		if len(first) == 0 {
			t.Errorf("%s returned no kinds", name)
			continue
		}

		first[0] = "changed"

		if list()[0] == "changed" {
			t.Errorf("%s shared its slice with the caller", name)
		}
	}
}

// TestKindsReturnsACopy checks that a caller cannot change the package lists.
func TestKindsReturnsACopy(t *testing.T) {
	t.Parallel()

	kinds := Kinds()
	kinds[0] = "changed"

	if Kinds()[0] == "changed" {
		t.Error("Kinds shared its slice with the caller")
	}
}

// TestZeroPolicy checks that an unconfigured Policy is ready to use, as a Go
// zero value should be.
func TestZeroPolicy(t *testing.T) {
	t.Parallel()

	var policy Policy

	if got := Action(0); got != Mask {
		t.Errorf("the zero Action is %v, want Mask", got)
	}

	if got := policy.ActionFor(Email); got != Mask {
		t.Errorf("ActionFor(%s) on a zero Policy = %v, want Mask", Email, got)
	}

	policy.Block(Phone)

	if got := policy.ActionFor(Phone); got != Block {
		t.Errorf("ActionFor(%s) after Block = %v, want Block", Phone, got)
	}

	got, err := policy.Session().Text("Mail sam@example.com and call on the mobile.")
	if err != nil {
		t.Fatalf("Text returned %v", err)
	}

	if want := "Mail [EMAIL_1] and call on the mobile."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestZeroSession checks that an unconfigured Session uses the default
// policy.
func TestZeroSession(t *testing.T) {
	t.Parallel()

	var session Session

	got, err := session.Text("Mail sam@example.com.")
	if err != nil {
		t.Fatalf("Text returned %v", err)
	}

	if want := "Mail [EMAIL_1]."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	if restored := session.Restore("Send it to [EMAIL_1]."); restored != "Send it to sam@example.com." {
		t.Errorf("Restore returned %q", restored)
	}
}
