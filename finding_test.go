package redact

import "testing"

// TestBlockedErrorMessage checks the message for one kind and for several. The
// same shape is used in both cases, and the value never appears.
func TestBlockedErrorMessage(t *testing.T) {
	t.Parallel()

	cases := []struct {
		kinds []Kind
		want  string
	}{
		{kinds: nil, want: "llm-redact blocked a value"},
		{kinds: []Kind{Email}, want: "llm-redact blocked an email"},
		{kinds: []Kind{GitHubToken}, want: "llm-redact blocked a github_token"},
		{kinds: []Kind{UKNationalInsurance}, want: "llm-redact blocked a uk_ni_number"},
		{kinds: []Kind{Email, Phone}, want: "llm-redact blocked an email and a phone"},
		{kinds: []Kind{Email, Phone, GitHubToken}, want: "llm-redact blocked an email, a phone and a github_token"},
	}
	for _, test := range cases {
		err := &BlockedError{Kinds: test.kinds}
		if got := err.Error(); got != test.want {
			t.Errorf("BlockedError%v = %q, want %q", test.kinds, got, test.want)
		}
	}
}
