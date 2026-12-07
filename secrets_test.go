package redact

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// TestSecretsAreFound checks one example of each format. The values are
// published examples and made-up strings, not real credentials.
func TestSecretsAreFound(t *testing.T) {
	t.Parallel()

	cases := []struct {
		kind  Kind
		input string
	}{
		{kind: AWSAccessKey, input: "key AKIAIOSFODNN7EXAMPLE here"},
		{kind: GitHubToken, input: "token ghp_abcdefghijklmnopqrstuvwxyz0123456789 here"},
		{kind: GitLabToken, input: "token glpat-abcdefghijklmnopqrst here"},
		{kind: OpenAIKey, input: "token sk-abcdefghijklmnopqrstuvwxyz0123456789ABCD here"},
		{kind: AnthropicKey, input: "token sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOP here"},
		{kind: StripeKey, input: "token sk_live_abcdefghijklmnopqrstuvwx here"},
		{kind: SlackToken, input: "token xoxb-123456789012-abcdefghijklmnop here"},
		{kind: GoogleAPIKey, input: "token AIzaSyA1234567890abcdefghijklmnopqrstuv here"},
		{
			kind: JWT,
			input: "token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
				"eyJzdWIiOiIxMjM0NTY3ODkwIn0." +
				"dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U here",
		},
		{
			kind: PrivateKey,
			input: "key -----BEGIN PRIVATE KEY-----\n" +
				"ZmFrZSBrZXkgbWF0ZXJpYWwgZm9yIGEgdGVzdA==\n" +
				"-----END PRIVATE KEY----- here",
		},
		{kind: GenericSecret, input: "password: Zx9Qw3Er7Ty1Ui5Op2"},
	}

	for _, test := range cases {
		findings := Scan(test.input)
		if len(findings) != 1 {
			t.Errorf("Scan(%q) found %d values, want 1", test.input, len(findings))
			continue
		}

		if findings[0].Kind != test.kind {
			t.Errorf("Scan(%q) found %s, want %s", test.input, findings[0].Kind, test.kind)
		}

		if findings[0].Label == "" {
			t.Errorf("Scan(%q) wrote no label", test.input)
		}

		if got := Text(test.input); strings.Contains(got, findings[0].Label) == false {
			t.Errorf("Text(%q) = %q, want the label %s in it", test.input, got, findings[0].Label)
		}
	}
}

// TestAnthropicKeyIsNotAnOpenAIKey checks the order of the two patterns that
// share the "sk-" prefix.
func TestAnthropicKeyIsNotAnOpenAIKey(t *testing.T) {
	t.Parallel()

	input := "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOP"

	findings := Scan(input)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}

	if findings[0].Kind != AnthropicKey {
		t.Errorf("found %s, want %s", findings[0].Kind, AnthropicKey)
	}
}

// TestOrdinaryTextIsNotASecret checks the values that a loose rule would take
// for a credential.
func TestOrdinaryTextIsNotASecret(t *testing.T) {
	t.Parallel()

	for _, input := range []string{
		"id 123e4567-e89b-12d3-a456-426614174000",
		"commit d670460b4b4aece5915caf5c68d12f560a9fe3e4",
		"image data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
		`password: correct-horse-battery-staple`,
		`api_key: example-api-key-123456`,
		"AKIA is only a prefix",
		"sk- is only a prefix",
		"the token count is 1234",
	} {
		if findings := Scan(input); len(findings) != 0 {
			t.Errorf("Scan(%q) found %+v, want nothing", input, findings)
		}
	}
}

// TestGenericSecretKeepsTheKeyName checks that only the value is replaced, so
// a log line still says what was removed.
func TestGenericSecretKeepsTheKeyName(t *testing.T) {
	t.Parallel()

	const input = "password: Zx9Qw3Er7Ty1Ui5Op2"
	if got, want := mustText(t, input), "password: [GENERIC_SECRET_1]"; got != want {
		t.Errorf("Text(%q) = %q, want %q", input, got, want)
	}
}

// TestSecretIsFoundBeforePhoneNumber checks that a token that holds digits is
// taken as a token, not as a phone number.
func TestSecretIsFoundBeforePhoneNumber(t *testing.T) {
	t.Parallel()

	const input = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIwNzcwMDkwMDEyMyJ9.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

	findings := Scan("token " + input)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}

	if findings[0].Kind != JWT {
		t.Errorf("found %s, want %s", findings[0].Kind, JWT)
	}
}

// TestBlockedSecret checks the error for a blocked token.
func TestBlockedSecret(t *testing.T) {
	t.Parallel()

	session := NewPolicy().Block(GitHubToken).Session()
	_, err := session.Text("token ghp_abcdefghijklmnopqrstuvwxyz0123456789")

	var blocked *BlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("error is %T, want *BlockedError", err)
	}

	if !slices.Equal(blocked.Kinds, []Kind{GitHubToken}) {
		t.Errorf("blocked kinds are %v", blocked.Kinds)
	}

	if want := "llm-redact blocked a github_token"; err.Error() != want {
		t.Errorf("error is %q, want %q", err, want)
	}
}

// TestEntropy checks the measure that keeps words out of the generic rule.
func TestEntropy(t *testing.T) {
	t.Parallel()

	if got := entropy("aaaaaaaa"); got != 0 {
		t.Errorf("entropy of one repeated character is %v, want 0", got)
	}

	if got := entropy("abcd"); got != 2 {
		t.Errorf("entropy of four different characters is %v, want 2", got)
	}
}
