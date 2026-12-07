package redact

import (
	"math"
	"regexp"
	"strings"
)

// The patterns below follow the rules that gitleaks uses (MIT licence,
// https://github.com/gitleaks/gitleaks), cut down to the formats that most
// often appear in text a person pastes into a chat.
//
// Each pattern is anchored on a fixed prefix or a known key name, so a random
// run of digits, a UUID, a git commit hash, or a base64 image in a data URI is
// not taken for a secret. A secret is found before personal data, because a
// token can hold digits that would otherwise look like a phone number.
var (
	// A PEM block. The whole block is replaced, because the body is the
	// secret and the header alone tells a reader where it starts.
	privateKeyPattern = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?-----`)

	// AWS access key IDs. A3T and the four prefixes below are the forms AWS
	// issues, followed by sixteen capitals or digits.
	awsAccessKeyPattern = regexp.MustCompile(`\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b`)

	// GitHub tokens. The prefix names the token type and the rest is random.
	githubTokenPattern = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b`)

	// GitLab personal, deploy, runner and OAuth tokens, all starting "gl" and
	// a type code.
	gitlabTokenPattern = regexp.MustCompile(`\bgl(?:pat|dt|rt|ptt|ft|imt|cbt|oas)-[A-Za-z0-9_-]{20,64}\b`)

	// Anthropic keys. The API and admin forms start "sk-ant-api" and
	// "sk-ant-admin". This pattern runs before the OpenAI one, which would
	// otherwise match the same text.
	anthropicKeyPattern = regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{40,}\b`)

	// OpenAI keys, including the project and service account forms.
	openAIKeyPattern = regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b`)

	// Stripe secret and restricted keys, in live and test form.
	stripeKeyPattern = regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,99}\b`)

	// Slack tokens, such as xoxb for a bot and xoxp for a user.
	slackTokenPattern = regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`)

	// Google API keys. The prefix is fixed and the rest is thirty five
	// characters.
	googleAPIKeyPattern = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)

	// A JSON Web Token. The three parts are base64url, and the first two
	// start "eyJ" because they hold a JSON object that starts with a brace.
	jwtPattern = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)

	// A key name, a separator and a value, as in "password=hunter2" or
	// `"api_key": "..."`. The value is group 1 and must also pass the entropy
	// check, which keeps out words such as "example" and "changeme".
	genericSecretPattern = regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token)\b["'\x60]?\s*(?:=|:)\s*["'\x60]?([A-Za-z0-9+/=_\-]{16,72})`)
)

// secretPattern is one credential format and the rule that decides whether a
// match is a real one.
type secretPattern struct {
	kind   Kind
	expr   *regexp.Regexp
	group  int
	accept func(string) bool
}

// secretPatterns lists the formats in the order they are applied. A format
// that could match the text of an earlier one comes later, because the text
// of a secret is masked as soon as it is found. The generic rule comes last
// for the same reason.
var secretPatterns = []secretPattern{
	{kind: PrivateKey, expr: privateKeyPattern},
	{kind: AWSAccessKey, expr: awsAccessKeyPattern},
	{kind: GitHubToken, expr: githubTokenPattern},
	{kind: GitLabToken, expr: gitlabTokenPattern},
	{kind: AnthropicKey, expr: anthropicKeyPattern},
	{kind: OpenAIKey, expr: openAIKeyPattern},
	{kind: StripeKey, expr: stripeKeyPattern},
	{kind: SlackToken, expr: slackTokenPattern},
	{kind: GoogleAPIKey, expr: googleAPIKeyPattern},
	{kind: JWT, expr: jwtPattern},
	{kind: GenericSecret, expr: genericSecretPattern, group: 1, accept: looksLikeSecret},
}

// secrets finds credentials and keys in every turn.
func (st *scan) secrets() {
	for turn := range st.turns {
		for _, pattern := range secretPatterns {
			st.findSecrets(turn, pattern)
		}
	}
}

// findSecrets applies one pattern to one turn. The text is read again for
// each pattern, because a value found by an earlier pattern is masked.
func (st *scan) findSecrets(turn int, pattern secretPattern) {
	text := st.masked(turn)
	for _, match := range pattern.expr.FindAllStringSubmatchIndex(text, -1) {
		start, end := match[0], match[1]
		if pattern.group > 0 {
			start, end = match[2*pattern.group], match[2*pattern.group+1]
			if start < 0 || end < 0 {
				continue
			}
		}

		value := text[start:end]
		if pattern.accept != nil && !pattern.accept(value) {
			continue
		}

		st.claim(turn, start, end, pattern.kind, value)
	}
}

// secretEntropy is the least entropy, in bits per character, that a value
// after an assignment must hold. English words and repeated characters fall
// below it, and base64 or random keys rise above it.
const secretEntropy = 3.5

// placeholderWords are the words a documentation example uses in place of a
// real value. A value that holds one is left alone, so a page of sample code
// does not turn into labels.
var placeholderWords = []string{
	"example", "sample", "placeholder", "changeme", "dummy", "redacted",
	"your_", "your-", "xxxx", "notreal", "replace_me", "replace-me",
}

// looksLikeSecret reports whether an assigned value is random enough to be a
// real secret. It is used by the generic rule only, because the other
// patterns are exact enough to stand alone.
func looksLikeSecret(value string) bool {
	if len(value) < 16 {
		return false
	}

	lower := strings.ToLower(value)
	for _, word := range placeholderWords {
		if strings.Contains(lower, word) {
			return false
		}
	}
	// A password made only of lower case letters is usually a passphrase,
	// and a passphrase has too little entropy to tell from a sentence.
	if !strings.ContainsAny(value, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return false
	}

	return entropy(value) >= secretEntropy
}

// entropy returns the Shannon entropy of value, in bits per character.
func entropy(value string) float64 {
	if value == "" {
		return 0
	}

	counts := map[rune]int{}
	for _, character := range value {
		counts[character]++
	}

	total := float64(len(value))
	entropy := 0.0

	for _, count := range counts {
		share := float64(count) / total
		entropy -= share * math.Log2(share)
	}

	return entropy
}
