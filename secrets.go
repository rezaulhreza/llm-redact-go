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
	// gates are the words that must appear before the pattern is worth
	// running. A token has a fixed prefix, so its gate is that prefix.
	gates []keyword
	// window is how far after a gate the pattern is tried. A token sits
	// right at its prefix, and a PEM block needs room for the body.
	window int
}

// secretPatterns lists the formats in the order they are applied. A format
// that could match the text of an earlier one comes later, because the text
// of a secret is masked as soon as it is found. The generic rule comes last
// for the same reason.
var secretPatterns = []secretPattern{
	{kind: PrivateKey, expr: privateKeyPattern, gates: []keyword{keywordPrivateKey}, window: 8192},
	{kind: AWSAccessKey, expr: awsAccessKeyPattern, gates: []keyword{keywordAWSKey}},
	{kind: GitHubToken, expr: githubTokenPattern, gates: []keyword{keywordGitHub}},
	{kind: GitLabToken, expr: gitlabTokenPattern, gates: []keyword{keywordGitLab}},
	{kind: AnthropicKey, expr: anthropicKeyPattern, gates: []keyword{keywordSK}},
	{kind: OpenAIKey, expr: openAIKeyPattern, gates: []keyword{keywordSK}},
	{kind: StripeKey, expr: stripeKeyPattern, gates: []keyword{keywordSK, keywordStripe}},
	{kind: SlackToken, expr: slackTokenPattern, gates: []keyword{keywordSlack}},
	{kind: GoogleAPIKey, expr: googleAPIKeyPattern, gates: []keyword{keywordGoogleKey}},
	{kind: JWT, expr: jwtPattern, gates: []keyword{keywordJWT}},
	{kind: GenericSecret, expr: genericSecretPattern, group: 1, accept: looksLikeSecret, gates: []keyword{keywordPassword, keywordSecretWord, keywordAPIKey, keywordAccessKey, keywordAuthToken, keywordClientSecret, keywordToken}},
}

// secrets finds credentials and keys in every turn.
func (st *scan) secrets() {
	for turn := range st.turns {
		facts := st.factsOf(turn)
		for _, pattern := range secretPatterns {
			if !facts.anyOf(pattern.gates) {
				continue
			}

			st.findSecrets(turn, pattern)
		}
	}
}

// findSecrets applies one pattern to one turn. The text is read again for
// each pattern, because a value found by an earlier pattern is masked.
func (st *scan) findSecrets(turn int, pattern secretPattern) {
	text := st.masked(turn)
	facts := st.factsOf(turn)

	window := pattern.window
	if window == 0 {
		window = 160
	}

	for _, gate := range pattern.gates {
		if !facts.has(gate) {
			continue
		}

		for _, at := range facts.offsets(gate) {
			st.matchSecret(turn, text, max(0, at-8), min(len(text), at+window), pattern)
		}
	}
}

// matchSecret tries one pattern on one window of a turn.
func (st *scan) matchSecret(turn int, text string, from, to int, pattern secretPattern) {
	if from >= to {
		return
	}

	window := text[from:to]

	for _, match := range pattern.expr.FindAllStringSubmatchIndex(window, -1) {
		start, end := match[0], match[1]
		if pattern.group > 0 {
			start, end = match[2*pattern.group], match[2*pattern.group+1]
			if start < 0 || end < 0 {
				continue
			}
		}

		value := window[start:end]
		if pattern.accept != nil && !pattern.accept(value) {
			continue
		}

		st.claim(turn, from+start, from+end, pattern.kind, value)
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
