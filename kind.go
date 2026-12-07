package redact

import (
	"strconv"
	"strings"
)

// Kind names one kind of sensitive data. The String method returns the same
// text as the constant, such as "email".
type Kind string

// The kinds of personal data that this package finds.
const (
	CardNumber        Kind = "card_number"
	CardSecurityCode  Kind = "card_security_code"
	CardExpiry        Kind = "card_expiry"
	IBAN              Kind = "iban"
	SortCode          Kind = "sort_code"
	AccountNumber     Kind = "account_number"
	NationalInsurance Kind = "ni_number"
	DateOfBirth       Kind = "date_of_birth"
	Email             Kind = "email"
	Phone             Kind = "phone"
	Postcode          Kind = "postcode"
)

// The kinds of credential and key that this package finds.
const (
	AWSAccessKey  Kind = "aws_access_key"
	GitHubToken   Kind = "github_token"
	GitLabToken   Kind = "gitlab_token"
	OpenAIKey     Kind = "openai_key"
	AnthropicKey  Kind = "anthropic_key"
	StripeKey     Kind = "stripe_key"
	SlackToken    Kind = "slack_token"
	GoogleAPIKey  Kind = "google_api_key"
	PrivateKey    Kind = "private_key"
	JWT           Kind = "jwt"
	GenericSecret Kind = "generic_secret"
)

// PersonalData lists every kind of personal data that this package finds.
// It includes NationalIDs and TravelDocuments. Do not modify the slice.
var PersonalData = []Kind{
	CardNumber,
	CardSecurityCode,
	CardExpiry,
	IBAN,
	SortCode,
	AccountNumber,
	NationalInsurance,
	DateOfBirth,
	Email,
	Phone,
	Postcode,
}

// Secrets lists every kind of credential or key that this package finds. Do
// not modify the slice.
var Secrets = []Kind{
	AWSAccessKey,
	GitHubToken,
	GitLabToken,
	OpenAIKey,
	AnthropicKey,
	StripeKey,
	SlackToken,
	GoogleAPIKey,
	PrivateKey,
	JWT,
	GenericSecret,
}

// Kinds returns every kind, personal data first. The caller owns the slice.
func Kinds() []Kind {
	kinds := make([]Kind, 0, len(PersonalData)+len(Secrets))
	kinds = append(kinds, PersonalData...)

	return append(kinds, Secrets...)
}

// String returns the kind as text, such as "email".
func (kind Kind) String() string {
	return string(kind)
}

// label returns the text that replaces a value, such as [EMAIL_1].
func (kind Kind) label(number int) string {
	return "[" + strings.ToUpper(string(kind)) + "_" + strconv.Itoa(number) + "]"
}

// labelledIn reports whether text already holds a label of this kind, which
// means the text was redacted before.
func (kind Kind) labelledIn(text string) bool {
	return strings.Contains(text, "["+strings.ToUpper(string(kind))+"_")
}
