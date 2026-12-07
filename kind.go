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

// The national identifiers that this package finds, grouped by country. A
// value is only redacted when it passes the country's check digit, or when a
// context word names it.
const (
	UKNationalInsurance   Kind = "uk_ni_number"
	USSocialSecurity      Kind = "us_ssn"
	USITIN                Kind = "us_itin"
	USEmployerID          Kind = "us_ein"
	CanadaSIN             Kind = "ca_sin"
	GermanyTaxID          Kind = "de_tax_id"
	FranceSocialSecurity  Kind = "fr_nir"
	SpainDNI              Kind = "es_dni"
	ItalyFiscalCode       Kind = "it_fiscal_code"
	NetherlandsBSN        Kind = "nl_bsn"
	PolandPESEL           Kind = "pl_pesel"
	SwedenPersonalNumber  Kind = "se_personnummer"
	BelgiumNationalNumber Kind = "be_national_number"
	AustraliaTFN          Kind = "au_tfn"
	AustraliaMedicare     Kind = "au_medicare"
	AustraliaABN          Kind = "au_abn"
	IndiaAadhaar          Kind = "in_aadhaar"
	IndiaPAN              Kind = "in_pan"
	BrazilCPF             Kind = "br_cpf"
	Passport              Kind = "passport"
	PassportMRZ           Kind = "passport_mrz"
)

// NationalIDs lists every national identifier that this package finds. Do
// not modify the slice.
var NationalIDs = []Kind{
	UKNationalInsurance,
	USSocialSecurity,
	USITIN,
	USEmployerID,
	CanadaSIN,
	GermanyTaxID,
	FranceSocialSecurity,
	SpainDNI,
	ItalyFiscalCode,
	NetherlandsBSN,
	PolandPESEL,
	SwedenPersonalNumber,
	BelgiumNationalNumber,
	AustraliaTFN,
	AustraliaMedicare,
	AustraliaABN,
	IndiaAadhaar,
	IndiaPAN,
	BrazilCPF,
}

// TravelDocuments lists the travel documents that this package finds. Do not
// modify the slice.
var TravelDocuments = []Kind{
	Passport,
	PassportMRZ,
}

// personalKinds lists the personal data that is not tied to one country.
var personalKinds = []Kind{
	CardNumber,
	CardSecurityCode,
	CardExpiry,
	IBAN,
	SortCode,
	AccountNumber,
	DateOfBirth,
	Email,
	Phone,
	Postcode,
}

// PersonalData lists every kind of personal data that this package finds. It
// includes the national identifiers and the travel documents. Do not modify
// the slice.
var PersonalData = personalData()

// personalData builds the list from the kinds that this package finds, so the
// list cannot drift from the detectors.
func personalData() []Kind {
	kinds := make([]Kind, 0, len(personalKinds)+len(NationalIDs)+len(TravelDocuments))
	kinds = append(kinds, personalKinds...)
	kinds = append(kinds, NationalIDs...)

	return append(kinds, TravelDocuments...)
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
