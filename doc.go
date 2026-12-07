// Package redact removes personal data and credentials from text before it is
// logged, stored, or sent to a language model.
//
// Each value is replaced with a numbered label, such as [EMAIL_1] or
// [CARD_NUMBER_1]. Within one Session the same value always gets the same
// label, so a reply can be checked for the value it refers to. Use one Session
// per conversation. Session.Restore puts the original values back into a reply
// for the labels that the session made.
//
// A Policy decides what happens to each kind. Mask replaces the value with a
// label, Block rejects the call, Allow leaves the value alone, and Audit
// reports the value without changing the text.
//
// Card numbers are found by fixed rules. The digits must pass the Luhn check
// and start like a real card, so order numbers and tracking numbers are left
// alone. Security codes, expiry dates, sort codes, account numbers and dates
// of birth look like any other number, so they are removed only when the text
// asks for them.
//
// # What is covered
//
// The package finds card numbers, card security codes, card expiry dates,
// IBANs, sort codes and account numbers, email addresses, phone numbers and
// UK postcodes. It finds the credential formats that Secrets returns, such as
// cloud keys, API tokens and private keys, and the values assigned to names
// such as "password" and "api_key".
//
// The national identifiers that NationalIDs returns are covered. A number is redacted
// only when its check digit is right, and a number without a check digit also
// needs a context word such as "SSN" or "Steuer-ID" near it. The kinds cover
// the United Kingdom, the United States, Canada, Germany, France, Spain,
// Italy, the Netherlands, Poland, Sweden, Belgium, Australia, India and
// Brazil. Corsican social security numbers, which write 2A or 2B in place of
// the department digits, are not covered.
//
// A number that fails the check of one kind can still be caught by a looser
// kind, such as Phone, so a wrong check digit does not always keep a number in
// the text.
//
// Passport numbers are in the TravelDocuments list. A passport number alone is only
// redacted near a word such as "passport" or "Reisepass", because its format
// is the same as any other short code. A machine-readable zone from a
// passport page is found on its own, because its check digits must all be
// right. Identity cards with a three-line zone are not covered.
//
// It does not find names, street addresses, or US ZIP codes, which are too
// short and too common to recognise without a language model.
//
// # Memory
//
// A Session keeps the original values of its own conversation in memory,
// because Restore needs them. Never share a session between users, because
// Restore would hand one person's values to another. Nothing is written to
// disk, and no value appears in a Finding or in an error. Discard the Session
// to discard the originals; a session used only for masking does not need
// Restore.
//
// A Session is safe for concurrent use. A Policy is read-only once it has been
// given to a Session.
package redact
