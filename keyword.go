package redact

import (
	"math/bits"
	"regexp"
	"slices"
	"strings"
)

// This file records the words and flags that let each detector skip text it
// cannot match. Without it, a megabyte of prose runs about forty regular
// expressions over the whole text, and the matching costs more than
// everything else together.
//
// The flags come from one scan. A keyword is searched when a detector first
// asks for it, against a lower case copy of the turn, because a substring
// search runs with SIMD instructions and a scan of every word does not.

// keyword names one word or prefix that a detector looks for.
type keyword int

// The keywords, grouped by the detector that needs them.
const (
	keywordNumberWord keyword = iota
	keywordEmail
	keywordSecurityCode
	keywordCVV
	keywordCodeDigits
	keywordExpiry
	keywordSortCode
	keywordAccount
	keywordBirth
	keywordDob
	keywordSSN
	keywordSocialSecurity
	keywordTaxpayer
	keywordITIN
	keywordIndividualTaxpayer
	keywordEIN
	keywordEmployer
	keywordFederal
	keywordSIN
	keywordSocialInsurance
	keywordSteuer
	keywordIdentifikation
	keywordTaxID
	keywordNIR
	keywordSecurite
	keywordAssuranceMaladie
	keywordAssuranceSociale
	keywordVitale
	keywordBSN
	keywordBurgerservice
	keywordSofi
	keywordPESEL
	keywordPersonnummer
	keywordSamordning
	keywordRijks
	keywordRegistre
	keywordNationalNumber
	keywordTFN
	keywordTaxFile
	keywordMedicare
	keywordAadhaar
	keywordAadhar
	keywordUIDAI
	keywordCPF
	keywordABN
	keywordAustralian
	keywordPassport
	keywordReisepass
	keywordPasseport
	keywordPasaporte
	keywordPassaporto
	keywordPaspoort
	keywordPaszport
	keywordAWSKey
	keywordGitHub
	keywordGitLab
	keywordSK
	keywordStripe
	keywordSlack
	keywordGoogleKey
	keywordJWT
	keywordPrivateKey
	keywordPassword
	keywordSecretWord
	keywordAPIKey
	keywordAccessKey
	keywordAuthToken
	keywordClientSecret
	keywordToken
	keywordCount
)

// keywordWords lists the words that set each keyword. A keyword is the single
// home of a word, so the expression a detector matches and the fast pre-check
// that skips the detector are built from the same list. A phrase keeps its
// words in order, and the spaces between them match any run of white space.
var keywordWords = [keywordCount][]string{
	keywordNumberWord: {
		"zero", "oh", "one", "two", "three", "four", "five", "six", "seven", "eight",
		"nine", "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen",
		"seventeen", "eighteen", "nineteen", "twenty", "thirty", "forty", "fifty",
		"sixty", "seventy", "eighty", "ninety", "double", "triple",
	},
	keywordEmail:              {"email", "e-mail", "email address"},
	keywordSecurityCode:       {"security code", "card verification"},
	keywordCVV:                {"cvv", "cvv2", "cvc", "cvc2", "cv2"},
	keywordCodeDigits:         {"3-digit code", "3 digit code", "three-digit code", "three digit code", "4-digit code", "4 digit code", "four-digit code", "four digit code", "digits on the back"},
	keywordExpiry:             {"expiry", "expiration", "card expires", "valid until", "valid thru", "valid through"},
	keywordSortCode:           {"sort code", "sort-code", "sortcode"},
	keywordAccount:            {"account number", "account no", "acc no"},
	keywordBirth:              {"date of birth", "born on"},
	keywordDob:                {"dob", "d.o.b"},
	keywordSSN:                {"ssn"},
	keywordSocialSecurity:     {"social security"},
	keywordTaxpayer:           {"taxpayer"},
	keywordITIN:               {"itin"},
	keywordIndividualTaxpayer: {"individual taxpayer"},
	keywordEIN:                {"ein", "fein"},
	keywordEmployer:           {"employer identification"},
	keywordFederal:            {"federal tax id"},
	keywordSIN:                {"sin"},
	keywordSocialInsurance:    {"social insurance"},
	keywordSteuer:             {"steuer-id", "steuerid", "steueridentifikationsnummer", "steuernummer"},
	keywordIdentifikation:     {"identifikationsnummer"},
	keywordTaxID:              {"tax id"},
	keywordNIR:                {"nir"},
	keywordSecurite:           {"sécurité sociale", "securite sociale"},
	keywordAssuranceMaladie:   {"assurance maladie"},
	keywordVitale:             {"carte vitale"},
	keywordBSN:                {"bsn"},
	keywordBurgerservice:      {"burgerservicenummer"},
	keywordSofi:               {"sofi-nummer", "sofinummer"},
	keywordPESEL:              {"pesel"},
	keywordPersonnummer:       {"personnummer"},
	keywordSamordning:         {"samordningsnummer"},
	keywordRijks:              {"rijksregisternummer"},
	keywordRegistre:           {"registre national"},
	keywordNationalNumber:     {"national number"},
	keywordTFN:                {"tfn"},
	keywordTaxFile:            {"tax file number"},
	keywordMedicare:           {"medicare"},
	keywordAadhaar:            {"aadhaar"},
	keywordAadhar:             {"aadhar"},
	keywordUIDAI:              {"uidai"},
	keywordCPF:                {"cpf"},
	keywordABN:                {"abn"},
	keywordAustralian:         {"australian business number"},
	keywordPassport:           {"passport"},
	keywordReisepass:          {"reisepass"},
	keywordPasseport:          {"passeport"},
	keywordPasaporte:          {"pasaporte"},
	keywordPassaporto:         {"passaporto"},
	keywordPaspoort:           {"paspoort"},
	keywordPaszport:           {"paszport"},
	keywordAWSKey:             {"akia", "asia", "abia", "acca", "a3t"},
	keywordGitHub:             {"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
	keywordGitLab:             {"glpat-", "gldt-", "glrt-", "glptt-", "glft-", "glimt-", "glcbt-", "gloas-"},
	keywordSK:                 {"sk-", "sk_"},
	keywordStripe:             {"rk_live_", "rk_test_"},
	keywordSlack:              {"xox"},
	keywordGoogleKey:          {"aiza"},
	keywordJWT:                {"eyj"},
	keywordPrivateKey:         {"-----begin"},
	keywordPassword:           {"password", "passwd", "pwd", "passphrase"},
	keywordSecretWord:         {"secret"},
	keywordAPIKey:             {"api_key", "api-key", "apikey"},
	keywordAccessKey:          {"access_key", "access-key"},
	keywordAuthToken:          {"auth_token", "auth-token"},
	keywordClientSecret:       {"client_secret"},
	keywordToken:              {"token"},
}

// keywordGates lists the short prefixes that the pre-check looks for. A gate
// is a prefix of the words it guards, so a match at a word start is enough to
// let the detector look, and the scan stays cheap. A keyword with no gate
// uses its words, which are already short.
var keywordGates = [keywordCount][]string{
	keywordEmail:              {"email", "mail"},
	keywordSecurityCode:       {"security"},
	keywordCVV:                {"cvv", "cvc", "cv2"},
	keywordCodeDigits:         {"digit"},
	keywordExpiry:             {"expir", "valid"},
	keywordSortCode:           {"sort"},
	keywordAccount:            {"account"},
	keywordBirth:              {"birth", "born"},
	keywordDob:                {"dob"},
	keywordSSN:                {"ssn"},
	keywordSocialSecurity:     {"social"},
	keywordTaxpayer:           {"taxpayer"},
	keywordITIN:               {"itin"},
	keywordIndividualTaxpayer: {"individual"},
	keywordEIN:                {"ein", "fein"},
	keywordEmployer:           {"employer"},
	keywordFederal:            {"federal"},
	keywordSIN:                {"sin"},
	keywordSocialInsurance:    {"social"},
	keywordSteuer:             {"steuer"},
	keywordIdentifikation:     {"identifikationsnummer"},
	keywordTaxID:              {"tax"},
	keywordNIR:                {"nir"},
	keywordSecurite:           {"sécurité", "securite"},
	keywordAssuranceMaladie:   {"assurance"},
	keywordAssuranceSociale:   {"assurance"},
	keywordVitale:             {"vitale"},
	keywordBSN:                {"bsn"},
	keywordBurgerservice:      {"burgerservicenummer"},
	keywordSofi:               {"sofi"},
	keywordPESEL:              {"pesel"},
	keywordPersonnummer:       {"personnummer"},
	keywordSamordning:         {"samordningsnummer"},
	keywordRijks:              {"rijksregisternummer"},
	keywordRegistre:           {"registre"},
	keywordNationalNumber:     {"national"},
	keywordTFN:                {"tfn"},
	keywordTaxFile:            {"tax"},
	keywordMedicare:           {"medicare"},
	keywordAadhaar:            {"aadhaar"},
	keywordAadhar:             {"aadhar"},
	keywordUIDAI:              {"uidai"},
	keywordCPF:                {"cpf"},
	keywordABN:                {"abn"},
	keywordAustralian:         {"australian"},
}

// gateWords returns the words that the pre-check looks for.
func gateWords(kind keyword) []string {
	if len(keywordGates[kind]) > 0 {
		return keywordGates[kind]
	}

	return keywordWords[kind]
}

// wordRegexp builds a whole-word expression from the words of the given
// keywords. The detector and its pre-check therefore share one word list, and
// a word is written once.
func wordRegexp(kinds ...keyword) *regexp.Regexp {
	var parts []string

	for _, kind := range kinds {
		for _, word := range keywordWords[kind] {
			parts = append(parts, strings.Join(strings.Fields(word), `\s+`))
		}
	}

	return regexp.MustCompile(`(?i)\b(?:` + strings.Join(parts, "|") + `)\b`)
}

// The states of a keyword in one turn.
const (
	keywordUnknown int8 = iota
	keywordAbsent
	keywordPresent
)

// keywordBucket holds the keywords that start with one pair of bytes. The
// table is small enough to stay in cache, which a map or a table indexed by
// the whole pair is not, and a lookup costs one array read.
type keywordBucket struct {
	key    uint16
	mask0  uint64
	mask1  uint64
	isUsed bool
}

// keywordBuckets is an open addressing table of 1024 buckets, keyed by the
// first two folded bytes of a word. A collision leaves the extra pair out of
// the table, so the table is built with enough room for every pair.
var keywordBuckets = buildKeywordBuckets()

// buildKeywordBuckets fills the table from the keyword list.
func buildKeywordBuckets() [1024]keywordBucket {
	var table [1024]keywordBucket

	for id := range keywordWords {
		for _, word := range gateWords(keyword(id)) {
			if len(word) < 2 {
				continue
			}

			key := uint16(foldASCII(word[0]))<<8 | uint16(foldASCII(word[1]))
			slot := key & 1023

			for table[slot].isUsed && table[slot].key != key {
				slot = (slot + 1) & 1023
			}

			table[slot].isUsed = true

			table[slot].key = key
			if id < 64 {
				table[slot].mask0 |= 1 << (id % 64)
				continue
			}

			table[slot].mask1 |= 1 << (id % 64)
		}
	}

	return table
}

// analysis holds what the detectors learn about a turn.
type analysis struct {
	text      string
	lower     string
	hasDigit  bool
	hasLetter bool
	hasAt     bool
	scanned   bool
	hits      []int8
}

// analyse reads the text once for the flags that every detector uses.
func analyse(text string) *analysis {
	a := &analysis{text: text, hits: make([]int8, keywordCount)}

	for index := range len(text) {
		character := text[index]

		switch {
		case character >= '0' && character <= '9':
			a.hasDigit = true
		case character >= 'A' && character <= 'Z', character >= 'a' && character <= 'z':
			a.hasLetter = true
		case character == '@':
			a.hasAt = true
		}
	}

	return a
}

// has reports whether a keyword appears in the turn.
func (a *analysis) has(k keyword) bool {
	if !a.scanned {
		a.scanKeywords()
	}

	return a.hits[k] == keywordPresent
}

// anyOf reports whether any of the keywords appears in the turn.
func (a *analysis) anyOf(kinds []keyword) bool {
	return slices.ContainsFunc(kinds, a.has)
}

// scanKeywords reads the text once and marks every keyword that appears at a
// word start. A word start is enough, because every keyword is a word or the
// prefix of one.
func (a *analysis) scanKeywords() {
	a.scanned = true
	text := a.text
	atWordStart := true

	for index := 0; index+1 < len(text); index++ {
		if atWordStart {
			key := uint16(foldASCII(text[index]))<<8 | uint16(foldASCII(text[index+1]))
			for slot := key & 1023; ; slot = (slot + 1) & 1023 {
				bucket := &keywordBuckets[slot]
				if !bucket.isUsed {
					break
				}

				if bucket.key == key {
					a.matchMask(text[index:], bucket.mask0, 0)
					a.matchMask(text[index:], bucket.mask1, 64)

					break
				}
			}
		}

		atWordStart = !isWordByte(text[index])
	}
}

// matchMask sets every keyword in the mask that starts at the start of text.
func (a *analysis) matchMask(text string, mask uint64, base keyword) {
	for mask != 0 {
		id := base + keyword(bits.TrailingZeros64(mask))
		mask &= mask - 1

		if a.hits[id] == keywordPresent {
			continue
		}

		for _, word := range gateWords(id) {
			if hasPrefixFold(text, word) {
				a.hits[id] = keywordPresent

				break
			}
		}
	}
}

// hasPrefixFold reports whether text starts with word, folding ASCII case.
func hasPrefixFold(text, word string) bool {
	if len(text) < len(word) {
		return false
	}

	for index := range len(word) {
		if foldASCII(text[index]) != foldASCII(word[index]) {
			return false
		}
	}

	return true
}

// offsets returns where a keyword appears in the turn. Only a detector that
// knows the keyword is present calls this, so the lower case copy is built
// only when a value is actually there.
func (a *analysis) offsets(k keyword) []int {
	var offsets []int

	for _, word := range keywordWords[k] {
		for from := 0; from < len(a.lowerText()); {
			found := strings.Index(a.lowerText()[from:], word)
			if found < 0 {
				break
			}

			offsets = append(offsets, from+found)
			from += found + 1
		}
	}

	return offsets
}

// foldASCII puts one byte in lower case. A byte that is not a capital letter
// is returned unchanged.
func foldASCII(character byte) byte {
	if character >= 'A' && character <= 'Z' {
		return character + 'a' - 'A'
	}

	return character
}

// lowerText returns the text in lower case, built once.
func (a *analysis) lowerText() string {
	if a.lower == "" && a.text != "" {
		folded := make([]byte, len(a.text))
		for index := range len(a.text) {
			folded[index] = foldASCII(a.text[index])
		}

		a.lower = string(folded)
	}

	return a.lower
}

// isWordByte reports whether a byte belongs inside a word. Bytes from 128 up
// are part of a multi-byte character, which counts as a word character.
func isWordByte(character byte) bool {
	switch {
	case character >= '0' && character <= '9':
		return true
	case character >= 'a' && character <= 'z':
		return true
	case character >= 'A' && character <= 'Z':
		return true
	case character == '_':
		return true
	}

	return character >= 128
}

// init builds the expressions that the detectors match from the same word
// lists their pre-checks use.
func init() {
	for index := range requests {
		requests[index].question = wordRegexp(requests[index].words...)
	}

	for index := range nationalRules {
		if len(nationalRules[index].contextWords) > 0 {
			nationalRules[index].context = wordRegexp(nationalRules[index].contextWords...)
		}
	}

	passportRule.context = wordRegexp(passportRule.contextWords...)

	for _, rule := range nationalRules {
		if rule.wordBased {
			continue
		}

		for length := rule.minDigits; length <= rule.maxDigits && length < len(numericRules); length++ {
			numericRules[length] = append(numericRules[length], rule)
		}
	}
}
