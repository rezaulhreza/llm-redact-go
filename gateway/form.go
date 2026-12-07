package gateway

import (
	"net/url"
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// formPair is one field of a form body, kept in the order it arrived.
type formPair struct {
	key      string
	value    string
	hasValue bool
}

// redactForm redacts every form value. A form value can hold an address, and
// a security code can be answered in a later field, so the values go through
// one Turns call in document order.
func redactForm(data []byte, session *redact.Session) ([]byte, error) {
	pairs, err := parseForm(string(data))
	if err != nil {
		return nil, err
	}

	values := make([]string, len(pairs))
	for index, pair := range pairs {
		values[index] = pair.value
	}

	redacted, err := session.Turns(values)
	if err != nil {
		return nil, err
	}

	changed := false

	for index := range pairs {
		if redacted[index] != pairs[index].value {
			pairs[index].value = redacted[index]

			changed = true
		}
	}

	if !changed {
		return data, nil
	}

	return []byte(encodeForm(pairs)), nil
}

// parseForm splits a form body without losing its order. The standard parser
// returns a map, which would make cross-field rules depend on chance.
func parseForm(raw string) ([]formPair, error) {
	if raw == "" {
		return nil, nil
	}

	segments := strings.Split(raw, "&")
	pairs := make([]formPair, 0, len(segments))

	for _, segment := range segments {
		rawKey, rawValue, hasValue := strings.Cut(segment, "=")

		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			return nil, err
		}

		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			return nil, err
		}

		pairs = append(pairs, formPair{key: key, value: value, hasValue: hasValue})
	}

	return pairs, nil
}

// encodeForm writes a form body back in its original order.
func encodeForm(pairs []formPair) string {
	var builder strings.Builder

	for index, pair := range pairs {
		if index > 0 {
			builder.WriteByte('&')
		}

		builder.WriteString(url.QueryEscape(pair.key))

		if pair.hasValue {
			builder.WriteByte('=')
			builder.WriteString(url.QueryEscape(pair.value))
		}
	}

	return builder.String()
}

// uninspectableError reports a body that the gateway cannot read.
type uninspectableError struct {
	media string
}

// Error returns a message that names the media type.
func (err *uninspectableError) Error() string {
	if err.media == "" {
		return "the request body cannot be inspected as text, JSON or a form"
	}

	return "the request body cannot be inspected as " + err.media
}
