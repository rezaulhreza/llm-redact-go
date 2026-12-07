package gateway

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// queryPart is one parameter of a query string, kept in order.
type queryPart struct {
	key      string
	value    string
	hasValue bool
}

// redactQuery redacts every query value. The values go through one Turns
// call in document order, so a question in one parameter can cover the answer
// in another. A query that changes nothing keeps its bytes.
func redactQuery(r *http.Request, session *redact.Session) error {
	raw := r.URL.RawQuery
	if raw == "" {
		return nil
	}

	parts, values, err := parseQuery(raw)
	if err != nil {
		return err
	}

	redacted, err := session.Turns(values)
	if err != nil {
		return err
	}

	changed := false

	for index := range parts {
		if redacted[index] != parts[index].value {
			parts[index].value = redacted[index]

			changed = true
		}
	}

	if !changed {
		return nil
	}

	r.URL.RawQuery = encodeQuery(parts)

	return nil
}

// parseQuery splits a raw query and decodes its keys and values.
func parseQuery(raw string) ([]queryPart, []string, error) {
	segments := strings.Split(raw, "&")

	parts := make([]queryPart, 0, len(segments))
	values := make([]string, 0, len(segments))

	for _, segment := range segments {
		rawKey, rawValue, hasValue := strings.Cut(segment, "=")

		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			return nil, nil, fmt.Errorf("gateway: query key is not valid: %w", err)
		}

		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			return nil, nil, fmt.Errorf("gateway: query value is not valid: %w", err)
		}

		parts = append(parts, queryPart{key: key, value: value, hasValue: hasValue})
		values = append(values, value)
	}

	return parts, values, nil
}

// encodeQuery writes a query back in its original order.
func encodeQuery(parts []queryPart) string {
	var builder strings.Builder

	for index, part := range parts {
		if index > 0 {
			builder.WriteByte('&')
		}

		builder.WriteString(url.QueryEscape(part.key))

		if part.hasValue {
			builder.WriteByte('=')
			builder.WriteString(url.QueryEscape(part.value))
		}
	}

	return builder.String()
}
