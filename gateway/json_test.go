package gateway

import (
	"errors"
	"strings"
	"testing"

	redact "github.com/rezaulhreza/llm-redact-go"
)

func TestRedactJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "replaces a string value",
			body: `{"model":"claude-haiku-5-5","max_tokens":64,"messages":[{"role":"user","content":"mail me at user@example.com"}]}`,
			want: `{"model":"claude-haiku-5-5","max_tokens":64,"messages":[{"role":"user","content":"mail me at [EMAIL_1]"}]}`,
		},
		{
			name: "keeps key order and number text",
			body: `{"z":1.50,"a":1e10,"m":-0.0,"messages":[{"content":"user@example.com"}]}`,
			want: `{"z":1.50,"a":1e10,"m":-0.0,"messages":[{"content":"[EMAIL_1]"}]}`,
		},
		{
			name: "leaves request skip keys alone",
			body: `{"id":"user@example.com","model":"user@example.com","role":"user@example.com","type":"user@example.com","signature":"user@example.com","data":"user@example.com","encrypted_content":"user@example.com","media_type":"user@example.com","cache_control":{"user@example.com":true},"name":"user@example.com","item_id":"user@example.com","url":"user@example.com"}`,
			want: `{"id":"[EMAIL_1]","model":"user@example.com","role":"user@example.com","type":"user@example.com","signature":"user@example.com","data":"[EMAIL_1]","encrypted_content":"user@example.com","media_type":"[EMAIL_1]","cache_control":{"user@example.com":true},"name":"[EMAIL_1]","item_id":"[EMAIL_1]","url":"[EMAIL_1]"}`,
		},
		{
			name: "leaves a data URL alone",
			body: `{"source":{"url":"data:image/png;base64,user@example.com"}}`,
			want: `{"source":{"url":"data:image/png;base64,user@example.com"}}`,
		},
		{
			name: "object keys are not changed",
			body: `{"user@example.com":"plain"}`,
			want: `{"user@example.com":"plain"}`,
		},
		{
			name: "cross value rules apply",
			body: `{"question":"What is your security code?","answer":"123"}`,
			want: `{"question":"What is your security code?","answer":"[CARD_SECURITY_CODE_1]"}`,
		},
		{
			name: "arrays keep order",
			body: `{"prompt":["first user@example.com","second other@example.com"]}`,
			want: `{"prompt":["first [EMAIL_1]","second [EMAIL_2]"]}`,
		},
		{
			name: "a non string root is redacted",
			body: `"user@example.com"`,
			want: `"[EMAIL_1]"`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			session := redact.NewPolicy().Session()

			got, err := redactJSON([]byte(test.body), session)
			if err != nil {
				t.Fatalf("redactJSON() error = %v", err)
			}

			if string(got) != test.want {
				t.Errorf("redactJSON() = %s, want %s", got, test.want)
			}
		})
	}
}

func TestRedactJSONSameValueSameLabel(t *testing.T) {
	t.Parallel()

	session := redact.NewPolicy().Session()
	body := `{"a":"user@example.com","b":"user@example.com"}`

	got, err := redactJSON([]byte(body), session)
	if err != nil {
		t.Fatalf("redactJSON() error = %v", err)
	}

	const want = `{"a":"[EMAIL_1]","b":"[EMAIL_1]"}`
	if string(got) != want {
		t.Errorf("redactJSON() = %s, want %s", got, want)
	}
}

func TestRedactJSONBlocked(t *testing.T) {
	t.Parallel()

	session := redact.NewPolicy().Block(redact.GitHubToken).Session()
	body := `{"content":"token ghp_0123456789abcdefghijABCDEFGHIJ012345"}`

	_, err := redactJSON([]byte(body), session)

	var blocked *redact.BlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("redactJSON() error = %v, want *redact.BlockedError", err)
	}

	if len(blocked.Kinds) != 1 || blocked.Kinds[0] != redact.GitHubToken {
		t.Errorf("blocked kinds = %v, want [%s]", blocked.Kinds, redact.GitHubToken)
	}
}

func TestRedactJSONNotJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
	}{
		{name: "empty", body: ""},
		{name: "form data", body: "a=1&b=2"},
		{name: "trailing data", body: `{"a":1} extra`},
		{name: "truncated", body: `{"a":`},
		{name: "unquoted key", body: `{a:1}`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := redactJSON([]byte(test.body), redact.NewPolicy().Session())
			if !errors.Is(err, errNotJSON) {
				t.Errorf("redactJSON() error = %v, want errNotJSON", err)
			}
		})
	}
}

func TestRestoreJSON(t *testing.T) {
	t.Parallel()

	session := redact.NewPolicy().Session()
	if _, err := redactJSON([]byte(`{"content":"user@example.com"}`), session); err != nil {
		t.Fatalf("redactJSON() error = %v", err)
	}

	body := `{"id":"[EMAIL_1]","type":"text","content":[{"type":"text","text":"write to [EMAIL_1]"}],"signature":"[EMAIL_1]"}`
	want := `{"id":"[EMAIL_1]","type":"text","content":[{"type":"text","text":"write to user@example.com"}],"signature":"[EMAIL_1]"}`

	if got := string(restoreJSON([]byte(body), session)); got != want {
		t.Errorf("restoreJSON() = %s, want %s", got, want)
	}
}

func TestRestoreJSONUnknownLabel(t *testing.T) {
	t.Parallel()

	session := redact.NewPolicy().Session()

	body := `{"text":"[EMAIL_9]"}`
	want := `{"text":"[EMAIL_9]"}`

	if got := string(restoreJSON([]byte(body), session)); got != want {
		t.Errorf("restoreJSON() = %s, want %s", got, want)
	}
}

func TestRestoreJSONInvalid(t *testing.T) {
	t.Parallel()

	session := redact.NewPolicy().Session()

	body := `{"text":`
	if got := string(restoreJSON([]byte(body), session)); got != body {
		t.Errorf("restoreJSON() = %s, want %s", got, body)
	}
}

func TestAppendJSONString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "plain", in: "hello", want: `"hello"`},
		{name: "quote", in: `a"b`, want: `"a\"b"`},
		{name: "backslash", in: `a\b`, want: `"a\\b"`},
		{name: "newline", in: "a\nb", want: `"a\nb"`},
		{name: "tab", in: "a\tb", want: `"a\tb"`},
		{name: "control", in: "a\x01b", want: `"a\u0001b"`},
		{name: "unicode kept", in: "café", want: `"café"`},
		{name: "invalid utf8", in: "a\xffb", want: `"a\ufffdb"`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := string(appendJSONString(nil, test.in)); got != test.want {
				t.Errorf("appendJSONString(%q) = %s, want %s", test.in, got, test.want)
			}
		})
	}
}

func TestParseJSONDepthLimit(t *testing.T) {
	t.Parallel()

	body := strings.Repeat("[", maxJSONDepth+2) + strings.Repeat("]", maxJSONDepth+2)
	if _, err := parseJSON([]byte(body)); !errors.Is(err, errNotJSON) {
		t.Errorf("parseJSON() error = %v, want errNotJSON", err)
	}
}

func TestRedactJSONKeepsSkippedBytes(t *testing.T) {
	t.Parallel()

	body := `{"signature":"a\/b\u00e9\ud83d\ude00","content":"user@example.com"}`
	want := `{"signature":"a\/b\u00e9\ud83d\ude00","content":"[EMAIL_1]"}`

	got, err := redactJSON([]byte(body), redact.NewPolicy().Session())
	if err != nil {
		t.Fatalf("redactJSON() error = %v", err)
	}

	if string(got) != want {
		t.Errorf("redactJSON() = %s, want the signature bytes unchanged", got)
	}
}

func TestRedactJSONUnchangedIsByteIdentical(t *testing.T) {
	t.Parallel()

	body := []byte("{ \"text\" : \"caf\\u00e9\\/x\", \"number\": 1.50 }")

	got, err := redactJSON(body, redact.NewPolicy().Session())
	if err != nil {
		t.Fatalf("redactJSON() error = %v", err)
	}

	if string(got) != string(body) {
		t.Errorf("redactJSON() = %q, want the original bytes %q", got, body)
	}
}

func TestRedactJSONReencodesChangedStrings(t *testing.T) {
	t.Parallel()

	body := `{"text":"caf\u00e9 \ud83d\ude00 a\/b user@example.com"}`
	want := `{"text":"café 😀 a/b [EMAIL_1]"}`

	got, err := redactJSON([]byte(body), redact.NewPolicy().Session())
	if err != nil {
		t.Fatalf("redactJSON() error = %v", err)
	}

	if string(got) != want {
		t.Errorf("redactJSON() = %s, want %s", got, want)
	}
}

func TestRestoreJSONKeepsSkippedBytes(t *testing.T) {
	t.Parallel()

	session := redact.NewPolicy().Session()
	if _, err := redactJSON([]byte(`{"content":"user@example.com"}`), session); err != nil {
		t.Fatalf("redactJSON() error = %v", err)
	}

	body := `{"id":"m\u00e9","signature":"a\/b\ud83d\ude00","text":"[EMAIL_1]"}`
	want := `{"id":"m\u00e9","signature":"a\/b\ud83d\ude00","text":"user@example.com"}`

	if got := string(restoreJSON([]byte(body), session)); got != want {
		t.Errorf("restoreJSON() = %s, want %s", got, want)
	}
}

func TestRestoreJSONUnchangedIsByteIdentical(t *testing.T) {
	t.Parallel()

	body := []byte(`{ "text" : "caf\u00e9" }`)
	if got := string(restoreJSON(body, redact.NewPolicy().Session())); got != string(body) {
		t.Errorf("restoreJSON() = %q, want the original bytes %q", got, body)
	}
}

func TestRedactJSONRequestSkipRules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "metadata user id",
			body: `{"metadata":{"user_id":"sam@example.com"}}`,
			want: `{"metadata":{"user_id":"[EMAIL_1]"}}`,
		},
		{
			name: "top level data",
			body: `{"data":"my email is sam@example.com"}`,
			want: `{"data":"my email is [EMAIL_1]"}`,
		},
		{
			name: "base64 payload",
			body: `{"content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"c2FtQGV4YW1wbGUuY29t"}}]}`,
			want: `{"content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"c2FtQGV4YW1wbGUuY29t"}}]}`,
		},
		{
			name: "untyped source payload",
			body: `{"source":{"data":"sam@example.com"}}`,
			want: `{"source":{"data":"[EMAIL_1]"}}`,
		},
		{
			name: "redacted thinking",
			body: `{"type":"redacted_thinking","data":"sam@example.com"}`,
			want: `{"type":"redacted_thinking","data":"sam@example.com"}`,
		},
		{
			name: "cache control values",
			body: `{"cache_control":{"type":"ephemeral","data":"sam@example.com"}}`,
			want: `{"cache_control":{"type":"ephemeral","data":"sam@example.com"}}`,
		},
		{
			name: "opaque data url",
			body: `{"url":"data:image/png;base64,c2FtQGV4YW1wbGUuY29t"}`,
			want: `{"url":"data:image/png;base64,c2FtQGV4YW1wbGUuY29t"}`,
		},
		{
			name: "name and user",
			body: `{"name":"sam@example.com","user":"sam@example.com","request_id":"sam@example.com"}`,
			want: `{"name":"[EMAIL_1]","user":"[EMAIL_1]","request_id":"[EMAIL_1]"}`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := redactJSON([]byte(test.body), redact.NewPolicy().Session())
			if err != nil {
				t.Fatalf("redactJSON() error = %v", err)
			}

			if string(got) != test.want {
				t.Errorf("redactJSON() = %s, want %s", got, test.want)
			}
		})
	}
}
