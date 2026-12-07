package gateway

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

// attachmentEmail is the value that a readable attachment carries.
const attachmentEmail = "attach@example.com"

// decodeAttachment returns the text inside a base64 attachment or data URL.
func decodeAttachment(t *testing.T, value string) string {
	t.Helper()

	payload := value
	if strings.HasPrefix(value, "data:") {
		_, after, found := strings.Cut(value, ",")
		if !found {
			t.Fatalf("data URL has no comma: %s", value)
		}

		payload = after
	}

	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		t.Fatalf("DecodeString() error = %v", err)
	}

	return string(decoded)
}

func TestGatewayRedactsTextAttachments(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		path     string
		body     func(value string) string
		jsonPath []any
		media    string
	}{
		{
			name:     "anthropic document",
			path:     "/local/v1/messages",
			body:     func(value string) string { return anthropicDocument("text/plain", value) },
			jsonPath: []any{"messages", 0, "content", 0, "source", "data"},
			media:    "text/plain",
		},
		{
			name:     "chat file",
			path:     "/local/v1/chat/completions",
			body:     chatFile,
			jsonPath: []any{"messages", 0, "content", 0, "file", "file_data"},
			media:    "text/csv",
		},
		{
			name:     "responses file",
			path:     "/local/v1/responses",
			body:     responsesFile,
			jsonPath: []any{"input", 0, "content", 0, "file_data"},
			media:    "text/plain",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			gateway := newAttachmentGateway(t, fake, false)

			value := encodeDataURL(test.media, "my email is "+attachmentEmail)

			response, reply := post(t, gateway.Client(), gateway.URL+test.path, "application/json", []byte(test.body(value)))
			if response.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d, want 204, body = %s", response.StatusCode, reply)
			}

			sent := fake.lastCall(t).body
			got := attachmentAt(t, sent, test.jsonPath)

			if !strings.HasPrefix(got, "data:"+test.media+";base64,") {
				t.Errorf("attachment = %s, want the data URL prefix kept", got)
			}

			if decoded := decodeAttachment(t, got); decoded != "my email is [EMAIL_1]" {
				t.Errorf("decoded attachment = %q, want the redacted text", decoded)
			}

			if strings.Contains(string(sent), attachmentEmail) {
				t.Errorf("upstream body holds the address: %s", sent)
			}
		})
	}
}

func TestGatewayRedactsTextMediaTypes(t *testing.T) {
	t.Parallel()

	for _, media := range []string{"text/plain", "text/csv", "text/markdown", "application/json", "text/html"} {
		t.Run(media, func(t *testing.T) {
			t.Parallel()

			fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			gateway := newAttachmentGateway(t, fake, false)

			value := encodeDataURL(media, `{"email":"`+attachmentEmail+`"}`)

			response, _ := post(t, gateway.Client(), gateway.URL+"/local/v1/responses", "application/json", []byte(responsesFile(value)))
			if response.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d, want 204", response.StatusCode)
			}

			got := attachmentAt(t, fake.lastCall(t).body, []any{"input", 0, "content", 0, "file_data"})
			if decoded := decodeAttachment(t, got); !strings.Contains(decoded, "[EMAIL_1]") {
				t.Errorf("decoded attachment = %q, want the label", decoded)
			}
		})
	}
}

func TestGatewayRedactsAnthropicTextSource(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newAttachmentGateway(t, fake, false)

	body := `{"model":"claude-haiku-5-5","max_tokens":64,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"my email is ` + attachmentEmail + `"}}]}]}`

	response, reply := post(t, gateway.Client(), gateway.URL+"/local/v1/messages", "application/json", []byte(body))
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204, body = %s", response.StatusCode, reply)
	}

	sent := string(fake.lastCall(t).body)
	if !strings.Contains(sent, "my email is [EMAIL_1]") || strings.Contains(sent, attachmentEmail) {
		t.Errorf("upstream body = %s, want the redacted source text", sent)
	}
}
