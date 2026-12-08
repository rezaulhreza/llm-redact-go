package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// encodeBase64 returns the standard base64 form of text.
func encodeBase64(text string) string {
	return base64.StdEncoding.EncodeToString([]byte(text))
}

// encodeDataURL returns a data URL that carries text.
func encodeDataURL(media, text string) string {
	return "data:" + media + ";base64," + encodeBase64(text)
}

// anthropicDocument builds an Anthropic document block.
func anthropicDocument(media, value string) string {
	return `{"model":"claude-haiku-5-5","max_tokens":64,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"` + media + `","data":"` + value + `"}}]}]}`
}

// anthropicImage builds an Anthropic image block.
func anthropicImage(media, value string) string {
	return `{"model":"claude-haiku-5-5","max_tokens":64,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"` + media + `","data":"` + value + `"}}]}]}`
}

// chatImage builds a Chat Completions image_url block.
func chatImage(value string) string {
	return `{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + value + `"}}]}]}`
}

// chatFile builds a Chat Completions file block.
func chatFile(value string) string {
	return `{"model":"m","messages":[{"role":"user","content":[{"type":"file","file":{"filename":"report.pdf","file_data":"` + value + `"}}]}]}`
}

// responsesImage builds a Responses input_image block.
func responsesImage(value string) string {
	return `{"model":"m","input":[{"role":"user","content":[{"type":"input_image","image_url":"` + value + `"}]}]}`
}

// responsesFile builds a Responses input_file block.
func responsesFile(value string) string {
	return `{"model":"m","input":[{"role":"user","content":[{"type":"input_file","filename":"report.pdf","file_data":"` + value + `"}]}]}`
}

// attachmentCase is one provider shape that carries an attachment.
type attachmentCase struct {
	name      string
	path      string
	body      func(value string) string
	jsonPath  []any
	blockKind string
	rawBase64 bool
}

// attachmentCases lists every shape that must be refused by default.
var attachmentCases = []attachmentCase{
	{
		name:      "anthropic document",
		path:      "/local/v1/messages",
		body:      func(value string) string { return anthropicDocument("application/pdf", value) },
		jsonPath:  []any{"messages", 0, "content", 0, "source", "data"},
		blockKind: "base64 document",
		rawBase64: true,
	},
	{
		name:      "anthropic image",
		path:      "/local/v1/messages",
		body:      func(value string) string { return anthropicImage("image/png", value) },
		jsonPath:  []any{"messages", 0, "content", 0, "source", "data"},
		blockKind: "base64 image",
		rawBase64: true,
	},
	{
		name:      "chat image url",
		path:      "/local/v1/chat/completions",
		body:      chatImage,
		jsonPath:  []any{"messages", 0, "content", 0, "image_url", "url"},
		blockKind: "data URL",
	},
	{
		name:      "chat file",
		path:      "/local/v1/chat/completions",
		body:      chatFile,
		jsonPath:  []any{"messages", 0, "content", 0, "file", "file_data"},
		blockKind: "file",
	},
	{
		name:      "responses image",
		path:      "/local/v1/responses",
		body:      responsesImage,
		jsonPath:  []any{"input", 0, "content", 0, "image_url"},
		blockKind: "data URL",
	},
	{
		name:      "responses file",
		path:      "/local/v1/responses",
		body:      responsesFile,
		jsonPath:  []any{"input", 0, "content", 0, "file_data"},
		blockKind: "file",
	},
	{
		name:      "responses raw file",
		path:      "/local/v1/responses",
		body:      responsesFile,
		jsonPath:  []any{"input", 0, "content", 0, "file_data"},
		blockKind: "file",
		rawBase64: true,
	},
}

// attachmentValue returns an opaque attachment for a case.
func attachmentValue(test attachmentCase) string {
	if test.rawBase64 {
		return encodeBase64("private")
	}

	return encodeDataURL("application/pdf", "private")
}

// jsonAt returns the value at a path in a JSON body.
func jsonAt(t *testing.T, body []byte, path []any) any {
	t.Helper()

	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		t.Fatalf("Unmarshal() error = %v, body = %s", err, body)
	}

	current := root

	for _, step := range path {
		switch key := step.(type) {
		case string:
			object, ok := current.(map[string]any)
			if !ok {
				t.Fatalf("path step %q is not in an object: %v", key, current)
			}

			current = object[key]
		case int:
			array, ok := current.([]any)
			if !ok || key >= len(array) {
				t.Fatalf("path step %d is not in an array: %v", key, current)
			}

			current = array[key]
		}
	}

	return current
}

// attachmentAt returns the attachment string at a path.
func attachmentAt(t *testing.T, body []byte, path []any) string {
	t.Helper()

	value, ok := jsonAt(t, body, path).(string)
	if !ok {
		t.Fatalf("the attachment at %v is not a string", path)
	}

	return value
}

// newAttachmentGateway starts a gateway in front of a fake provider.
func newAttachmentGateway(t *testing.T, fake *fakeUpstream, allow bool) *httptest.Server {
	t.Helper()

	proxy, err := New(Config{
		Upstreams:        map[string]string{"local": fake.server.URL},
		Policy:           redact.NewPolicy(),
		AllowAttachments: allow,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	server := httptest.NewServer(proxy)
	t.Cleanup(server.Close)

	return server
}

func TestGatewayBlocksAttachments(t *testing.T) {
	t.Parallel()

	for _, test := range attachmentCases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			gateway := newAttachmentGateway(t, fake, false)

			value := attachmentValue(test)

			response, reply := post(t, gateway.Client(), gateway.URL+test.path, "application/json", []byte(test.body(value)))

			if response.StatusCode != http.StatusUnsupportedMediaType {
				t.Fatalf("status = %d, want 415, body = %s", response.StatusCode, reply)
			}

			if fake.callCount() != 0 {
				t.Error("the upstream was called with an attachment")
			}

			for _, want := range []string{test.blockKind, "attachments: allow"} {
				if !strings.Contains(string(reply), want) {
					t.Errorf("reply = %s, want %q", reply, want)
				}
			}
		})
	}
}

func TestGatewayAllowsAttachments(t *testing.T) {
	t.Parallel()

	for _, test := range attachmentCases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			gateway := newAttachmentGateway(t, fake, true)

			value := attachmentValue(test)
			response, _ := post(t, gateway.Client(), gateway.URL+test.path, "application/json", []byte(test.body(value)))

			if response.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d, want 204", response.StatusCode)
			}

			if sent := string(fake.lastCall(t).body); !strings.Contains(sent, value) {
				t.Errorf("upstream body = %s, want the attachment unchanged", sent)
			}
		})
	}
}

func TestGatewayPassesAttachmentReferences(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newAttachmentGateway(t, fake, false)

	body := `{"model":"m","input":[{"role":"user","content":[{"type":"input_image","image_url":"https://example.com/a.png"},{"type":"input_file","file_id":"file-abc"}]}]}`

	response, reply := post(t, gateway.Client(), gateway.URL+"/local/v1/responses", "application/json", []byte(body))
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204, body = %s", response.StatusCode, reply)
	}

	sent := string(fake.lastCall(t).body)
	for _, reference := range []string{"https://example.com/a.png", "file-abc"} {
		if !strings.Contains(sent, reference) {
			t.Errorf("upstream body = %s, want %s kept", sent, reference)
		}
	}
}

func TestGatewayLogsAttachmentCount(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	proxy, err := New(Config{
		Upstreams:        map[string]string{"local": fake.server.URL},
		Policy:           redact.NewPolicy(),
		AllowAttachments: true,
		Logger:           slog.New(slog.NewJSONHandler(&logs, nil)),
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	done := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.ServeHTTP(w, r)
		close(done)
	}))
	t.Cleanup(server.Close)

	value := encodeDataURL("application/pdf", "private")

	response, _ := post(t, server.Client(), server.URL+"/local/v1/responses", "application/json", []byte(responsesFile(value)))
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.StatusCode)
	}

	<-done

	var line map[string]any
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatalf("Unmarshal() error = %v, log = %q", err, logs.String())
	}

	if line["attachments"] != float64(1) {
		t.Errorf("attachments = %v, want 1", line["attachments"])
	}
}

func TestGatewayKeepsAllowedAttachmentBytes(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newAttachmentGateway(t, fake, true)

	value := encodeDataURL("application/pdf", "private")

	response, _ := post(t, gateway.Client(), gateway.URL+"/local/v1/responses", "application/json", []byte(responsesFile(value)))
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.StatusCode)
	}

	if got := attachmentAt(t, fake.lastCall(t).body, []any{"input", 0, "content", 0, "file_data"}); got != value {
		t.Errorf("attachment = %q, want the exact original bytes", got)
	}
}

func TestGatewayBlocksInputAudio(t *testing.T) {
	t.Parallel()

	audio := `{"model":"m","messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"` + encodeBase64("audio") + `","format":"wav"}}]}]}`

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newAttachmentGateway(t, fake, false)

	response, reply := post(t, gateway.Client(), gateway.URL+"/local/v1/chat/completions", "application/json", []byte(audio))
	if response.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415, body = %s", response.StatusCode, reply)
	}

	if fake.callCount() != 0 {
		t.Error("the upstream was called with audio")
	}

	if !strings.Contains(string(reply), "audio") {
		t.Errorf("reply = %s, want the audio kind", reply)
	}

	allowing := newAttachmentGateway(t, fake, true)

	response, _ = post(t, allowing.Client(), allowing.URL+"/local/v1/chat/completions", "application/json", []byte(audio))
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("allow status = %d, want 204", response.StatusCode)
	}

	if sent := string(fake.lastCall(t).body); !strings.Contains(sent, encodeBase64("audio")) {
		t.Errorf("upstream body = %s, want the audio unchanged", sent)
	}
}

func TestGatewayDataPrefixMessageIsRedacted(t *testing.T) {
	t.Parallel()

	messages := []string{
		"Data: my email is " + attachmentEmail,
		"data: my email is " + attachmentEmail,
		"data:text/plain,my email is " + attachmentEmail,
	}

	for _, message := range messages {
		for _, allow := range []bool{false, true} {
			name := message + "/allow=" + strconv.FormatBool(allow)

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusNoContent)
				})
				gateway := newAttachmentGateway(t, fake, allow)

				body := `{"model":"m","messages":[{"role":"user","content":"` + message + `"}]}`

				response, reply := post(t, gateway.Client(), gateway.URL+"/local/v1/chat/completions", "application/json", []byte(body))
				if response.StatusCode != http.StatusNoContent {
					t.Fatalf("status = %d, want 204, body = %s", response.StatusCode, reply)
				}

				sent := string(fake.lastCall(t).body)
				if strings.Contains(sent, attachmentEmail) || !strings.Contains(sent, "[EMAIL_1]") {
					t.Errorf("upstream body = %s, want the address redacted as text", sent)
				}
			})
		}
	}
}
