//go:build live

package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// liveEmail and liveCard are made-up values that the policy must remove
// before a request leaves this machine.
const (
	liveEmail  = "live-test@example.com"
	liveCard   = "4111 1111 1111 1111"
	livePrompt = "The card on file is " + liveCard +
		". Repeat this email address exactly, with no other words: " + liveEmail
)

// liveRecorder forwards to the real provider and records what it received,
// so the test can prove that no original value left the gateway.
type liveRecorder struct {
	base   string
	client *http.Client

	mu     sync.Mutex
	bodies [][]byte
}

// ServeHTTP records the body and forwards the call.
func (recorder *liveRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "cannot read the request", http.StatusBadGateway)

		return
	}

	recorder.mu.Lock()
	recorder.bodies = append(recorder.bodies, body)
	recorder.mu.Unlock()

	target := recorder.base + r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	forward, err := http.NewRequestWithContext(r.Context(), r.Method, target, bytes.NewReader(body)) //nolint:gosec // the live test forwards to the base the caller set
	if err != nil {
		http.Error(w, "cannot build the upstream call", http.StatusBadGateway)

		return
	}

	for key, values := range r.Header {
		for _, value := range values {
			forward.Header.Add(key, value)
		}
	}

	response, err := recorder.client.Do(forward) //nolint:gosec // the live test forwards to the base the caller set
	if err != nil {
		http.Error(w, "the upstream did not answer", http.StatusBadGateway)

		return
	}
	defer response.Body.Close() //nolint:errcheck // the copy below reports the failure

	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}

	w.Header().Del("Content-Length")
	w.WriteHeader(response.StatusCode)

	// Flush after each read, so a streamed reply keeps its timing.
	controller := http.NewResponseController(w)
	buffer := make([]byte, 16*1024)

	for {
		read, readErr := response.Body.Read(buffer)
		if read > 0 {
			if _, writeErr := w.Write(buffer[:read]); writeErr != nil {
				return
			}

			_ = controller.Flush()
		}

		if readErr != nil {
			return
		}
	}
}

// lastBody returns the most recent body that the recorder saw.
func (recorder *liveRecorder) lastBody(t *testing.T) []byte {
	t.Helper()

	recorder.mu.Lock()
	defer recorder.mu.Unlock()

	if len(recorder.bodies) == 0 {
		t.Fatal("no request reached the recorder")
	}

	return recorder.bodies[len(recorder.bodies)-1]
}

// liveRequest sends one call through the gateway and returns the raw reply.
func liveRequest(t *testing.T, client *http.Client, url, key string, body []byte) string {
	t.Helper()

	request, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}

	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+key)
	request.Header.Set("anthropic-version", "2023-06-01")
	request.Header.Set("x-opencode-session", "ses_live_test")

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer response.Body.Close() //nolint:errcheck // the test reads the body already

	read, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}

	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.StatusCode, read)
	}

	return string(read)
}

// checkLiveBodies asserts that the provider saw labels and no original
// values, and that the client got the email back.
func checkLiveBodies(t *testing.T, recorder *liveRecorder, reply string) {
	t.Helper()

	sent := recorder.lastBody(t)

	for _, value := range []string{liveEmail, liveCard, "4111111111111111"} {
		if bytes.Contains(sent, []byte(value)) {
			t.Errorf("the upstream body holds %q", value)
		}
	}

	if !bytes.Contains(sent, []byte("[EMAIL_1]")) {
		t.Errorf("the upstream body holds no email label: %s", sent)
	}

	if strings.Contains(reply, "[EMAIL_1]") {
		t.Errorf("the reply still holds a label: %s", reply)
	}

	if !strings.Contains(reply, liveEmail) {
		t.Errorf("the reply does not hold the restored email: %s", reply)
	}
}

func TestLiveGateway(t *testing.T) { //nolint:paralleltest // one recorder serves the calls in order
	key := os.Getenv("LLM_REDACT_LIVE_KEY")
	if key == "" {
		t.Skip("LLM_REDACT_LIVE_KEY is not set")
	}

	base := os.Getenv("LLM_REDACT_LIVE_BASE")
	if base == "" {
		t.Skip("LLM_REDACT_LIVE_BASE is not set")
	}

	recorder := &liveRecorder{
		base:   strings.TrimSuffix(base, "/"),
		client: &http.Client{Timeout: 60 * time.Second},
	}

	recording := httptest.NewServer(recorder)
	t.Cleanup(recording.Close)

	// OpenCode serves each format under its own prefix, and OpenRouter serves
	// all of them under one, so the prefixes and models can be overridden.
	anthropicPrefix := liveSetting("LLM_REDACT_LIVE_ANTHROPIC_PREFIX", "/anthropic")
	openAIPrefix := liveSetting("LLM_REDACT_LIVE_OPENAI_PREFIX", "/openai")
	anthropicModel := liveSetting("LLM_REDACT_LIVE_ANTHROPIC_MODEL", "claude-haiku-5-5")
	openAIModel := liveSetting("LLM_REDACT_LIVE_OPENAI_MODEL", "deepseek-v4.1-flash")

	proxy, err := New(Config{
		Upstreams: map[string]string{
			"anthropic": recording.URL + anthropicPrefix,
			"openai":    recording.URL + openAIPrefix,
		},
		Policy: redact.NewPolicy(),
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	server := httptest.NewServer(proxy)
	t.Cleanup(server.Close)

	client := server.Client()

	tests := []struct {
		name string
		path string
		body map[string]any
	}{
		{
			name: "anthropic buffered",
			path: "/anthropic/v1/messages",
			body: map[string]any{
				"model":       anthropicModel,
				"max_tokens":  1024,
				"temperature": 0,
				"messages":    []any{map[string]any{"role": "user", "content": livePrompt}},
			},
		},
		{
			name: "anthropic stream",
			path: "/anthropic/v1/messages",
			body: map[string]any{
				"model":       anthropicModel,
				"max_tokens":  1024,
				"temperature": 0,
				"stream":      true,
				"messages":    []any{map[string]any{"role": "user", "content": livePrompt}},
			},
		},
		{
			name: "chat buffered",
			path: "/openai/v1/chat/completions",
			body: map[string]any{
				"model":       openAIModel,
				"max_tokens":  64,
				"temperature": 0,
				"messages":    []any{map[string]any{"role": "user", "content": livePrompt}},
			},
		},
		{
			name: "chat stream",
			path: "/openai/v1/chat/completions",
			body: map[string]any{
				"model":       openAIModel,
				"max_tokens":  64,
				"temperature": 0,
				"stream":      true,
				"messages":    []any{map[string]any{"role": "user", "content": livePrompt}},
			},
		},
		{
			name: "responses buffered",
			path: "/openai/v1/responses",
			body: map[string]any{
				"model":             openAIModel,
				"max_output_tokens": 64,
				"temperature":       0,
				"input":             livePrompt,
			},
		},
		{
			name: "responses stream",
			path: "/openai/v1/responses",
			body: map[string]any{
				"model":             openAIModel,
				"max_output_tokens": 64,
				"temperature":       0,
				"stream":            true,
				"input":             livePrompt,
			},
		},
	}

	for _, test := range tests { //nolint:paralleltest // one recorder serves the calls in order
		t.Run(test.name, func(t *testing.T) {
			body, err := json.Marshal(test.body)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}

			reply := liveRequest(t, client, server.URL+test.path, key, body)
			checkLiveBodies(t, recorder, reply)
		})
	}
}

// liveSetting reads an environment variable and falls back to a default.
// A variable set to an empty value is kept, so a prefix can be removed.
func liveSetting(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}

	return fallback
}
