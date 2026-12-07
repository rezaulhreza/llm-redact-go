package gateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	neturl "net/url"
	"strings"
	"sync"
	"testing"
	"time"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// githubToken is a made-up token that passes the detector.
const githubToken = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"

// upstreamCall records what the fake upstream received.
type upstreamCall struct {
	method  string
	path    string
	query   string
	headers http.Header
	body    []byte
}

// fakeUpstream is a provider that records its calls and answers with a fixed
// reply.
type fakeUpstream struct {
	server *httptest.Server
	mu     sync.Mutex
	calls  []upstreamCall
	reply  func(w http.ResponseWriter, r *http.Request)
}

// newFakeUpstream starts a fake provider with a path prefix.
func newFakeUpstream(t *testing.T, reply func(http.ResponseWriter, *http.Request)) *fakeUpstream {
	t.Helper()

	fake := &fakeUpstream{reply: reply}
	fake.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)

		fake.mu.Lock()
		fake.calls = append(fake.calls, upstreamCall{
			method:  r.Method,
			path:    r.URL.Path,
			query:   r.URL.RawQuery,
			headers: r.Header.Clone(),
			body:    body,
		})
		fake.mu.Unlock()

		fake.reply(w, r)
	}))
	t.Cleanup(fake.server.Close)

	return fake
}

// lastCall returns the most recent call.
func (fake *fakeUpstream) lastCall(t *testing.T) upstreamCall {
	t.Helper()

	fake.mu.Lock()
	defer fake.mu.Unlock()

	if len(fake.calls) == 0 {
		t.Fatal("the upstream was not called")
	}

	return fake.calls[len(fake.calls)-1]
}

// callCount returns how many calls the upstream saw.
func (fake *fakeUpstream) callCount() int {
	fake.mu.Lock()
	defer fake.mu.Unlock()

	return len(fake.calls)
}

// newTestGateway starts a gateway in front of the route map.
func newTestGateway(t *testing.T, policy *redact.Policy, routes map[string]string) *httptest.Server {
	t.Helper()

	gateway, err := New(Config{
		Upstreams: routes,
		Policy:    policy,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	server := httptest.NewServer(gateway)
	t.Cleanup(server.Close)

	return server
}

// post sends one request and returns the response body.
func post(t *testing.T, client *http.Client, url, contentType string, body []byte) (*http.Response, []byte) {
	t.Helper()

	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequestWithContext() error = %v", err)
	}

	request.Header.Set("Content-Type", contentType)

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer response.Body.Close() //nolint:errcheck // the test reads the body already

	read, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}

	return response, read
}

func TestGatewayRoutesAndRedactsRequest(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	body := `{"model":"claude-haiku-5-5","max_tokens":64,"messages":[{"role":"user","content":"my email is user@example.com"}]}`
	response, reply := post(t, gateway.Client(), gateway.URL+"/anthropic/v1/messages?beta=true", "application/json", []byte(body))

	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusOK)
	}

	if string(reply) != `{"ok":true}` {
		t.Errorf("reply = %s, want the upstream body", reply)
	}

	call := fake.lastCall(t)
	if call.method != http.MethodPost {
		t.Errorf("upstream method = %s, want POST", call.method)
	}

	if call.path != "/v1/messages" {
		t.Errorf("upstream path = %s, want /v1/messages", call.path)
	}

	if call.query != "beta=true" {
		t.Errorf("upstream query = %s, want beta=true", call.query)
	}

	if strings.Contains(string(call.body), "user@example.com") {
		t.Errorf("upstream body holds the original email: %s", call.body)
	}

	if !strings.Contains(string(call.body), "[EMAIL_1]") {
		t.Errorf("upstream body does not hold the label: %s", call.body)
	}
}

func TestGatewayKeepsUpstreamPathPrefix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		prefix  string
		request string
		want    string
	}{
		{name: "prefix", prefix: "/api", request: "/openrouter/v1/chat/completions", want: "/api/v1/chat/completions"},
		{name: "prefix with trailing slash", prefix: "/api/", request: "/openrouter/v1/chat/completions", want: "/api/v1/chat/completions"},
		{name: "no prefix", prefix: "", request: "/openrouter/v1/chat/completions", want: "/v1/chat/completions"},
		{name: "route only", prefix: "/api", request: "/openrouter", want: "/api/"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openrouter": fake.server.URL + test.prefix})

			response, _ := post(t, gateway.Client(), gateway.URL+test.request, "application/json", []byte(`{}`))
			if response.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNoContent)
			}

			if got := fake.lastCall(t).path; got != test.want {
				t.Errorf("upstream path = %s, want %s", got, test.want)
			}
		})
	}
}

func TestGatewayForwardsHeaders(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, gateway.URL+"/anthropic/v1/messages", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("NewRequestWithContext() error = %v", err)
	}

	headers := map[string]string{
		"Authorization":            "Bearer secret-token",
		"x-api-key":                "api-key-value",
		"anthropic-beta":           "oauth-2025-04-20",
		"anthropic-version":        "2023-06-01",
		"x-claude-code-session-id": "session-value",
		"X-Custom":                 "kept",
	}

	for key, value := range headers {
		request.Header.Set(key, value)
	}

	response, err := gateway.Client().Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}

	_ = response.Body.Close()

	received := fake.lastCall(t).headers
	for key, want := range headers {
		if got := received.Get(key); got != want {
			t.Errorf("upstream header %s = %q, want %q", key, got, want)
		}
	}

	if got := received.Get("Accept-Encoding"); got != "identity" {
		t.Errorf("upstream Accept-Encoding = %q, want identity", got)
	}
}

func TestGatewayUnknownRoute(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	response, body := post(t, gateway.Client(), gateway.URL+"/missing/v1/messages", "application/json", []byte(`{}`))
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNotFound)
	}

	if fake.callCount() != 0 {
		t.Error("the upstream was called for an unknown route")
	}

	var parsed gatewayError
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("Unmarshal() error = %v, body = %s", err, body)
	}

	if parsed.Error.Code != "llm_redact_unknown_route" {
		t.Errorf("error code = %q, want llm_redact_unknown_route", parsed.Error.Code)
	}

	if !strings.Contains(parsed.Error.Message, `"missing"`) {
		t.Errorf("error message = %q, want the route name", parsed.Error.Message)
	}
}

func TestGatewayBodyTooLarge(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	gateway, err := New(Config{
		Upstreams:    map[string]string{"anthropic": fake.server.URL},
		Policy:       redact.NewPolicy(),
		MaxBodyBytes: 10,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	server := httptest.NewServer(gateway)
	t.Cleanup(server.Close)

	response, body := post(t, server.Client(), server.URL+"/anthropic/v1/messages", "application/json", []byte(`{"content":"too long"}`))
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusRequestEntityTooLarge)
	}

	if fake.callCount() != 0 {
		t.Error("the upstream was called for a body over the limit")
	}

	if !strings.Contains(string(body), "larger than the gateway limit") {
		t.Errorf("body = %s, want a message about the limit", body)
	}
}

func TestGatewayBlocked(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		path   string
		isAnth bool
	}{
		{name: "anthropic messages", path: "/anthropic/v1/messages", isAnth: true},
		{name: "chat completions", path: "/openai/v1/chat/completions", isAnth: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			gateway := newTestGateway(t, redact.NewPolicy().Block(redact.GitHubToken), map[string]string{
				"anthropic": fake.server.URL,
				"openai":    fake.server.URL,
			})

			response, body := post(t, gateway.Client(), gateway.URL+test.path, "application/json", []byte(`{"content":"token `+githubToken+`"}`))
			if response.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusBadRequest)
			}

			if fake.callCount() != 0 {
				t.Error("the upstream was called for a blocked request")
			}

			if got := response.Header.Get("X-LLM-Redact"); got != "blocked" {
				t.Errorf("X-LLM-Redact = %q, want blocked", got)
			}

			if strings.Contains(string(body), githubToken) {
				t.Errorf("the blocked reply holds the token: %s", body)
			}

			if test.isAnth {
				checkAnthropicBlocked(t, body)
			} else {
				checkOpenAIBlocked(t, body)
			}
		})
	}
}

func TestGatewayRedactsEveryEndpoint(t *testing.T) {
	t.Parallel()

	paths := []string{
		"/local/v1/messages",
		"/local/v1/messages/count_tokens",
		"/local/v1/chat/completions",
		"/local/v1/completions",
		"/local/v1/responses",
		"/local/v1/embeddings",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"local": fake.server.URL})

			body := []byte(`{"input":"user@example.com","prompt":"user@example.com","messages":[{"content":"user@example.com"}]}`)
			post(t, gateway.Client(), gateway.URL+path, "application/json", body)

			sent := string(fake.lastCall(t).body)
			if strings.Contains(sent, "user@example.com") {
				t.Errorf("upstream body holds the address: %s", sent)
			}

			if !strings.Contains(sent, "[EMAIL_1]") {
				t.Errorf("upstream body holds no label: %s", sent)
			}
		})
	}
}

func TestGatewayRedactsTextBody(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"local": fake.server.URL})

	const body = "my email is user@example.com"
	post(t, gateway.Client(), gateway.URL+"/local/v1/complete", "text/plain; charset=utf-8", []byte(body))

	sent := string(fake.lastCall(t).body)
	if sent != "my email is [EMAIL_1]" {
		t.Errorf("upstream body = %q, want the redacted text", sent)
	}

	if got := fake.lastCall(t).headers.Get("Content-Encoding"); got != "" {
		t.Errorf("upstream Content-Encoding = %q, want none", got)
	}
}

func TestGatewayRedactsFormBody(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"local": fake.server.URL})

	const body = "note=hello+world&email=user%40example.com&empty=&flag"
	post(t, gateway.Client(), gateway.URL+"/local/v1/complete", "application/x-www-form-urlencoded", []byte(body))

	sent := string(fake.lastCall(t).body)

	const want = "note=hello+world&email=%5BEMAIL_1%5D&empty=&flag"

	if sent != want {
		t.Errorf("upstream body = %q, want %q", sent, want)
	}
}

func TestGatewayRefusesUninspectableBody(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		contentType string
		body        string
	}{
		{name: "multipart", contentType: "multipart/form-data; boundary=x", body: "--x\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nuser@example.com\r\n--x--\r\n"},
		{name: "octet stream", contentType: "application/octet-stream", body: "user@example.com"},
		{name: "invalid json", contentType: "application/json", body: `{"email":`},
		{name: "json with trailing data", contentType: "application/json", body: `{"email":"user@example.com"} extra`},
		{name: "no content type", contentType: "", body: "user@example.com"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"local": fake.server.URL})

			response, reply := post(t, gateway.Client(), gateway.URL+"/local/v1/complete", test.contentType, []byte(test.body))
			if response.StatusCode != http.StatusUnsupportedMediaType {
				t.Fatalf("status = %d, want 415, body = %s", response.StatusCode, reply)
			}

			if fake.callCount() != 0 {
				t.Error("the upstream was called for a body the gateway cannot inspect")
			}
		})
	}
}

func TestGatewayAllowsUninspectableBody(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	proxy, err := New(Config{
		Upstreams:          map[string]string{"local": fake.server.URL},
		Policy:             redact.NewPolicy(),
		AllowUninspectable: true,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	server := httptest.NewServer(proxy)
	t.Cleanup(server.Close)

	const body = "user@example.com"

	response, _ := post(t, server.Client(), server.URL+"/local/v1/complete", "application/octet-stream", []byte(body))
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.StatusCode)
	}

	if got := string(fake.lastCall(t).body); got != body {
		t.Errorf("upstream body = %q, want it unchanged", got)
	}
}

func TestGatewayRedactsJSONWithoutContentType(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"local": fake.server.URL})

	post(t, gateway.Client(), gateway.URL+"/local/v1/complete", "", []byte(`{"content":"user@example.com"}`))

	if got := string(fake.lastCall(t).body); !strings.Contains(got, "[EMAIL_1]") {
		t.Errorf("upstream body = %q, want the label", got)
	}
}

func TestGatewayEmptyBodyPasses(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"local": fake.server.URL})

	response, _ := post(t, gateway.Client(), gateway.URL+"/local/v1/complete", "", nil)
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.StatusCode)
	}

	if got := len(fake.lastCall(t).body); got != 0 {
		t.Errorf("upstream body = %d bytes, want empty", got)
	}
}

func TestGatewayGzipRequest(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	var compressed bytes.Buffer

	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte(`{"content":"user@example.com"}`)); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, gateway.URL+"/anthropic/v1/messages", &compressed)
	if err != nil {
		t.Fatalf("NewRequestWithContext() error = %v", err)
	}

	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("Content-Type", "application/json")

	response, err := gateway.Client().Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}

	_ = response.Body.Close()

	call := fake.lastCall(t)
	if got := call.headers.Get("Content-Encoding"); got != "" {
		t.Errorf("upstream Content-Encoding = %q, want none", got)
	}

	if strings.Contains(string(call.body), "user@example.com") {
		t.Errorf("upstream body holds the original email: %s", call.body)
	}

	if !strings.Contains(string(call.body), "[EMAIL_1]") {
		t.Errorf("upstream body does not hold the label: %s", call.body)
	}
}

func TestGatewayClientCancel(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	canceled := make(chan struct{})

	var once sync.Once

	fake := newFakeUpstream(t, func(_ http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(started) })

		<-r.Context().Done()
		close(canceled)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	ctx, cancel := context.WithCancel(context.Background())

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, gateway.URL+"/anthropic/v1/messages", strings.NewReader(`{"content":"hello"}`))
	if err != nil {
		t.Fatalf("NewRequestWithContext() error = %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)

		response, err := gateway.Client().Do(request)
		if err == nil {
			_ = response.Body.Close()
		}
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream did not start")
	}

	cancel()

	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream context was not cancelled")
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the client call did not return")
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{name: "no policy", cfg: Config{Upstreams: map[string]string{"a": "https://example.com"}}, want: "policy"},
		{name: "no upstreams", cfg: Config{Policy: redact.NewPolicy()}, want: "upstream"},
		{name: "bad scheme", cfg: Config{Upstreams: map[string]string{"a": "ftp://example.com"}, Policy: redact.NewPolicy()}, want: "http"},
		{name: "no host", cfg: Config{Upstreams: map[string]string{"a": "https://"}, Policy: redact.NewPolicy()}, want: "host"},
		{name: "credential", cfg: Config{Upstreams: map[string]string{"a": "https://user:pass@example.com"}, Policy: redact.NewPolicy()}, want: "credential"},
		{name: "query", cfg: Config{Upstreams: map[string]string{"a": "https://example.com?x=1"}, Policy: redact.NewPolicy()}, want: "query"},
		{name: "route with slash", cfg: Config{Upstreams: map[string]string{"a/b": "https://example.com"}, Policy: redact.NewPolicy()}, want: "route name"},
		{name: "negative body limit", cfg: Config{Upstreams: map[string]string{"a": "https://example.com"}, Policy: redact.NewPolicy(), MaxBodyBytes: -1}, want: "MaxBodyBytes"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := New(test.cfg)
			if err == nil {
				t.Fatal("New() error = nil, want an error")
			}

			if !strings.Contains(err.Error(), test.want) {
				t.Errorf("New() error = %q, want it to mention %q", err, test.want)
			}
		})
	}
}

func TestFormatForPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string
		want wireFormat
	}{
		{path: "/v1/messages", want: formatAnthropic},
		{path: "/v1/messages/count_tokens", want: formatAnthropic},
		{path: "/v1/chat/completions", want: formatChat},
		{path: "/v1/completions", want: formatCompletions},
		{path: "/v1/responses", want: formatResponses},
		{path: "/v1/embeddings", want: formatEmbeddings},
		{path: "/v1/models", want: formatUnknown},
	}

	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			t.Parallel()

			if got := formatForPath(test.path); got != test.want {
				t.Errorf("formatForPath(%q) = %d, want %d", test.path, got, test.want)
			}
		})
	}
}

func TestJoinPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		prefix string
		rest   string
		want   string
	}{
		{prefix: "", rest: "/v1/messages", want: "/v1/messages"},
		{prefix: "/", rest: "/v1/messages", want: "/v1/messages"},
		{prefix: "/api", rest: "/v1/messages", want: "/api/v1/messages"},
		{prefix: "/api/", rest: "/v1/messages", want: "/api/v1/messages"},
		{prefix: "/inference/go/openai", rest: "/v1/chat/completions", want: "/inference/go/openai/v1/chat/completions"},
		{prefix: "/api", rest: "", want: "/api/"},
		{prefix: "", rest: "", want: "/"},
	}

	for _, test := range tests {
		t.Run(test.prefix+"|"+test.rest, func(t *testing.T) {
			t.Parallel()

			if got := joinPath(test.prefix, test.rest); got != test.want {
				t.Errorf("joinPath(%q, %q) = %q, want %q", test.prefix, test.rest, got, test.want)
			}
		})
	}
}

// checkAnthropicBlocked asserts the error shape that Claude Code reads.
func checkAnthropicBlocked(t *testing.T, body []byte) {
	t.Helper()

	var parsed providerError
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("Unmarshal() error = %v, body = %s", err, body)
	}

	if parsed.Type != "error" || parsed.Error.Type != "invalid_request_error" {
		t.Errorf("reply = %s, want the Anthropic error shape", body)
	}

	if !strings.Contains(parsed.Error.Message, "github_token") {
		t.Errorf("message = %q, want the kind name", parsed.Error.Message)
	}
}

// checkOpenAIBlocked asserts the error shape that OpenAI clients read.
func checkOpenAIBlocked(t *testing.T, body []byte) {
	t.Helper()

	var parsed gatewayError
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("Unmarshal() error = %v, body = %s", err, body)
	}

	if parsed.Error.Code != "llm_redact_blocked" {
		t.Errorf("error code = %q, want llm_redact_blocked", parsed.Error.Code)
	}
}

func TestGatewayLogsCountsWithoutValues(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"text":"[EMAIL_1]"}`))
	})

	proxy, err := New(Config{
		Upstreams: map[string]string{"anthropic": fake.server.URL},
		Policy:    redact.NewPolicy(),
		Logger:    slog.New(slog.NewJSONHandler(&logs, nil)),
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

	request, err := http.NewRequest(http.MethodPost, server.URL+"/anthropic/v1/messages", strings.NewReader(`{"content":"user@example.com"}`))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}

	request.Header.Set("Authorization", "Bearer secret-token")

	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}

	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()

	<-done

	var line map[string]any
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatalf("Unmarshal() error = %v, log = %q", err, logs.String())
	}

	if line["method"] != http.MethodPost || line["route"] != "anthropic" || line["path"] != "/anthropic/v1/messages" {
		t.Errorf("log line = %v, want the request fields", line)
	}

	if line["status"] != float64(http.StatusOK) {
		t.Errorf("status = %v, want 200", line["status"])
	}

	if _, found := line["duration"]; !found {
		t.Error("log line holds no duration")
	}

	findings, ok := line["findings"].(map[string]any)
	if !ok || findings["email"] != float64(1) {
		t.Errorf("findings = %v, want one email", line["findings"])
	}

	for _, secret := range []string{"user@example.com", "secret-token"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}

func TestGatewayRedactsQuery(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	url := gateway.URL + "/anthropic/v1/messages?email=user%40example.com&beta=true&note=hello+world"
	post(t, gateway.Client(), url, "application/json", []byte(`{}`))

	call := fake.lastCall(t)

	parsed, err := neturl.ParseQuery(call.query)
	if err != nil {
		t.Fatalf("ParseQuery(%q) error = %v", call.query, err)
	}

	if got := parsed.Get("email"); got != "[EMAIL_1]" {
		t.Errorf("email = %q, want the label", got)
	}

	if got := parsed.Get("beta"); got != "true" {
		t.Errorf("beta = %q, want true", got)
	}

	if got := parsed.Get("note"); got != "hello world" {
		t.Errorf("note = %q, want hello world", got)
	}

	if strings.Contains(call.query, "user%40example.com") || strings.Contains(call.query, "user@example.com") {
		t.Errorf("upstream query holds the address: %s", call.query)
	}
}

func TestGatewayBlocksQuery(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newTestGateway(t, redact.NewPolicy().Block(redact.GitHubToken), map[string]string{"anthropic": fake.server.URL})

	url := gateway.URL + "/anthropic/v1/messages?token=" + githubToken
	response, _ := post(t, gateway.Client(), url, "application/json", []byte(`{}`))

	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.StatusCode)
	}

	if fake.callCount() != 0 {
		t.Error("the upstream was called for a blocked query")
	}
}

func TestGatewayKeepsUnchangedQueryBytes(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	const query = "a=%2F&b=hello+world"
	post(t, gateway.Client(), gateway.URL+"/anthropic/v1/messages?"+query, "application/json", []byte(`{}`))

	if got := fake.lastCall(t).query; got != query {
		t.Errorf("upstream query = %q, want the original bytes %q", got, query)
	}
}

func TestGatewayErrorLogUsesConfigLogger(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer

	proxy, err := New(Config{
		Upstreams: map[string]string{"a": "https://example.com"},
		Policy:    redact.NewPolicy(),
		Logger:    slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	proxy.proxy.ErrorLog.Print("proxy failed")

	var line map[string]any
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatalf("Unmarshal() error = %v, log = %q", err, logs.String())
	}

	if line["level"] != "DEBUG" {
		t.Errorf("level = %v, want DEBUG", line["level"])
	}

	if message, _ := line["msg"].(string); !strings.Contains(message, "proxy failed") {
		t.Errorf("message = %v, want the proxy error", line["msg"])
	}
}

func TestGatewayErrorLogDiscardsWithoutLogger(t *testing.T) {
	t.Parallel()

	proxy, err := New(Config{
		Upstreams: map[string]string{"a": "https://example.com"},
		Policy:    redact.NewPolicy(),
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if proxy.proxy.ErrorLog == nil {
		t.Fatal("ErrorLog = nil, want a discarding logger")
	}

	if proxy.proxy.ErrorLog.Writer() != io.Discard {
		t.Error("ErrorLog writes somewhere, want a discard")
	}
}

func TestRewriteRequestWithoutState(t *testing.T) {
	t.Parallel()

	proxy, err := New(Config{
		Upstreams: map[string]string{"a": "https://example.com"},
		Policy:    redact.NewPolicy(),
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://elsewhere.example/path", nil)
	proxyRequest := &httputil.ProxyRequest{In: request, Out: request}

	proxy.rewriteRequest(proxyRequest)

	if proxyRequest.Out.URL.Scheme != "" || proxyRequest.Out.URL.Host != "" {
		t.Errorf("out URL = %s, want an empty URL so the transport fails", proxyRequest.Out.URL)
	}
}

func TestHandleUpstreamErrorShape(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		format     wireFormat
		wantType   string
		wantStatus int
	}{
		{name: "anthropic", format: formatAnthropic, wantType: "api_error", wantStatus: http.StatusBadGateway},
		{name: "openai", format: formatChat, wantType: "server_error", wantStatus: http.StatusBadGateway},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			proxy, err := New(Config{
				Upstreams: map[string]string{"a": "https://example.com"},
				Policy:    redact.NewPolicy(),
			})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/a/v1/messages", nil)
			request = request.WithContext(context.WithValue(request.Context(), stateKey{}, &requestState{format: test.format}))

			recorder := httptest.NewRecorder()
			proxy.handleUpstreamError(recorder, request, io.ErrUnexpectedEOF)

			if recorder.Code != test.wantStatus {
				t.Errorf("status = %d, want %d", recorder.Code, test.wantStatus)
			}

			var body struct {
				Error struct {
					Type string `json:"type"`
				} `json:"error"`
			}

			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatalf("Unmarshal() error = %v, body = %s", err, recorder.Body.String())
			}

			if body.Error.Type != test.wantType {
				t.Errorf("error type = %q, want %q", body.Error.Type, test.wantType)
			}
		})
	}
}

func TestGatewaySameValueSameLabelAcrossTurns(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	turnOne := `{"model":"m","messages":[{"role":"user","content":"my email is first@example.com"}]}`
	post(t, gateway.Client(), gateway.URL+"/anthropic/v1/messages", "application/json", []byte(turnOne))

	sentOne := string(fake.lastCall(t).body)
	if !strings.Contains(sentOne, "[EMAIL_1]") || strings.Contains(sentOne, "first@example.com") {
		t.Fatalf("turn 1 body = %s, want the label and no address", sentOne)
	}

	// A client sends the history back with the real values, because that is
	// what it received. The new request must number the same value the same.
	turnTwo := `{"model":"m","messages":[{"role":"user","content":"my email is first@example.com"},{"role":"assistant","content":"noted"},{"role":"user","content":"second@example.com"}]}`
	post(t, gateway.Client(), gateway.URL+"/anthropic/v1/messages", "application/json", []byte(turnTwo))

	sentTwo := string(fake.lastCall(t).body)
	if strings.Count(sentTwo, "[EMAIL_1]") != 1 || strings.Count(sentTwo, "[EMAIL_2]") != 1 {
		t.Errorf("turn 2 body = %s, want [EMAIL_1] then [EMAIL_2]", sentTwo)
	}

	for _, address := range []string{"first@example.com", "second@example.com"} {
		if strings.Contains(sentTwo, address) {
			t.Errorf("turn 2 body holds %q", address)
		}
	}
}
