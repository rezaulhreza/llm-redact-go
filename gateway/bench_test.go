package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// benchRequest builds an Anthropic Messages body of roughly the wanted size,
// with a system prompt, messages and tool results that hold code.
func benchRequest(tb testing.TB, size int) []byte {
	tb.Helper()

	code := "func handler(w http.ResponseWriter, r *http.Request) {\n" +
		"\tdata, err := io.ReadAll(r.Body)\n" +
		"\tif err != nil {\n\t\thttp.Error(w, err.Error(), http.StatusBadRequest)\n\t\treturn\n\t}\n" +
		"\tw.Write(data)\n}\n"

	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}

	body := struct {
		Model     string    `json:"model"`
		MaxTokens int       `json:"max_tokens"`
		System    string    `json:"system"`
		Messages  []message `json:"messages"`
	}{
		Model:     "claude-haiku-5-5",
		MaxTokens: 4096,
		System:    "You are a careful Go engineer. Reply in British English.",
	}

	body.Messages = append(body.Messages, message{
		Role:    "user",
		Content: "My email is user@example.com. Review this code.\n" + code,
	})

	for len(mustMarshal(tb, body)) < size {
		body.Messages = append(body.Messages, message{
			Role:    "assistant",
			Content: "Here is the next file.\n" + code,
		})
		body.Messages = append(body.Messages, message{
			Role:    "user",
			Content: "Continue with the next function, which calls the mailer.\n" + code,
		})
	}

	return mustMarshal(tb, body)
}

// mustMarshal marshals a benchmark value or stops the benchmark.
func mustMarshal(tb testing.TB, value any) []byte {
	tb.Helper()

	data, err := json.Marshal(value)
	if err != nil {
		tb.Fatalf("Marshal() error = %v", err)
	}

	return data
}

// benchServer starts a gateway or a plain upstream that reads the body and
// answers with a small JSON reply.
func benchServer(tb testing.TB, gateway bool) *httptest.Server {
	tb.Helper()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"message","content":[{"type":"text","text":"ok"}]}`))
	})

	if !gateway {
		server := httptest.NewServer(handler)
		tb.Cleanup(server.Close)

		return server
	}

	fake := httptest.NewServer(handler)
	tb.Cleanup(fake.Close)

	proxy, err := New(Config{
		Upstreams: map[string]string{"anthropic": fake.URL},
		Policy:    redact.NewPolicy(),
	})
	if err != nil {
		tb.Fatalf("New() error = %v", err)
	}

	server := httptest.NewServer(proxy)
	tb.Cleanup(server.Close)

	return server
}

// runBenchmark sends the body once per iteration and reads the reply.
func runBenchmark(b *testing.B, server *httptest.Server, url string, body []byte) {
	b.Helper()
	b.ReportAllocs()

	client := server.Client()

	for b.Loop() {
		request, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			b.Fatalf("NewRequest() error = %v", err)
		}

		request.Header.Set("Content-Type", "application/json")

		response, err := client.Do(request)
		if err != nil {
			b.Fatalf("Do() error = %v", err)
		}

		_, err = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()

		if err != nil {
			b.Fatalf("Copy() error = %v", err)
		}
	}
}

// BenchmarkGatewayRequest measures a full request through the gateway and
// the same request straight to the upstream, so the overhead is the
// difference between the two rows.
func BenchmarkGatewayRequest(b *testing.B) {
	for _, size := range []int{10 << 10, 200 << 10} {
		body := benchRequest(b, size)
		label := fmt.Sprintf("%dKB", (len(body)+1023)/1024)

		b.Run(label+"/gateway", func(b *testing.B) {
			server := benchServer(b, true)
			runBenchmark(b, server, server.URL+"/anthropic/v1/messages", body)
		})

		b.Run(label+"/direct", func(b *testing.B) {
			server := benchServer(b, false)
			runBenchmark(b, server, server.URL+"/v1/messages", body)
		})
	}
}

// BenchmarkRequestRedaction measures the JSON rewrite on its own, without a
// network round trip.
func BenchmarkRequestRedaction(b *testing.B) {
	for _, size := range []int{10 << 10, 200 << 10} {
		body := benchRequest(b, size)
		label := fmt.Sprintf("%dKB", (len(body)+1023)/1024)

		b.Run(label, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))

			for b.Loop() {
				// A request makes a new session, so findings do not grow over
				// the benchmark and the numbers match one request.
				session := redact.NewPolicy().Session()

				if _, err := redactJSON(body, session); err != nil {
					b.Fatalf("redactJSON() error = %v", err)
				}
			}
		})
	}
}
