package gateway

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	redact "github.com/rezaulhreza/llm-redact-go"
)

func TestGatewayRestoresJSONReply(t *testing.T) {
	t.Parallel()

	const reply = `{"id":"msg_1","type":"message","model":"claude-haiku-5-5","content":[{"type":"text","text":"I can write to [EMAIL_1]."}],"signature":"[EMAIL_1]","usage":{"input_tokens":10}}`

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(reply))
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	request := `{"model":"claude-haiku-5-5","max_tokens":64,"messages":[{"role":"user","content":"my email is user@example.com"}]}`

	response, body := post(t, gateway.Client(), gateway.URL+"/anthropic/v1/messages", "application/json", []byte(request))
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusOK)
	}

	const want = `{"id":"msg_1","type":"message","model":"claude-haiku-5-5","content":[{"type":"text","text":"I can write to user@example.com."}],"signature":"[EMAIL_1]","usage":{"input_tokens":10}}`
	if string(body) != want {
		t.Errorf("reply = %s, want %s", body, want)
	}
}

func TestGatewayRestoresNumbersExactly(t *testing.T) {
	t.Parallel()

	const reply = `{"text":"[CARD_NUMBER_1]","usage":{"a":1.50,"b":1e10}}`

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(reply))
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	request := `{"model":"gpt-6.1-sol","input":"my card is 4111 1111 1111 1111"}`
	_, body := post(t, gateway.Client(), gateway.URL+"/openai/v1/responses", "application/json", []byte(request))

	const want = `{"text":"4111 1111 1111 1111","usage":{"a":1.50,"b":1e10}}`
	if string(body) != want {
		t.Errorf("reply = %s, want %s", body, want)
	}
}

func TestGatewayGzipReply(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Encoding"); got != "identity" {
			t.Errorf("upstream Accept-Encoding = %q, want identity", got)
		}

		var compressed bytes.Buffer

		writer := gzip.NewWriter(&compressed)
		if _, err := writer.Write([]byte(`{"text":"write to [EMAIL_1]"}`)); err != nil {
			t.Errorf("Write() error = %v", err)
		}

		if err := writer.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(compressed.Bytes())
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	request := `{"content":"user@example.com"}`
	response, body := post(t, gateway.Client(), gateway.URL+"/anthropic/v1/messages", "application/json", []byte(request))

	if got := response.Header.Get("Content-Encoding"); got != "" {
		t.Errorf("reply Content-Encoding = %q, want none", got)
	}

	if string(body) != `{"text":"write to user@example.com"}` {
		t.Errorf("reply = %s, want the restored body", body)
	}
}

func TestGatewayLeavesPlainReplyAlone(t *testing.T) {
	t.Parallel()

	const reply = "write to [EMAIL_1]"

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(reply))
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	_, body := post(t, gateway.Client(), gateway.URL+"/anthropic/v1/messages", "application/json", []byte(`{"content":"user@example.com"}`))
	if string(body) != reply {
		t.Errorf("reply = %s, want it unchanged", body)
	}
}

func TestGatewayUnknownLabelReachesClient(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"text":"[EMAIL_7]"}`))
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	_, body := post(t, gateway.Client(), gateway.URL+"/anthropic/v1/messages", "application/json", []byte(`{"content":"nothing here"}`))
	if string(body) != `{"text":"[EMAIL_7]"}` {
		t.Errorf("reply = %s, want the unknown label unchanged", body)
	}
}

func TestGatewayRestoresToolArguments(t *testing.T) {
	t.Parallel()

	reply := `{"choices":[{"message":{"tool_calls":[{"function":{"arguments":"{\"key\":\"[PRIVATE_KEY_1]\"}"}}]}}]}`

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(reply))
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	request, err := json.Marshal(map[string]any{
		"model":    "deepseek-v4.1-flash",
		"messages": []any{map[string]any{"role": "user", "content": privateKey}},
	})
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	_, body := post(t, gateway.Client(), gateway.URL+"/openai/v1/chat/completions", "application/json", request)

	var parsed struct {
		Choices []struct {
			Message struct {
				ToolCalls []struct {
					Function struct {
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}

	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("Unmarshal() error = %v, body = %s", err, body)
	}

	arguments := parsed.Choices[0].Message.ToolCalls[0].Function.Arguments

	var call struct {
		Key string `json:"key"`
	}

	if err := json.Unmarshal([]byte(arguments), &call); err != nil {
		t.Fatalf("arguments are not JSON: %v, arguments = %s", err, arguments)
	}

	if call.Key != privateKey {
		t.Errorf("key = %q, want the private key", call.Key)
	}
}

func TestGatewaySniffsReplyType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		contentType string
		hijack      bool
		body        string
		want        string
		path        string
	}{
		{
			name:        "unparsable json",
			contentType: "not a media type",
			body:        `{"text":"[EMAIL_1]"}`,
			want:        `{"text":"user@example.com"}`,
			path:        "/anthropic/v1/messages",
		},
		{
			name:   "missing json",
			hijack: true,
			body:   `{"text":"[EMAIL_1]"}`,
			want:   `{"text":"user@example.com"}`,
			path:   "/anthropic/v1/messages",
		},
		{
			name:        "unparsable stream",
			contentType: "not a media type",
			body:        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"[EMAIL_1]\"}}\n\n",
			want:        "user@example.com",
			path:        "/anthropic/v1/messages",
		},
		{
			name:   "missing stream",
			hijack: true,
			body:   "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"[EMAIL_1]\"}}\n\n",
			want:   "user@example.com",
			path:   "/anthropic/v1/messages",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				if test.hijack {
					hijacker, ok := w.(http.Hijacker)
					if !ok {
						t.Error("the upstream writer cannot be hijacked")

						return
					}

					connection, buffer, err := hijacker.Hijack()
					if err != nil {
						t.Errorf("Hijack() error = %v", err)

						return
					}

					_, _ = fmt.Fprintf(buffer, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(test.body), test.body)
					_ = buffer.Flush()
					_ = connection.Close()

					return
				}

				w.Header().Set("Content-Type", test.contentType)
				_, _ = w.Write([]byte(test.body))
			})
			gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

			response, body := post(t, gateway.Client(), gateway.URL+test.path, "application/json", []byte(`{"content":"user@example.com"}`))
			if response.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", response.StatusCode)
			}

			if !strings.Contains(string(body), test.want) {
				t.Errorf("body = %q, want it to contain %q", body, test.want)
			}
		})
	}
}
