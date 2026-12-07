package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// privateKey is a made-up PEM block. Its line breaks need JSON escaping when
// it travels inside a tool argument string.
const privateKey = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"

// forEachSplit runs a case for every split point, first into two events and
// then into three.
func forEachSplit(t *testing.T, label string, run func(t *testing.T, parts []string)) {
	t.Helper()

	for index := 1; index < len(label); index++ {
		parts := []string{label[:index], label[index:]}

		t.Run("two/"+strconv.Itoa(index), func(t *testing.T) {
			t.Parallel()

			run(t, parts)
		})
	}

	for first := 1; first < len(label)-1; first++ {
		for second := first + 1; second < len(label); second++ {
			parts := []string{label[:first], label[first:second], label[second:]}
			name := "three/" + strconv.Itoa(first) + "-" + strconv.Itoa(second)

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				run(t, parts)
			})
		}
	}
}

// postParts sends the request that creates the label, with the split points
// in a header the fake upstream reads.
func postParts(t *testing.T, client *http.Client, url, route string, body []byte, parts []string) []sseEvent {
	t.Helper()

	encoded, err := json.Marshal(parts)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	request, err := http.NewRequest(http.MethodPost, url+route, strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}

	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Split", string(encoded))

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer response.Body.Close() //nolint:errcheck // the test reads the body already

	read, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}

	return parseSSE(t, read)
}

// chatChoice returns one choice of an event.
func chatChoice(t *testing.T, event sseEvent, index int) map[string]any {
	t.Helper()

	choices, ok := event.data[fieldChoices].([]any)
	if !ok || len(choices) <= index {
		t.Fatalf("event holds no choice %d: %v", index, event.data)
	}

	choice, ok := choices[index].(map[string]any)
	if !ok {
		t.Fatalf("choice is not an object: %v", choices[index])
	}

	return choice
}

// chatDeltaText returns one delta field of one choice.
func chatDeltaText(t *testing.T, event sseEvent, index int, field string) string {
	t.Helper()

	delta, ok := chatChoice(t, event, index)[fieldDelta].(map[string]any)
	if !ok {
		return ""
	}

	value, _ := delta[field].(string)

	return value
}

// chatContent joins the content of every chunk.
func chatContent(t *testing.T, events []sseEvent) string {
	t.Helper()

	var text strings.Builder

	for _, event := range events {
		text.WriteString(chatDeltaText(t, event, 0, "content"))
	}

	return text.String()
}

// chatReasoning joins the reasoning of every chunk.
func chatReasoning(t *testing.T, events []sseEvent) string {
	t.Helper()

	var text strings.Builder

	for _, event := range events {
		text.WriteString(chatDeltaText(t, event, 0, "reasoning_content"))
	}

	return text.String()
}

// chatArguments joins every tool argument fragment.
func chatArguments(t *testing.T, events []sseEvent) string {
	t.Helper()

	var text strings.Builder

	for _, event := range events {
		delta, _ := chatChoice(t, event, 0)[fieldDelta].(map[string]any)
		calls, _ := delta["tool_calls"].([]any)

		for _, call := range calls {
			object, _ := call.(map[string]any)
			function, _ := object["function"].(map[string]any)
			value, _ := function["arguments"].(string)

			text.WriteString(value)
		}
	}

	return text.String()
}

// chatSplitHandler streams content fragments split as the header says.
func chatSplitHandler(w http.ResponseWriter, r *http.Request) {
	parts := splitPartsInHandler(r.Header.Get("X-Split"))

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")

	for _, part := range parts {
		writeSSE(w, "", map[string]any{
			"id":      "chatcmpl-1",
			"object":  "chat.completion.chunk",
			"created": 1,
			"model":   "deepseek-v4.1-flash",
			"choices": []any{map[string]any{
				fieldIndex:        0,
				fieldDelta:        map[string]any{"content": part},
				fieldFinishReason: nil,
			}},
		})
	}

	writeSSE(w, "", map[string]any{
		"id":      "chatcmpl-1",
		"object":  "chat.completion.chunk",
		"created": 1,
		"model":   "deepseek-v4.1-flash",
		"choices": []any{map[string]any{
			fieldIndex:        0,
			fieldDelta:        map[string]any{},
			fieldFinishReason: "stop",
		}},
	})

	_, _ = io.WriteString(w, "data: [DONE]\n\n")
}

// chatReasoningHandler streams reasoning and then content.
func chatReasoningHandler(w http.ResponseWriter, r *http.Request) {
	parts := splitPartsInHandler(r.Header.Get("X-Split"))

	w.Header().Set("Content-Type", "text/event-stream")

	for _, part := range parts {
		writeSSE(w, "", map[string]any{
			"choices": []any{map[string]any{
				fieldIndex:        0,
				fieldDelta:        map[string]any{"reasoning_content": part},
				fieldFinishReason: nil,
			}},
		})
	}

	writeSSE(w, "", map[string]any{
		"choices": []any{map[string]any{
			fieldIndex:        0,
			fieldDelta:        map[string]any{"content": "answer"},
			fieldFinishReason: nil,
		}},
	})

	_, _ = io.WriteString(w, "data: [DONE]\n\n")
}

// chatArgumentsHandler streams tool arguments that hold a label.
func chatArgumentsHandler(w http.ResponseWriter, r *http.Request) {
	parts := splitPartsInHandler(r.Header.Get("X-Split"))

	w.Header().Set("Content-Type", "text/event-stream")

	for _, part := range parts {
		writeSSE(w, "", map[string]any{
			"choices": []any{map[string]any{
				fieldIndex: 0,
				fieldDelta: map[string]any{"tool_calls": []any{map[string]any{
					fieldIndex: 0,
					"function": map[string]any{"arguments": part},
				}}},
				fieldFinishReason: nil,
			}},
		})
	}

	writeSSE(w, "", map[string]any{
		"choices": []any{map[string]any{
			fieldIndex:        0,
			fieldDelta:        map[string]any{},
			fieldFinishReason: "tool_calls",
		}},
	})

	_, _ = io.WriteString(w, "data: [DONE]\n\n")
}

// legacySplitHandler streams completion text split as the header says.
func legacySplitHandler(w http.ResponseWriter, r *http.Request) {
	parts := splitPartsInHandler(r.Header.Get("X-Split"))

	w.Header().Set("Content-Type", "text/event-stream")

	for _, part := range parts {
		writeSSE(w, "", map[string]any{
			"id":      "cmpl-1",
			"object":  "text_completion",
			"created": 1,
			"model":   "legacy-model",
			"choices": []any{map[string]any{
				fieldIndex:        0,
				"text":            part,
				fieldFinishReason: nil,
			}},
		})
	}

	writeSSE(w, "", map[string]any{
		"choices": []any{map[string]any{
			fieldIndex:        0,
			"text":            "",
			fieldFinishReason: "stop",
		}},
	})

	_, _ = io.WriteString(w, "data: [DONE]\n\n")
}

func TestChatStreamSplits(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, chatSplitHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	body := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"user@example.com"}]}`)

	forEachSplit(t, "[EMAIL_1]", func(t *testing.T, parts []string) {
		t.Helper()

		events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/chat/completions", body, parts)
		if got := chatContent(t, events); got != "user@example.com" {
			t.Errorf("content = %q, want the restored email for parts %q", got, parts)
		}
	})
}

func TestChatStreamReasoningSplits(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, chatReasoningHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	body := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"user@example.com"}]}`)

	forEachSplit(t, "[EMAIL_1]", func(t *testing.T, parts []string) {
		t.Helper()

		events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/chat/completions", body, parts)
		if got := chatReasoning(t, events); got != "user@example.com" {
			t.Errorf("reasoning = %q, want the restored email for parts %q", got, parts)
		}

		if got := chatContent(t, events); got != "answer" {
			t.Errorf("content = %q, want answer", got)
		}
	})
}

func TestChatStreamToolArguments(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, chatArgumentsHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	request, err := json.Marshal(map[string]any{
		"model":    "deepseek-v4.1-flash",
		"messages": []any{map[string]any{"role": "user", "content": privateKey}},
	})
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	forEachSplit(t, "[PRIVATE_KEY_1]", func(t *testing.T, parts []string) {
		t.Helper()

		split := make([]string, len(parts))
		copy(split, parts)

		split[0] = `{"key":"` + split[0]
		split[len(split)-1] += `"}`

		events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/chat/completions", request, split)
		arguments := chatArguments(t, events)

		var parsed struct {
			Key string `json:"key"`
		}

		if err := json.Unmarshal([]byte(arguments), &parsed); err != nil {
			t.Fatalf("arguments are not JSON: %v, arguments = %s", err, arguments)
		}

		if parsed.Key != privateKey {
			t.Errorf("key = %q, want the private key", parsed.Key)
		}
	})
}

func TestChatToolArgumentsSingleChunk(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, chatArgumentsHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	request, err := json.Marshal(map[string]any{
		"model":    "deepseek-v4.1-flash",
		"messages": []any{map[string]any{"role": "user", "content": privateKey}},
	})
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	// One fragment holds the whole label, so the value needs escaping in the
	// inner document without any help from a split.
	parts := []string{`{"key":"[PRIVATE_KEY_1]"}`}
	events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/chat/completions", request, parts)
	arguments := chatArguments(t, events)

	var parsed struct {
		Key string `json:"key"`
	}

	if err := json.Unmarshal([]byte(arguments), &parsed); err != nil {
		t.Fatalf("arguments are not JSON: %v, arguments = %s", err, arguments)
	}

	if parsed.Key != privateKey {
		t.Errorf("key = %q, want the private key", parsed.Key)
	}
}

func TestChatFinishWithHeldText(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "", map[string]any{
			"id":      "chatcmpl-1",
			"object":  "chat.completion.chunk",
			"created": 1,
			"model":   "deepseek-v4.1-flash",
			"choices": []any{map[string]any{
				fieldIndex:        0,
				fieldDelta:        map[string]any{"content": "hello [EM"},
				fieldFinishReason: "stop",
			}},
		})
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/chat/completions", []byte(`{"content":"nothing"}`), []string{"unused"})

	if got := chatContent(t, events); got != "hello [EM" {
		t.Errorf("content = %q, want hello [EM", got)
	}

	if len(events) != 1 {
		t.Fatalf("events = %d, want the held text appended to the finish chunk", len(events))
	}

	choice := chatChoice(t, events[0], 0)

	if choice[fieldFinishReason] != "stop" {
		t.Errorf("finish_reason = %v, want stop", choice[fieldFinishReason])
	}
}

func TestCompletionsStreamSplits(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, legacySplitHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	body := []byte(`{"model":"legacy-model","prompt":"user@example.com"}`)

	forEachSplit(t, "[EMAIL_1]", func(t *testing.T, parts []string) {
		t.Helper()

		events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/completions", body, parts)

		var text strings.Builder

		for _, event := range events {
			value, _ := chatChoice(t, event, 0)["text"].(string)
			text.WriteString(value)
		}

		if got := text.String(); got != "user@example.com" {
			t.Errorf("text = %q, want the restored email for parts %q", got, parts)
		}
	})
}

func TestStreamDoneAndCommentsPassThrough(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, ": keep-alive\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	request, err := http.NewRequest(http.MethodPost, gateway.URL+"/openai/v1/chat/completions", strings.NewReader(`{"content":"nothing"}`))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}

	response, err := gateway.Client().Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer response.Body.Close() //nolint:errcheck // the test reads the body already

	read, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}

	if string(read) != ": keep-alive\n\ndata: [DONE]\n\n" {
		t.Errorf("body = %q, want the comment and the done marker unchanged", read)
	}
}

func TestStreamFormatComesFromPathNotRoute(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, chatSplitHandler)

	// The route name says nothing about the provider, so the path suffix must
	// decide that this is a Chat Completions stream.
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"local": fake.server.URL})

	body := []byte(`{"model":"whatever","messages":[{"role":"user","content":"user@example.com"}]}`)

	events := postParts(t, gateway.Client(), gateway.URL, "/local/v1/chat/completions", body, []string{"[EMAIL_1]"})
	if got := chatContent(t, events); got != "user@example.com" {
		t.Errorf("content = %q, want the restored email", got)
	}
}

func TestLegacyBufferedReplyAndPromptArray(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl-1","choices":[{"index":0,"text":"[EMAIL_1]","finish_reason":"stop"}]}`))
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"local": fake.server.URL})

	body := []byte(`{"model":"legacy-model","prompt":["user@example.com","and a second line"]}`)

	response, reply := post(t, gateway.Client(), gateway.URL+"/local/v1/completions", "application/json", body)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusOK)
	}

	if got := string(fake.lastCall(t).body); strings.Contains(got, "user@example.com") || !strings.Contains(got, "[EMAIL_1]") {
		t.Errorf("upstream body = %s, want labels and no address", got)
	}

	if !strings.Contains(string(reply), `"text":"user@example.com"`) {
		t.Errorf("reply = %s, want the restored email", reply)
	}
}

func TestChatFinishAppendsToLastDelta(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "", map[string]any{
			"choices": []any{map[string]any{
				fieldIndex:        0,
				fieldDelta:        map[string]any{"content": "hello [EM"},
				fieldFinishReason: nil,
			}},
		})
		writeSSE(w, "", map[string]any{
			"choices": []any{map[string]any{
				fieldIndex:        0,
				fieldDelta:        map[string]any{},
				fieldFinishReason: "stop",
			}},
		})
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/chat/completions", []byte(`{"content":"nothing"}`), []string{"unused"})

	deltas := 0

	for _, event := range events {
		delta, _ := chatChoice(t, event, 0)[fieldDelta].(map[string]any)
		if _, exists := delta["content"]; exists {
			deltas++
		}
	}

	if deltas != 1 {
		t.Errorf("content deltas = %d, want the held text appended to the real delta", deltas)
	}

	if got := chatContent(t, events); got != "hello [EM" {
		t.Errorf("content = %q, want the held fragment", got)
	}
}
