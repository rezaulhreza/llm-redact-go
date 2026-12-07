package gateway

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// sseEvent is one parsed event of a reply.
type sseEvent struct {
	name string
	data map[string]any
}

// parseSSE splits a body into events.
func parseSSE(t *testing.T, body []byte) []sseEvent {
	t.Helper()

	var events []sseEvent

	name := ""
	scanner := bufio.NewScanner(strings.NewReader(string(body)))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		line := scanner.Text()

		switch {
		case strings.HasPrefix(line, "event:"):
			name = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if payload == "" || payload == "[DONE]" {
				continue
			}

			var data map[string]any
			if err := json.Unmarshal([]byte(payload), &data); err != nil {
				t.Fatalf("Unmarshal() error = %v, payload = %s", err, payload)
			}

			events = append(events, sseEvent{name: name, data: data})
			name = ""
		case line == "":
			name = ""
		}
	}

	if err := scanner.Err(); err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	return events
}

// writeSSE writes one event and flushes it.
func writeSSE(w http.ResponseWriter, name string, data any) {
	payload, err := json.Marshal(data)
	if err != nil {
		panic(err)
	}

	if name != "" {
		_, _ = io.WriteString(w, "event: "+name+"\n")
	}

	_, _ = io.WriteString(w, "data: "+string(payload)+"\n\n")

	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

// anthropicText joins every text delta of a reply.
func anthropicText(t *testing.T, events []sseEvent) string {
	t.Helper()

	var text strings.Builder

	for _, event := range events {
		delta, ok := event.data["delta"].(map[string]any)
		if !ok {
			continue
		}

		if delta["type"] != "text_delta" {
			continue
		}

		value, ok := delta["text"].(string)
		if !ok {
			t.Fatalf("text delta does not hold text: %v", delta)
		}

		text.WriteString(value)
	}

	return text.String()
}

// anthropicSplitHandler streams a label split as the X-Split header says.
func anthropicSplitHandler(w http.ResponseWriter, r *http.Request) {
	parts := splitPartsInHandler(r.Header.Get("X-Split"))

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	writeSSE(w, "content_block_start", map[string]any{
		"type":  "content_block_start",
		"index": 0,
		"content_block": map[string]any{
			"type": "text",
			"text": "",
		},
	})

	for _, part := range parts {
		writeSSE(w, "content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "text_delta", "text": part},
		})
	}

	writeSSE(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
	writeSSE(w, "message_stop", map[string]any{"type": "message_stop"})
}

// splitPartsInHandler parses the split header without a testing handle.
func splitPartsInHandler(header string) []string {
	var parts []string

	_ = json.Unmarshal([]byte(header), &parts)

	return parts
}

// postStream sends the request that creates the label and returns the events.
func postStream(t *testing.T, client *http.Client, url, route, split string) []sseEvent {
	t.Helper()

	request, err := http.NewRequest(http.MethodPost, url+route, strings.NewReader(`{"model":"claude-haiku-5-5","max_tokens":64,"messages":[{"role":"user","content":"my email is user@example.com"}]}`))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}

	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Split", split)

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer response.Body.Close() //nolint:errcheck // the test reads the body already

	if got := response.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/event-stream") {
		t.Errorf("Content-Type = %q, want text/event-stream", got)
	}

	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}

	return parseSSE(t, body)
}

func TestAnthropicStreamTwoPartSplits(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, anthropicSplitHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	const label = "[EMAIL_1]"

	for index := 1; index < len(label); index++ {
		parts := []string{label[:index], label[index:]}

		t.Run(strconv.Itoa(index), func(t *testing.T) {
			t.Parallel()

			encoded, err := json.Marshal(parts)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}

			events := postStream(t, gateway.Client(), gateway.URL, "/anthropic/v1/messages", string(encoded))
			if got := anthropicText(t, events); got != "user@example.com" {
				t.Errorf("text = %q, want the restored email for parts %q", got, parts)
			}
		})
	}
}

func TestAnthropicStreamThreePartSplits(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, anthropicSplitHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	const label = "[EMAIL_1]"

	for first := 1; first < len(label)-1; first++ {
		for second := first + 1; second < len(label); second++ {
			parts := []string{label[:first], label[first:second], label[second:]}
			name := strconv.Itoa(first) + "-" + strconv.Itoa(second)

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				encoded, err := json.Marshal(parts)
				if err != nil {
					t.Fatalf("Marshal() error = %v", err)
				}

				events := postStream(t, gateway.Client(), gateway.URL, "/anthropic/v1/messages", string(encoded))
				if got := anthropicText(t, events); got != "user@example.com" {
					t.Errorf("text = %q, want the restored email for parts %q", got, parts)
				}
			})
		}
	}
}

func TestAnthropicStreamFlushesBeforeStop(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, anthropicSplitHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	// The model stops halfway through a label, so the restorer holds "[EMAIL".
	parts := []string{"write to [", "EMAIL"}

	encoded, err := json.Marshal(parts)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	events := postStream(t, gateway.Client(), gateway.URL, "/anthropic/v1/messages", string(encoded))
	if got := anthropicText(t, events); got != "write to [EMAIL" {
		t.Errorf("text = %q, want the held fragment", got)
	}

	stop := -1
	flushed := -1

	for index, event := range events {
		if event.data["type"] == "content_block_stop" {
			stop = index
		}

		delta, ok := event.data["delta"].(map[string]any)
		if !ok || delta["type"] != "text_delta" {
			continue
		}

		if delta["text"] == "[EMAIL" {
			flushed = index
		}
	}

	if flushed < 0 {
		t.Fatal("the held fragment was not sent as a delta")
	}

	if stop < 0 {
		t.Fatal("the stop event was not sent")
	}

	if flushed > stop {
		t.Errorf("held fragment at %d, stop at %d, want the fragment first", flushed, stop)
	}
}

func TestStreamDeliversFirstEventBeforeEnd(t *testing.T) {
	t.Parallel()

	finished := make(chan struct{})

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "text_delta", "text": "first"},
		})

		time.Sleep(300 * time.Millisecond)

		writeSSE(w, "content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "text_delta", "text": "second"},
		})

		time.Sleep(800 * time.Millisecond)

		writeSSE(w, "message_stop", map[string]any{"type": "message_stop"})
		close(finished)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	request, err := http.NewRequest(http.MethodPost, gateway.URL+"/anthropic/v1/messages", strings.NewReader(`{"content":"hello"}`))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}

	response, err := gateway.Client().Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer response.Body.Close() //nolint:errcheck // the test reads the body already

	reader := bufio.NewReader(response.Body)
	for range 3 {
		if _, err := reader.ReadString('\n'); err != nil {
			t.Fatalf("ReadString() error = %v", err)
		}
	}

	select {
	case <-finished:
		t.Fatal("the first event waited for the stream to end")
	default:
	}
}

// anthropicArgumentsHandler streams tool input fragments split as the header
// says.
func anthropicArgumentsHandler(w http.ResponseWriter, r *http.Request) {
	parts := splitPartsInHandler(r.Header.Get("X-Split"))

	w.Header().Set("Content-Type", "text/event-stream")
	writeSSE(w, "content_block_start", map[string]any{
		"type":  "content_block_start",
		"index": 1,
		"content_block": map[string]any{
			"type":  "tool_use",
			"id":    "toolu_1",
			"name":  "read_file",
			"input": map[string]any{},
		},
	})

	for _, part := range parts {
		writeSSE(w, "content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": 1,
			"delta": map[string]any{"type": "input_json_delta", "partial_json": part},
		})
	}

	writeSSE(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": 1})
	writeSSE(w, "message_stop", map[string]any{"type": "message_stop"})
}

// anthropicArguments joins every tool input fragment.
func anthropicArguments(t *testing.T, events []sseEvent) string {
	t.Helper()

	var text strings.Builder

	for _, event := range events {
		delta, ok := event.data[fieldDelta].(map[string]any)
		if !ok || delta["type"] != "input_json_delta" {
			continue
		}

		value, _ := delta["partial_json"].(string)
		text.WriteString(value)
	}

	return text.String()
}

func TestAnthropicStreamToolArguments(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, anthropicArgumentsHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	request, err := json.Marshal(map[string]any{
		"model":    "claude-haiku-5-5",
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

		encoded, err := json.Marshal(split)
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}

		httpRequest, err := http.NewRequest(http.MethodPost, gateway.URL+"/anthropic/v1/messages", strings.NewReader(string(request)))
		if err != nil {
			t.Fatalf("NewRequest() error = %v", err)
		}

		httpRequest.Header.Set("Content-Type", "application/json")
		httpRequest.Header.Set("X-Split", string(encoded))

		response, err := gateway.Client().Do(httpRequest)
		if err != nil {
			t.Fatalf("Do() error = %v", err)
		}

		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()

		if err != nil {
			t.Fatalf("ReadAll() error = %v", err)
		}

		arguments := anthropicArguments(t, parseSSE(t, body))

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

func TestAnthropicSignatureUntouched(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "signature_delta", "signature": "[EMAIL_1]"},
		})
		writeSSE(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
		writeSSE(w, "message_stop", map[string]any{"type": "message_stop"})
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	events := postStream(t, gateway.Client(), gateway.URL, "/anthropic/v1/messages", `["unused"]`)

	found := false

	for _, event := range events {
		delta, ok := event.data[fieldDelta].(map[string]any)
		if !ok || delta["type"] != "signature_delta" {
			continue
		}

		found = true

		if delta["signature"] != "[EMAIL_1]" {
			t.Errorf("signature = %v, want it unchanged", delta["signature"])
		}
	}

	if !found {
		t.Fatal("the signature event was not sent")
	}
}

func TestStreamCRLF(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: content_block_delta\r\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"user@example.com\"}}\r\n\r\n")
		_, _ = io.WriteString(w, "event: message_stop\r\ndata: {\"type\":\"message_stop\"}\r\n\r\n")
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	events := postStream(t, gateway.Client(), gateway.URL, "/anthropic/v1/messages", `["unused"]`)
	if got := anthropicText(t, events); got != "user@example.com" {
		t.Errorf("text = %q, want the restored email", got)
	}
}

func TestStreamFlushesWhenUpstreamDies(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "text_delta", "text": "hello [EM"},
		})

		panic(http.ErrAbortHandler)
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	request, err := http.NewRequest(http.MethodPost, gateway.URL+"/anthropic/v1/messages", strings.NewReader(`{"content":"user@example.com"}`))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}

	response, err := gateway.Client().Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	defer response.Body.Close() //nolint:errcheck // the test reads what arrived

	body, _ := io.ReadAll(response.Body)

	if !strings.Contains(string(body), "hello [EM") {
		t.Errorf("body = %q, want the held fragment before the stream died", body)
	}
}

func TestStreamPingKeepsOrderAndFlushes(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "text_delta", "text": "hello [EM"},
		})
		writeSSE(w, "ping", map[string]any{"type": "ping"})
		writeSSE(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
		writeSSE(w, "message_stop", map[string]any{"type": "message_stop"})
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	events := postStream(t, gateway.Client(), gateway.URL, "/anthropic/v1/messages", `["unused"]`)

	if got := anthropicText(t, events); got != "hello [EM" {
		t.Errorf("text = %q, want the held fragment", got)
	}

	ping := -1
	flushed := -1

	for index, event := range events {
		if event.data[fieldType] == "ping" {
			ping = index
		}

		if event.data[fieldType] == "content_block_delta" {
			delta, _ := event.data[fieldDelta].(map[string]any)
			if delta["text"] == "[EM" {
				flushed = index
			}
		}
	}

	if ping < 0 || flushed < 0 {
		t.Fatalf("ping = %d, flushed = %d, want both events", ping, flushed)
	}

	if ping > flushed {
		t.Errorf("ping at %d, flushed at %d, want the ping first", ping, flushed)
	}
}

func TestStreamMultiLineData(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: content_block_delta\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\n")
		_, _ = io.WriteString(w, "data: \"delta\":{\"type\":\"text_delta\",\"text\":\"user@example.com\"}}\n\n")
		_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	events := postStream(t, gateway.Client(), gateway.URL, "/anthropic/v1/messages", `["unused"]`)
	if got := anthropicText(t, events); got != "user@example.com" {
		t.Errorf("text = %q, want the restored email", got)
	}
}

func TestAnthropicStopAppendsToLastDelta(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "text_delta", "text": "hello [EM"},
		})
		writeSSE(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
		writeSSE(w, "message_stop", map[string]any{"type": "message_stop"})
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	events := postStream(t, gateway.Client(), gateway.URL, "/anthropic/v1/messages", `["unused"]`)

	deltas := 0

	for _, event := range events {
		if event.data[fieldType] == "content_block_delta" {
			deltas++
		}
	}

	if deltas != 1 {
		t.Errorf("deltas = %d, want the held text appended to the real delta", deltas)
	}

	if got := anthropicText(t, events); got != "hello [EM" {
		t.Errorf("text = %q, want the held fragment", got)
	}
}

func TestAnthropicSignatureFlushesThinking(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "thinking_delta", "thinking": "hello [EM"},
		})
		writeSSE(w, "content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "signature_delta", "signature": "sig"},
		})
		writeSSE(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
		writeSSE(w, "message_stop", map[string]any{"type": "message_stop"})
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

	events := postStream(t, gateway.Client(), gateway.URL, "/anthropic/v1/messages", `["unused"]`)

	signature := -1
	thinking := -1

	for index, event := range events {
		delta, _ := event.data[fieldDelta].(map[string]any)

		switch delta["type"] {
		case "signature_delta":
			signature = index
		case "thinking_delta":
			thinking = index

			if delta["thinking"] != "hello [EM" {
				t.Errorf("thinking = %v, want the held text appended", delta["thinking"])
			}
		}
	}

	if thinking < 0 || signature < 0 {
		t.Fatalf("thinking = %d, signature = %d, want both", thinking, signature)
	}

	if thinking > signature {
		t.Errorf("thinking at %d, signature at %d, want the thinking first", thinking, signature)
	}
}
