package gateway

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// responsesText joins the deltas of every output text event.
func responsesText(t *testing.T, events []sseEvent) string {
	t.Helper()

	var text strings.Builder

	for _, event := range events {
		if event.data["type"] != "response.output_text.delta" {
			continue
		}

		value, _ := event.data[fieldDelta].(string)
		text.WriteString(value)
	}

	return text.String()
}

// responsesArguments joins the deltas of every function argument event.
func responsesArguments(t *testing.T, events []sseEvent) string {
	t.Helper()

	var text strings.Builder

	for _, event := range events {
		if event.data["type"] != "response.function_call_arguments.delta" {
			continue
		}

		value, _ := event.data[fieldDelta].(string)
		text.WriteString(value)
	}

	return text.String()
}

// responsesDoneArguments returns the arguments of the done event.
func responsesDoneArguments(t *testing.T, events []sseEvent) string {
	t.Helper()

	for _, event := range events {
		if event.data["type"] != "response.function_call_arguments.done" {
			continue
		}

		value, _ := event.data["arguments"].(string)

		return value
	}

	t.Fatal("no function argument done event")

	return ""
}

// responsesSplitHandler streams output text split as the header says, then
// repeats the full text in the done events.
func responsesSplitHandler(w http.ResponseWriter, r *http.Request) {
	parts := splitPartsInHandler(r.Header.Get("X-Split"))

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")

	for _, part := range parts {
		writeSSE(w, "response.output_text.delta", map[string]any{
			"type":          "response.output_text.delta",
			"item_id":       "msg_1",
			"output_index":  0,
			"content_index": 0,
			"delta":         part,
		})
	}

	full := strings.Join(parts, "")

	writeSSE(w, "response.output_text.done", map[string]any{
		"type":          "response.output_text.done",
		"item_id":       "msg_1",
		"output_index":  0,
		"content_index": 0,
		"text":          full,
	})

	writeSSE(w, "response.completed", map[string]any{
		"type": "response.completed",
		"response": map[string]any{
			"id": "resp_1",
			"output": []any{map[string]any{
				"type": "message",
				"content": []any{map[string]any{
					"type": "output_text",
					"text": full,
				}},
			}},
		},
	})
}

// responsesArgumentsHandler streams function arguments split as the header
// says.
func responsesArgumentsHandler(w http.ResponseWriter, r *http.Request) {
	parts := splitPartsInHandler(r.Header.Get("X-Split"))

	w.Header().Set("Content-Type", "text/event-stream")

	for _, part := range parts {
		writeSSE(w, "response.function_call_arguments.delta", map[string]any{
			"type":         "response.function_call_arguments.delta",
			"item_id":      "fc_1",
			"output_index": 0,
			"delta":        part,
		})
	}

	full := strings.Join(parts, "")

	writeSSE(w, "response.function_call_arguments.done", map[string]any{
		"type":         "response.function_call_arguments.done",
		"item_id":      "fc_1",
		"output_index": 0,
		"arguments":    full,
	})
}

func TestResponsesStreamSplits(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, responsesSplitHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	body := []byte(`{"model":"deepseek-v4.1-flash","input":"user@example.com"}`)

	forEachSplit(t, "[EMAIL_1]", func(t *testing.T, parts []string) {
		t.Helper()

		events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/responses", body, parts)

		if got := responsesText(t, events); got != "user@example.com" {
			t.Errorf("deltas = %q, want the restored email for parts %q", got, parts)
		}

		checkResponsesDoneEvents(t, events)
	})
}

// checkResponsesDoneEvents asserts that every event that repeats the full
// text gives the client the restored value.
func checkResponsesDoneEvents(t *testing.T, events []sseEvent) {
	t.Helper()

	done := false
	completed := false

	for _, event := range events {
		switch event.data["type"] {
		case "response.output_text.done":
			done = true

			if event.data["text"] != "user@example.com" {
				t.Errorf("done text = %v, want the restored email", event.data["text"])
			}
		case "response.completed":
			completed = true

			output, _ := event.data["response"].(map[string]any)["output"].([]any)
			content, _ := output[0].(map[string]any)["content"].([]any)
			text, _ := content[0].(map[string]any)["text"]

			if text != "user@example.com" {
				t.Errorf("completed text = %v, want the restored email", text)
			}
		}
	}

	if !done || !completed {
		t.Errorf("done = %v, completed = %v, want both events", done, completed)
	}
}

func TestResponsesStreamArguments(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, responsesArgumentsHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	request, err := json.Marshal(map[string]any{
		"model": "deepseek-v4.1-flash",
		"input": privateKey,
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

		events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/responses", request, split)

		for _, arguments := range []string{responsesArguments(t, events), responsesDoneArguments(t, events)} {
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
	})
}

func TestResponsesDoneFlushesHeldText(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "response.output_text.delta", map[string]any{
			"type":          "response.output_text.delta",
			"item_id":       "msg_1",
			"output_index":  0,
			"content_index": 0,
			"delta":         "hello [EM",
		})
		writeSSE(w, "response.output_text.done", map[string]any{
			"type":          "response.output_text.done",
			"item_id":       "msg_1",
			"output_index":  0,
			"content_index": 0,
			"text":          "hello [EMAIL_1]",
		})
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/responses", []byte(`{"content":"user@example.com"}`), []string{"unused"})

	if got := responsesText(t, events); got != "hello [EM" {
		t.Errorf("deltas = %q, want the held fragment appended to the real delta", got)
	}

	done := -1
	deltas := 0
	lastDelta := -1

	for index, event := range events {
		switch event.data["type"] {
		case "response.output_text.done":
			done = index
		case "response.output_text.delta":
			deltas++
			lastDelta = index
		}
	}

	if deltas != 1 {
		t.Errorf("delta events = %d, want one real delta, not a synthetic one", deltas)
	}

	if done < 0 {
		t.Fatal("the done event was not sent")
	}

	if lastDelta > done {
		t.Errorf("last delta at %d, done at %d, want the fragment first", lastDelta, done)
	}
}

func TestResponsesUnknownEventPassesThrough(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "response.in_progress", map[string]any{
			"type": "response.in_progress",
			"response": map[string]any{
				"id":     "resp_1",
				"status": "in_progress",
			},
		})
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/responses", []byte(`{"content":"nothing"}`), []string{"unused"})
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}

	if events[0].data["type"] != "response.in_progress" {
		t.Errorf("type = %v, want response.in_progress", events[0].data["type"])
	}
}

func TestResponsesKeepsSequenceNumbers(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "response.output_text.delta", map[string]any{
			"type":            "response.output_text.delta",
			"item_id":         "msg_1",
			"output_index":    0,
			"content_index":   0,
			"delta":           "[EMAIL_",
			"sequence_number": 1,
		})
		writeSSE(w, "response.output_text.delta", map[string]any{
			"type":            "response.output_text.delta",
			"item_id":         "msg_1",
			"output_index":    0,
			"content_index":   0,
			"delta":           "1]",
			"sequence_number": 2,
		})
		writeSSE(w, "response.output_text.done", map[string]any{
			"type":            "response.output_text.done",
			"item_id":         "msg_1",
			"output_index":    0,
			"content_index":   0,
			"text":            "[EMAIL_1]",
			"sequence_number": 3,
		})
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/responses", []byte(`{"input":"user@example.com"}`), []string{"unused"})

	var sequences []int

	deltas := 0

	for _, event := range events {
		if event.data["type"] != "response.output_text.delta" {
			continue
		}

		deltas++

		sequence, ok := event.data[fieldSequence].(float64)
		if !ok {
			t.Fatalf("delta holds no sequence_number: %v", event.data)
		}

		sequences = append(sequences, int(sequence))
	}

	if deltas != 2 {
		t.Errorf("deltas = %d, want the two real deltas", deltas)
	}

	if len(sequences) != 2 || sequences[0] != 1 || sequences[1] != 2 {
		t.Errorf("sequences = %v, want [1 2]", sequences)
	}

	if got := responsesText(t, events); got != "user@example.com" {
		t.Errorf("deltas = %q, want the restored email", got)
	}
}

func TestResponsesRefusalSplits(t *testing.T) {
	t.Parallel()

	refusalHandler := func(w http.ResponseWriter, r *http.Request) {
		parts := splitPartsInHandler(r.Header.Get("X-Split"))

		w.Header().Set("Content-Type", "text/event-stream")

		for _, part := range parts {
			writeSSE(w, "response.refusal.delta", map[string]any{
				"type":          "response.refusal.delta",
				"item_id":       "msg_1",
				"output_index":  0,
				"content_index": 0,
				"delta":         part,
			})
		}

		full := strings.Join(parts, "")

		writeSSE(w, "response.refusal.done", map[string]any{
			"type":          "response.refusal.done",
			"item_id":       "msg_1",
			"output_index":  0,
			"content_index": 0,
			"refusal":       full,
		})
	}

	fake := newFakeUpstream(t, refusalHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	body := []byte(`{"input":"user@example.com"}`)

	forEachSplit(t, "[EMAIL_1]", func(t *testing.T, parts []string) {
		t.Helper()

		events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/responses", body, parts)

		if got := responseFieldText(t, events, "response.refusal.delta", fieldDelta); got != "user@example.com" {
			t.Errorf("refusal deltas = %q, want the restored email", got)
		}

		if got := responseFieldText(t, events, "response.refusal.done", "refusal"); got != "user@example.com" {
			t.Errorf("refusal done = %q, want the restored email", got)
		}
	})
}

func TestResponsesReasoningSummarySplits(t *testing.T) {
	t.Parallel()

	summaryHandler := func(w http.ResponseWriter, r *http.Request) {
		parts := splitPartsInHandler(r.Header.Get("X-Split"))

		w.Header().Set("Content-Type", "text/event-stream")

		for _, part := range parts {
			writeSSE(w, "response.reasoning_summary_text.delta", map[string]any{
				"type":          "response.reasoning_summary_text.delta",
				"item_id":       "rs_1",
				"output_index":  0,
				"summary_index": 0,
				"delta":         part,
			})
		}

		writeSSE(w, "response.reasoning_summary_text.done", map[string]any{
			"type":          "response.reasoning_summary_text.done",
			"item_id":       "rs_1",
			"output_index":  0,
			"summary_index": 0,
			"text":          strings.Join(parts, ""),
		})
	}

	fake := newFakeUpstream(t, summaryHandler)
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	body := []byte(`{"input":"user@example.com"}`)

	forEachSplit(t, "[EMAIL_1]", func(t *testing.T, parts []string) {
		t.Helper()

		events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/responses", body, parts)

		if got := responseFieldText(t, events, "response.reasoning_summary_text.delta", fieldDelta); got != "user@example.com" {
			t.Errorf("summary deltas = %q, want the restored email", got)
		}

		if got := responseFieldText(t, events, "response.reasoning_summary_text.done", "text"); got != "user@example.com" {
			t.Errorf("summary done = %q, want the restored email", got)
		}
	})
}

// responseFieldText joins one string field of every event of one type.
func responseFieldText(t *testing.T, events []sseEvent, eventType, field string) string {
	t.Helper()

	var text strings.Builder

	for _, event := range events {
		if event.data[fieldType] != eventType {
			continue
		}

		value, _ := event.data[field].(string)
		text.WriteString(value)
	}

	return text.String()
}

func TestResponsesSyntheticCarriesSequence(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, "response.output_text.delta", map[string]any{
			"type":            "response.output_text.delta",
			"item_id":         "msg_1",
			"output_index":    0,
			"content_index":   0,
			"delta":           "hello [EM",
			"sequence_number": 1,
		})
		writeSSE(w, "response.in_progress", map[string]any{
			"type":            "response.in_progress",
			"sequence_number": 2,
		})
		writeSSE(w, "response.output_text.done", map[string]any{
			"type":            "response.output_text.done",
			"item_id":         "msg_1",
			"output_index":    0,
			"content_index":   0,
			"text":            "hello [EMAIL_1]",
			"sequence_number": 3,
		})
	})
	gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"openai": fake.server.URL})

	events := postParts(t, gateway.Client(), gateway.URL, "/openai/v1/responses", []byte(`{"input":"user@example.com"}`), []string{"unused"})

	found := false

	for _, event := range events {
		if event.data[fieldType] != "response.output_text.delta" {
			continue
		}

		delta, _ := event.data[fieldDelta].(string)
		if delta != "[EM" {
			continue
		}

		found = true

		if event.data[fieldSequence] != float64(3) {
			t.Errorf("sequence_number = %v, want the last real number 3", event.data[fieldSequence])
		}

		if event.data["item_id"] != "msg_1" || event.data["output_index"] != float64(0) || event.data["content_index"] != float64(0) {
			t.Errorf("event fields = %v, want the item and indexes", event.data)
		}
	}

	if !found {
		t.Fatal("the synthetic delta was not sent")
	}

	if got := responsesText(t, events); got != "hello [EM" {
		t.Errorf("deltas = %q, want the held fragment", got)
	}
}
