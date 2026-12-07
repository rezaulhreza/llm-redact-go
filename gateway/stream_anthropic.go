package gateway

import "strconv"

// anthropicEvent restores one Anthropic Messages event.
func (stream *streamReader) anthropicEvent(root *jsonNode, ending string) []string {
	eventType, _ := nodeString(root, fieldType)

	switch eventType {
	case "content_block_delta":
		stream.anthropicDelta(root)
	case "content_block_stop":
		index, _ := nodeInt(root, fieldIndex)

		if state := stream.take(anthropicKey(index)); state != nil {
			return anthropicHeldEvents(state, state.restorer.Flush(), ending)
		}
	case "message_stop":
		return stream.anthropicHeldAll(ending)
	}

	return nil
}

// anthropicDelta restores a text, thinking or tool input fragment.
func (stream *streamReader) anthropicDelta(root *jsonNode) {
	index, _ := nodeInt(root, fieldIndex)

	delta := memberOf(root, fieldDelta)
	if delta == nil {
		return
	}

	deltaType, _ := nodeString(delta, fieldType)

	var (
		key   string
		shape deltaShape
		field string
	)

	switch deltaType {
	case "text_delta":
		key, shape, field = anthropicKey(index), shapeText, "text"
	case "thinking_delta":
		key, shape, field = anthropicKey(index), shapeThinking, "thinking"
	case "input_json_delta":
		key, shape, field = anthropicKey(index), shapeInputJSON, "partial_json"
	default:
		return
	}

	value, exists := nodeString(delta, field)
	if !exists {
		return
	}

	state := stream.restorerFor(key, shape)
	state.index = index
	state.field = field
	setString(delta, field, state.restorer.Write(value))
}

// anthropicHeldAll flushes every remaining Anthropic block.
func (stream *streamReader) anthropicHeldAll(ending string) []string {
	var events []string

	for _, state := range stream.takeAll() {
		events = append(events, anthropicHeldEvents(state, state.restorer.Flush(), ending)...)
	}

	return events
}

// anthropicHeldEvents builds the delta event for a held-back fragment.
func anthropicHeldEvents(state *restorerState, held, ending string) []string {
	if held == "" {
		return nil
	}

	var builder []byte

	builder = append(builder, "event: content_block_delta"...)
	builder = append(builder, ending...)
	builder = append(builder, `data: {"type":"content_block_delta","index":`...)
	builder = strconv.AppendInt(builder, int64(state.index), 10)
	builder = append(builder, `,"delta":{"type":"`...)

	switch state.shape {
	case shapeText:
		builder = append(builder, "text_delta"...)
	case shapeThinking:
		builder = append(builder, "thinking_delta"...)
	case shapeInputJSON:
		builder = append(builder, "input_json_delta"...)
	case shapeArguments, shapeLegacyText, shapeReasoning:
		return nil
	}

	builder = append(builder, `","`...)
	builder = append(builder, state.field...)
	builder = append(builder, `":`...)
	builder = appendJSONString(builder, held)
	builder = append(builder, '}', '}')
	builder = append(builder, ending...)
	builder = append(builder, ending...)

	return []string{string(builder)}
}

// anthropicKey names one content block.
func anthropicKey(index int) string {
	return "a:" + strconv.Itoa(index)
}
