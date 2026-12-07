package gateway

import "strconv"

// anthropicEvent restores one Anthropic Messages event.
func (stream *streamReader) anthropicEvent(root *jsonNode, result *eventResult) {
	eventType, _ := nodeString(root, fieldType)

	switch eventType {
	case "content_block_delta":
		// A signature covers the thinking text. Complete that text before the
		// signature, so a held fragment cannot arrive after it.
		deltaType, _ := nodeString(memberOf(root, fieldDelta), fieldType)
		if deltaType == "signature_delta" {
			index, _ := nodeInt(root, fieldIndex)
			stream.flushKey(anthropicKey(index), result, root)

			return
		}

		stream.anthropicDelta(root, result)
	case "content_block_stop":
		index, _ := nodeInt(root, fieldIndex)
		stream.flushKey(anthropicKey(index), result, root)
	case "message_stop":
		stream.flushAll(result, root)
	}
}

// anthropicDelta restores a text, thinking or tool input fragment.
func (stream *streamReader) anthropicDelta(root *jsonNode, result *eventResult) {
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

	node := memberOf(delta, field)
	node.setText(state.restorer.Write(value))
	result.fields[key] = node
}

// anthropicKey names one content block.
func anthropicKey(index int) string {
	return "a:" + strconv.Itoa(index)
}

// anthropicSynthetic builds the delta event for a held fragment. It is used
// only when the provider sent another event between the fragment and the
// block end, so there is no real event to append to.
func anthropicSynthetic(state *restorerState, text, ending string) []string {
	deltaType := ""

	switch state.shape {
	case shapeText:
		deltaType = "text_delta"
	case shapeThinking:
		deltaType = "thinking_delta"
	case shapeInputJSON:
		deltaType = "input_json_delta"
	case shapeArguments, shapeLegacyText, shapeReasoning, shapeSummary, shapeRefusal:
		return nil
	}

	var builder []byte

	builder = append(builder, "event: content_block_delta"...)
	builder = append(builder, ending...)
	builder = append(builder, `data: {"type":"content_block_delta","index":`...)
	builder = strconv.AppendInt(builder, int64(state.index), 10)
	builder = append(builder, `,"delta":{"type":"`...)
	builder = append(builder, deltaType...)
	builder = append(builder, `","`...)
	builder = append(builder, state.field...)
	builder = append(builder, `":`...)
	builder = appendJSONString(builder, text)
	builder = append(builder, '}', '}')
	builder = append(builder, ending...)
	builder = append(builder, ending...)

	return []string{string(builder)}
}
