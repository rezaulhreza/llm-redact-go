package gateway

import "strconv"

// chatEvent restores one Chat Completions chunk.
func (stream *streamReader) chatEvent(root *jsonNode, result *eventResult) {
	choices := memberOf(root, fieldChoices)
	if choices == nil || choices.kind != jsonArray {
		return
	}

	for _, choice := range choices.items {
		if choice.kind != jsonObject {
			continue
		}

		index, _ := nodeInt(choice, fieldIndex)

		if delta := memberOf(choice, fieldDelta); delta != nil && delta.kind == jsonObject {
			stream.chatDelta(index, delta, result)
		}

		reason := memberOf(choice, fieldFinishReason)
		if reason != nil && reason.kind != jsonNull {
			stream.flushPrefix(chatChoicePrefix(index), result, root)
		}
	}
}

// chatDelta restores every text field of one delta. A provider can send
// reasoning, content and tool arguments together.
func (stream *streamReader) chatDelta(choice int, delta *jsonNode, result *eventResult) {
	if value, exists := nodeString(delta, "content"); exists {
		state := stream.writeField(result, delta, "content", chatKey(choice, "content"), shapeText, value)
		state.index = choice
		state.field = "content"
	}

	for _, field := range []string{"reasoning_content", "reasoning"} {
		value, exists := nodeString(delta, field)
		if !exists {
			continue
		}

		state := stream.writeField(result, delta, field, chatKey(choice, field), shapeReasoning, value)
		state.index = choice
		state.field = field
	}

	if calls := memberOf(delta, "tool_calls"); calls != nil && calls.kind == jsonArray {
		for _, call := range calls.items {
			toolIndex, _ := nodeInt(call, fieldIndex)
			function := memberOf(call, "function")

			value, exists := nodeString(function, "arguments")
			if !exists {
				continue
			}

			state := stream.writeField(result, function, "arguments", chatToolKey(choice, toolIndex), shapeArguments, value)
			state.index = choice
			state.toolIndex = toolIndex
		}
	}

	if call := memberOf(delta, "function_call"); call != nil {
		if value, exists := nodeString(call, "arguments"); exists {
			state := stream.writeField(result, call, "arguments", chatKey(choice, "function_call"), shapeArguments, value)
			state.index = choice
			state.toolIndex = -1
		}
	}
}

// writeField restores one string field and records the node for the held
// event.
func (stream *streamReader) writeField(
	result *eventResult,
	parent *jsonNode,
	field, key string,
	shape deltaShape,
	value string,
) *restorerState {
	node := memberOf(parent, field)
	if node == nil {
		return nil
	}

	state := stream.restorerFor(key, shape)

	node.setText(state.restorer.Write(value))
	result.fields[key] = node

	return state
}

// chatKey names one text field of one choice.
func chatKey(choice int, field string) string {
	return chatChoicePrefix(choice) + field
}

// chatToolKey names the arguments of one tool call of one choice.
func chatToolKey(choice, tool int) string {
	return chatChoicePrefix(choice) + "tool:" + strconv.Itoa(tool)
}

// chatChoicePrefix names every restorer of one choice.
func chatChoicePrefix(choice int) string {
	return "c:" + strconv.Itoa(choice) + ":"
}

// chatSynthetic builds the chunk for a held fragment. It is used only when no
// real chunk carries the field.
func chatSynthetic(state *restorerState, text string, trigger *jsonNode, ending string) []string {
	delta := chatDeltaNode(state, text)
	if delta == nil {
		return nil
	}

	chunk := chunkEnvelope(trigger, "chat.completion.chunk")
	chunk.members = append(chunk.members, jsonMember{key: fieldChoices, value: arrayNode(
		objectNode(
			jsonMember{key: fieldIndex, value: numberNode(state.index)},
			jsonMember{key: fieldDelta, value: delta},
			jsonMember{key: fieldFinishReason, value: nullNode()},
		),
	)})

	return []string{"data: " + string(chunk.appendTo(nil)) + ending + ending}
}

// chatDeltaNode builds the delta for one shape.
func chatDeltaNode(state *restorerState, text string) *jsonNode {
	switch state.shape {
	case shapeText:
		return objectNode(jsonMember{key: "content", value: stringNode(text)})
	case shapeReasoning:
		return objectNode(jsonMember{key: state.field, value: stringNode(text)})
	case shapeArguments:
		if state.toolIndex >= 0 {
			call := objectNode(
				jsonMember{key: fieldIndex, value: numberNode(state.toolIndex)},
				jsonMember{key: "function", value: objectNode(
					jsonMember{key: "arguments", value: stringNode(text)},
				)},
			)

			return objectNode(jsonMember{key: "tool_calls", value: arrayNode(call)})
		}

		return objectNode(jsonMember{key: "function_call", value: objectNode(
			jsonMember{key: "arguments", value: stringNode(text)},
		)})
	case shapeThinking, shapeInputJSON, shapeLegacyText, shapeSummary, shapeRefusal:
		return nil
	}

	return nil
}

// chunkEnvelope keeps the top-level fields of a chunk, apart from the choices
// and the usage that only the original event should carry.
func chunkEnvelope(trigger *jsonNode, object string) *jsonNode {
	envelope := objectNode()

	if trigger != nil {
		for _, member := range trigger.members {
			if member.key == fieldChoices || member.key == "usage" {
				continue
			}

			envelope.members = append(envelope.members, member)
		}
	}

	if memberOf(envelope, "object") == nil {
		envelope.members = append(envelope.members, jsonMember{key: "object", value: stringNode(object)})
	}

	return envelope
}

// legacyEvent restores one legacy Completions chunk.
func (stream *streamReader) legacyEvent(root *jsonNode, result *eventResult) {
	choices := memberOf(root, fieldChoices)
	if choices == nil || choices.kind != jsonArray {
		return
	}

	for _, choice := range choices.items {
		if choice.kind != jsonObject {
			continue
		}

		index, _ := nodeInt(choice, fieldIndex)

		if value, exists := nodeString(choice, "text"); exists {
			node := memberOf(choice, "text")

			state := stream.restorerFor(legacyKey(index), shapeLegacyText)
			state.index = index

			node.setText(state.restorer.Write(value))
			result.fields[legacyKey(index)] = node
		}

		reason := memberOf(choice, fieldFinishReason)
		if reason != nil && reason.kind != jsonNull {
			stream.flushKey(legacyKey(index), result, root)
		}
	}
}

// legacyKey names the text of one completion choice.
func legacyKey(choice int) string {
	return "l:" + strconv.Itoa(choice)
}

// legacySynthetic builds the chunk for a held completion fragment.
func legacySynthetic(state *restorerState, text string, trigger *jsonNode, ending string) []string {
	if state.shape != shapeLegacyText {
		return nil
	}

	chunk := chunkEnvelope(trigger, "text_completion")
	chunk.members = append(chunk.members, jsonMember{key: fieldChoices, value: arrayNode(
		objectNode(
			jsonMember{key: fieldIndex, value: numberNode(state.index)},
			jsonMember{key: "text", value: stringNode(text)},
			jsonMember{key: fieldFinishReason, value: nullNode()},
		),
	)})

	return []string{"data: " + string(chunk.appendTo(nil)) + ending + ending}
}
