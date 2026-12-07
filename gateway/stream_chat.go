package gateway

import "strconv"

// chatEvent restores one Chat Completions chunk. A chunk that carries both a
// fragment and a finish reason is split, so held text is not sent after the
// client has been told the choice finished.
func (stream *streamReader) chatEvent(root *jsonNode, ending string) (before, after []string) {
	choices := memberOf(root, fieldChoices)
	if choices == nil || choices.kind != jsonArray {
		return nil, nil
	}

	for _, choice := range choices.items {
		if choice.kind != jsonObject {
			continue
		}

		index, _ := nodeInt(choice, fieldIndex)

		if delta := memberOf(choice, fieldDelta); delta != nil && delta.kind == jsonObject {
			stream.chatDelta(index, delta)
		}

		reason := memberOf(choice, fieldFinishReason)
		if reason == nil || reason.kind == jsonNull {
			continue
		}

		held := flushStates(stream.takePrefix(chatChoicePrefix(index)))
		if len(held) == 0 {
			continue
		}

		// Move the finish reason to its own chunk, after the held text.
		setMember(choice, fieldFinishReason, nullNode())

		for _, state := range held {
			after = append(after, chatChunk(root, index, chatDeltaFor(state.state, state.text), ending))
		}

		after = append(after, chatFinishChunk(root, index, reason, ending))
	}

	return nil, after
}

// chatDelta restores every text field of one delta, each with its own
// restorer, because a provider can send reasoning and content together.
func (stream *streamReader) chatDelta(choice int, delta *jsonNode) {
	if value, exists := nodeString(delta, "content"); exists {
		state := stream.restorerFor(chatKey(choice, "content"), shapeText)
		state.index = choice
		state.field = "content"
		setString(delta, "content", state.restorer.Write(value))
	}

	for _, field := range []string{"reasoning_content", "reasoning"} {
		value, exists := nodeString(delta, field)
		if !exists {
			continue
		}

		state := stream.restorerFor(chatKey(choice, field), shapeReasoning)
		state.index = choice
		state.field = field
		setString(delta, field, state.restorer.Write(value))
	}

	if calls := memberOf(delta, "tool_calls"); calls != nil && calls.kind == jsonArray {
		for _, call := range calls.items {
			toolIndex, _ := nodeInt(call, fieldIndex)
			function := memberOf(call, "function")

			value, exists := nodeString(function, "arguments")
			if !exists {
				continue
			}

			state := stream.restorerFor(chatToolKey(choice, toolIndex), shapeArguments)
			state.index = choice
			state.toolIndex = toolIndex
			setString(function, "arguments", state.restorer.Write(value))
		}
	}

	if call := memberOf(delta, "function_call"); call != nil {
		value, exists := nodeString(call, "arguments")
		if exists {
			state := stream.restorerFor(chatKey(choice, "function_call"), shapeArguments)
			state.index = choice
			state.toolIndex = -1
			setString(call, "arguments", state.restorer.Write(value))
		}
	}
}

// heldText is one flushed restorer and what it was holding.
type heldText struct {
	state *restorerState
	text  string
}

// flushStates flushes every state and keeps the ones that held text.
func flushStates(states []*restorerState) []heldText {
	held := make([]heldText, 0, len(states))

	for _, state := range states {
		if text := state.restorer.Flush(); text != "" {
			held = append(held, heldText{state: state, text: text})
		}
	}

	return held
}

// chatDeltaFor builds the delta object for a held-back fragment.
func chatDeltaFor(state *restorerState, held string) *jsonNode {
	switch state.shape {
	case shapeText:
		return objectNode(jsonMember{key: "content", value: stringNode(held)})
	case shapeReasoning:
		return objectNode(jsonMember{key: state.field, value: stringNode(held)})
	case shapeArguments:
		if state.toolIndex >= 0 {
			call := objectNode(
				jsonMember{key: fieldIndex, value: numberNode(state.toolIndex)},
				jsonMember{key: "function", value: objectNode(
					jsonMember{key: "arguments", value: stringNode(held)},
				)},
			)

			return objectNode(jsonMember{key: "tool_calls", value: arrayNode(call)})
		}

		return objectNode(jsonMember{key: "function_call", value: objectNode(
			jsonMember{key: "arguments", value: stringNode(held)},
		)})
	case shapeThinking, shapeInputJSON, shapeLegacyText:
		return nil
	}

	return nil
}

// chatChunk builds a chunk that carries one delta and no finish reason.
func chatChunk(root *jsonNode, choice int, delta *jsonNode, ending string) string {
	if delta == nil {
		return ""
	}

	chunk := copyChunkFields(root)
	chunk.members = append(chunk.members, jsonMember{key: fieldChoices, value: arrayNode(
		objectNode(
			jsonMember{key: fieldIndex, value: numberNode(choice)},
			jsonMember{key: fieldDelta, value: delta},
			jsonMember{key: fieldFinishReason, value: nullNode()},
		),
	)})

	return "data: " + string(chunk.appendTo(nil)) + ending + ending
}

// chatFinishChunk builds a chunk that only carries a finish reason.
func chatFinishChunk(root *jsonNode, choice int, reason *jsonNode, ending string) string {
	chunk := copyChunkFields(root)
	chunk.members = append(chunk.members, jsonMember{key: fieldChoices, value: arrayNode(
		objectNode(
			jsonMember{key: fieldIndex, value: numberNode(choice)},
			jsonMember{key: fieldDelta, value: objectNode()},
			jsonMember{key: fieldFinishReason, value: reason},
		),
	)})

	return "data: " + string(chunk.appendTo(nil)) + ending + ending
}

// copyChunkFields keeps the top-level fields of a chunk, apart from the
// choices and the usage that only the original event should carry.
func copyChunkFields(root *jsonNode) *jsonNode {
	chunk := objectNode()

	for _, member := range root.members {
		if member.key == fieldChoices || member.key == "usage" {
			continue
		}

		chunk.members = append(chunk.members, member)
	}

	return chunk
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

// legacyEvent restores one legacy Completions chunk.
func (stream *streamReader) legacyEvent(root *jsonNode, ending string) (before, after []string) {
	choices := memberOf(root, fieldChoices)
	if choices == nil || choices.kind != jsonArray {
		return nil, nil
	}

	for _, choice := range choices.items {
		if choice.kind != jsonObject {
			continue
		}

		index, _ := nodeInt(choice, fieldIndex)

		if value, exists := nodeString(choice, "text"); exists {
			state := stream.restorerFor(legacyKey(index), shapeLegacyText)
			state.index = index
			setString(choice, "text", state.restorer.Write(value))
		}

		reason := memberOf(choice, fieldFinishReason)
		if reason == nil || reason.kind == jsonNull {
			continue
		}

		state := stream.take(legacyKey(index))
		if state == nil {
			continue
		}

		held := state.restorer.Flush()
		if held == "" {
			continue
		}

		setMember(choice, fieldFinishReason, nullNode())

		after = append(after, legacyChunk(root, index, held, ending))
		after = append(after, chatFinishChunk(root, index, reason, ending))
	}

	return nil, after
}

// legacyChunk builds a completion chunk that carries held text.
func legacyChunk(root *jsonNode, choice int, held, ending string) string {
	chunk := copyChunkFields(root)
	chunk.members = append(chunk.members, jsonMember{key: fieldChoices, value: arrayNode(
		objectNode(
			jsonMember{key: fieldIndex, value: numberNode(choice)},
			jsonMember{key: "text", value: stringNode(held)},
			jsonMember{key: fieldFinishReason, value: nullNode()},
		),
	)})

	return "data: " + string(chunk.appendTo(nil)) + ending + ending
}

// legacyKey names the text of one completion choice.
func legacyKey(choice int) string {
	return "l:" + strconv.Itoa(choice)
}
