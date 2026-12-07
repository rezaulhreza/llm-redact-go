package gateway

import "strconv"

// responsesEvent restores one Responses event.
func (stream *streamReader) responsesEvent(root *jsonNode, ending string) []string {
	eventType, _ := nodeString(root, fieldType)

	switch eventType {
	case "response.output_text.delta":
		stream.responsesTextDelta(root)
	case "response.function_call_arguments.delta":
		stream.responsesArgumentsDelta(root)
	case "response.output_text.done":
		return stream.responsesFlushContent(root, ending)
	case "response.function_call_arguments.done":
		return stream.responsesFlushArguments(root, ending)
	case "response.content_part.done", "response.output_item.done":
		return stream.responsesFlushItem(root, ending)
	case "response.completed":
		return stream.responsesFlushAll(ending)
	}

	return nil
}

// responsesTextDelta restores one output text fragment.
func (stream *streamReader) responsesTextDelta(root *jsonNode) {
	value, exists := nodeString(root, fieldDelta)
	if !exists {
		return
	}

	itemID, _ := nodeString(root, "item_id")
	outputIndex, _ := nodeInt(root, "output_index")
	contentIndex, _ := nodeInt(root, "content_index")

	state := stream.restorerFor(responseContentKey(itemID, outputIndex, contentIndex), shapeText)
	state.itemID = itemID
	state.outputIndex = outputIndex
	state.contentIndex = contentIndex
	state.field = fieldDelta

	setString(root, fieldDelta, state.restorer.Write(value))
}

// responsesArgumentsDelta restores one function argument fragment.
func (stream *streamReader) responsesArgumentsDelta(root *jsonNode) {
	value, exists := nodeString(root, fieldDelta)
	if !exists {
		return
	}

	itemID, _ := nodeString(root, "item_id")
	outputIndex, _ := nodeInt(root, "output_index")

	state := stream.restorerFor(responseArgumentsKey(itemID, outputIndex), shapeArguments)
	state.itemID = itemID
	state.outputIndex = outputIndex
	state.field = fieldDelta

	setString(root, fieldDelta, state.restorer.Write(value))
}

// responsesFlushContent sends the held text of one output text part.
func (stream *streamReader) responsesFlushContent(root *jsonNode, ending string) []string {
	itemID, _ := nodeString(root, "item_id")
	outputIndex, _ := nodeInt(root, "output_index")
	contentIndex, _ := nodeInt(root, "content_index")

	state := stream.take(responseContentKey(itemID, outputIndex, contentIndex))
	if state == nil {
		return nil
	}

	return responseHeldEvents(state, state.restorer.Flush(), ending)
}

// responsesFlushArguments sends the held text of one function call.
func (stream *streamReader) responsesFlushArguments(root *jsonNode, ending string) []string {
	itemID, _ := nodeString(root, "item_id")
	outputIndex, _ := nodeInt(root, "output_index")

	state := stream.take(responseArgumentsKey(itemID, outputIndex))
	if state == nil {
		return nil
	}

	return responseHeldEvents(state, state.restorer.Flush(), ending)
}

// responsesFlushItem sends the held text of every part of one item.
func (stream *streamReader) responsesFlushItem(root *jsonNode, ending string) []string {
	itemID, _ := nodeString(root, "item_id")
	outputIndex, _ := nodeInt(root, "output_index")

	var events []string

	for _, state := range stream.takePrefix(responseItemPrefix(itemID, outputIndex)) {
		events = append(events, responseHeldEvents(state, state.restorer.Flush(), ending)...)
	}

	return events
}

// responsesFlushAll sends every remaining held fragment.
func (stream *streamReader) responsesFlushAll(ending string) []string {
	var events []string

	for _, state := range stream.takeAll() {
		events = append(events, responseHeldEvents(state, state.restorer.Flush(), ending)...)
	}

	return events
}

// responseHeldEvents builds the delta event for a held-back fragment.
func responseHeldEvents(state *restorerState, held, ending string) []string {
	if held == "" {
		return nil
	}

	switch state.shape {
	case shapeText:
		event := objectNode(
			jsonMember{key: fieldType, value: stringNode("response.output_text.delta")},
		)

		if state.itemID != "" {
			event.members = append(event.members, jsonMember{key: "item_id", value: stringNode(state.itemID)})
		}

		event.members = append(
			event.members,
			jsonMember{key: "output_index", value: numberNode(state.outputIndex)},
			jsonMember{key: "content_index", value: numberNode(state.contentIndex)},
			jsonMember{key: fieldDelta, value: stringNode(held)},
		)

		return []string{responseEvent("response.output_text.delta", event, ending)}
	case shapeArguments:
		event := objectNode(
			jsonMember{key: fieldType, value: stringNode("response.function_call_arguments.delta")},
		)

		if state.itemID != "" {
			event.members = append(event.members, jsonMember{key: "item_id", value: stringNode(state.itemID)})
		}

		event.members = append(
			event.members,
			jsonMember{key: "output_index", value: numberNode(state.outputIndex)},
			jsonMember{key: fieldDelta, value: stringNode(held)},
		)

		return []string{responseEvent("response.function_call_arguments.delta", event, ending)}
	case shapeThinking, shapeInputJSON, shapeLegacyText, shapeReasoning:
		return nil
	}

	return nil
}

// responseEvent renders one named Responses event.
func responseEvent(name string, node *jsonNode, ending string) string {
	return "event: " + name + ending + "data: " + string(node.appendTo(nil)) + ending + ending
}

// responseContentKey names one output text part.
func responseContentKey(itemID string, outputIndex, contentIndex int) string {
	return responseItemPrefix(itemID, outputIndex) + "content:" + strconv.Itoa(contentIndex)
}

// responseArgumentsKey names the arguments of one function call.
func responseArgumentsKey(itemID string, outputIndex int) string {
	return responseItemPrefix(itemID, outputIndex) + "args"
}

// responseItemPrefix names every part of one item. The output index is the
// fallback when the provider sends no item id.
func responseItemPrefix(itemID string, outputIndex int) string {
	if itemID == "" {
		itemID = "index:" + strconv.Itoa(outputIndex)
	}

	return "r:" + itemID + ":"
}
