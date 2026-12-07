package gateway

import "strconv"

// responsesEvent restores one Responses event.
func (stream *streamReader) responsesEvent(root *jsonNode, result *eventResult) {
	eventType, _ := nodeString(root, fieldType)

	switch eventType {
	case "response.output_text.delta":
		stream.responsesDelta(root, result, shapeText, "content_index", responseContentKey)
	case "response.function_call_arguments.delta":
		stream.responsesDelta(root, result, shapeArguments, "", responseArgumentsKey)
	case "response.reasoning_summary_text.delta":
		stream.responsesDelta(root, result, shapeSummary, "summary_index", responseSummaryKey)
	case "response.refusal.delta":
		stream.responsesDelta(root, result, shapeRefusal, "content_index", responseRefusalKey)
	case "response.output_text.done":
		stream.flushKey(responseContentKey(responseFields(root)), result, root)
	case "response.function_call_arguments.done":
		stream.flushKey(responseArgumentsKey(responseFields(root)), result, root)
	case "response.reasoning_summary_text.done":
		stream.flushKey(responseSummaryKey(responseFields(root)), result, root)
	case "response.refusal.done":
		stream.flushKey(responseRefusalKey(responseFields(root)), result, root)
	case "response.content_part.done", "response.output_item.done":
		itemID, outputIndex, _ := responseFields(root)
		stream.flushPrefix(responseItemPrefix(itemID, outputIndex), result, root)
	case "response.completed":
		stream.flushAll(result, root)
	}
}

// responsesDelta restores one delta of one response item. The index field
// names the part that the delta belongs to.
func (stream *streamReader) responsesDelta(
	root *jsonNode,
	result *eventResult,
	shape deltaShape,
	indexField string,
	keyFor func(itemID string, outputIndex, index int) string,
) {
	value, exists := nodeString(root, fieldDelta)
	if !exists {
		return
	}

	itemID, outputIndex, index := responseIndexes(root, indexField)
	key := keyFor(itemID, outputIndex, index)

	state := stream.restorerFor(key, shape)
	state.itemID = itemID
	state.outputIndex = outputIndex

	switch shape {
	case shapeText, shapeRefusal:
		state.contentIndex = index
	case shapeSummary:
		state.summaryIndex = index
	case shapeThinking, shapeInputJSON, shapeArguments, shapeLegacyText, shapeReasoning:
	}

	node := memberOf(root, fieldDelta)
	node.setText(state.restorer.Write(value))
	result.fields[key] = node
}

// responseFields returns the three index values that a done event carries.
func responseFields(root *jsonNode) (itemID string, outputIndex, index int) {
	return responseIndexes(root, "content_index")
}

// responseIndexes reads an item id and its indexes.
func responseIndexes(root *jsonNode, indexField string) (itemID string, outputIndex, index int) {
	itemID, _ = nodeString(root, "item_id")
	outputIndex, _ = nodeInt(root, "output_index")

	if indexField != "" {
		index, _ = nodeInt(root, indexField)
	}

	return itemID, outputIndex, index
}

// responseContentKey names one output text part.
func responseContentKey(itemID string, outputIndex, contentIndex int) string {
	return responseItemPrefix(itemID, outputIndex) + "content:" + strconv.Itoa(contentIndex)
}

// responseArgumentsKey names the arguments of one function call.
func responseArgumentsKey(itemID string, outputIndex, _ int) string {
	return responseItemPrefix(itemID, outputIndex) + "args"
}

// responseSummaryKey names one reasoning summary part.
func responseSummaryKey(itemID string, outputIndex, summaryIndex int) string {
	return responseItemPrefix(itemID, outputIndex) + "summary:" + strconv.Itoa(summaryIndex)
}

// responseRefusalKey names one refusal part.
func responseRefusalKey(itemID string, outputIndex, contentIndex int) string {
	return responseItemPrefix(itemID, outputIndex) + "refusal:" + strconv.Itoa(contentIndex)
}

// responseItemPrefix names every part of one item. The output index is the
// fallback when the provider sends no item id.
func responseItemPrefix(itemID string, outputIndex int) string {
	if itemID == "" {
		itemID = "index:" + strconv.Itoa(outputIndex)
	}

	return "r:" + itemID + ":"
}

// responseSynthetic builds a delta event for a held fragment. It is used only
// when no held event carries the field.
//
// The upstream owns sequence_number. A synthetic event has no number of its
// own, so it reuses the last one the upstream sent. Inventing a new number
// would break the order the client tracks.
func responseSynthetic(
	state *restorerState,
	text string,
	trigger *jsonNode,
	lastSequence int,
	hasSequence bool,
	ending string,
) []string {
	eventType := ""
	indexField := ""

	switch state.shape {
	case shapeText:
		eventType, indexField = "response.output_text.delta", "content_index"
	case shapeArguments:
		eventType = "response.function_call_arguments.delta"
	case shapeSummary:
		eventType, indexField = "response.reasoning_summary_text.delta", "summary_index"
	case shapeRefusal:
		eventType, indexField = "response.refusal.delta", "content_index"
	case shapeThinking, shapeInputJSON, shapeLegacyText, shapeReasoning:
		return nil
	}

	itemID, outputIndex, index := responseSyntheticFields(state, trigger, indexField)

	event := objectNode(
		jsonMember{key: fieldType, value: stringNode(eventType)},
	)

	if itemID != "" {
		event.members = append(event.members, jsonMember{key: "item_id", value: stringNode(itemID)})
	}

	event.members = append(event.members, jsonMember{key: "output_index", value: numberNode(outputIndex)})

	if indexField != "" {
		event.members = append(event.members, jsonMember{key: indexField, value: numberNode(index)})
	}

	if trigger != nil {
		if logprobs := memberOf(trigger, "logprobs"); logprobs != nil {
			event.members = append(event.members, jsonMember{key: "logprobs", value: logprobs})
		}
	}

	event.members = append(event.members, jsonMember{key: fieldDelta, value: stringNode(text)})

	if hasSequence {
		event.members = append(event.members, jsonMember{key: fieldSequence, value: numberNode(lastSequence)})
	}

	return []string{responseEvent(eventType, event, ending)}
}

// responseSyntheticFields returns the fields for a synthetic event, taking
// them from the trigger when it carries them.
func responseSyntheticFields(state *restorerState, trigger *jsonNode, indexField string) (string, int, int) {
	itemID := state.itemID
	outputIndex := state.outputIndex
	index := 0

	switch state.shape {
	case shapeSummary:
		index = state.summaryIndex
	case shapeText, shapeRefusal:
		index = state.contentIndex
	case shapeThinking, shapeInputJSON, shapeArguments, shapeLegacyText, shapeReasoning:
	}

	if trigger != nil {
		if value, exists := nodeString(trigger, "item_id"); exists {
			itemID = value
		}

		if value, exists := nodeInt(trigger, "output_index"); exists {
			outputIndex = value
		}

		if indexField != "" {
			if value, exists := nodeInt(trigger, indexField); exists {
				index = value
			}
		}
	}

	return itemID, outputIndex, index
}

// responseEvent renders one named Responses event.
func responseEvent(name string, node *jsonNode, ending string) string {
	return "event: " + name + ending + "data: " + string(node.appendTo(nil)) + ending + ending
}
