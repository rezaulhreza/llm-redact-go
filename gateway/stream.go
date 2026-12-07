package gateway

import (
	"bufio"
	"io"
	"slices"
	"strconv"
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// JSON field names that repeat across the stream formats.
const (
	fieldChoices      = "choices"
	fieldDelta        = "delta"
	fieldFinishReason = "finish_reason"
	fieldIndex        = "index"
)

// deltaShape names the event a held-back fragment belongs to, so it can be
// sent on in the same shape when the block ends.
type deltaShape uint8

const (
	shapeText deltaShape = iota
	shapeThinking
	shapeInputJSON
	shapeArguments
	shapeLegacyText
	shapeReasoning
)

// restorerState is one stream restorer and the fields needed to build the
// event that carries its held-back text.
type restorerState struct {
	restorer     streamRestorer
	shape        deltaShape
	index        int
	field        string
	toolIndex    int
	itemID       string
	outputIndex  int
	contentIndex int
}

// streamReader turns a server-sent event stream into a restored stream.
//
// It reads a whole event before it writes one, because a held-back fragment
// must be sent before the event that ends its block. Each Read returns what
// is ready, and the proxy flushes after every write.
type streamReader struct {
	body      io.ReadCloser
	reader    *bufio.Reader
	session   *redact.Session
	format    wireFormat
	block     []string
	pending   []byte
	err       error
	restorers map[string]*restorerState
}

// newStreamReader wraps a streamed reply.
func newStreamReader(body io.ReadCloser, session *redact.Session, format wireFormat) *streamReader {
	return &streamReader{
		body:      body,
		reader:    bufio.NewReader(body),
		session:   session,
		format:    format,
		restorers: map[string]*restorerState{},
	}
}

// Read returns the next transformed bytes.
func (stream *streamReader) Read(buffer []byte) (int, error) {
	for len(stream.pending) == 0 {
		if stream.err != nil {
			return 0, stream.err
		}

		stream.fill()
	}

	read := copy(buffer, stream.pending)
	stream.pending = stream.pending[read:]

	return read, nil
}

// Close closes the upstream body.
func (stream *streamReader) Close() error {
	return stream.body.Close()
}

// fill reads one line and appends its output to pending.
func (stream *streamReader) fill() {
	line, err := stream.reader.ReadString('\n')
	if len(line) > 0 {
		stream.pending = append(stream.pending, stream.consume(line)...)
	}

	if err == nil {
		return
	}

	stream.pending = append(stream.pending, stream.flushBlock()...)
	stream.err = err
}

// consume adds a line to the current event and returns output when the event
// is complete.
func (stream *streamReader) consume(line string) []byte {
	trimmed := strings.TrimRight(line, "\r\n")

	if trimmed == "" {
		return append(stream.flushBlock(), line...)
	}

	// A new event name closes the previous event, for a server that omits the
	// blank line between events.
	if strings.HasPrefix(trimmed, "event:") && len(stream.block) > 0 {
		output := stream.flushBlock()
		stream.block = append(stream.block[:0], line)

		return output
	}

	stream.block = append(stream.block, line)

	return nil
}

// flushBlock transforms the lines of one event and returns them, with any
// held-back fragment sent first.
func (stream *streamReader) flushBlock() []byte {
	if len(stream.block) == 0 {
		return nil
	}

	var before, after []string

	lines := make([]string, len(stream.block))
	copy(lines, stream.block)

	for index, line := range stream.block {
		if !isDataLine(line) {
			continue
		}

		changedBefore, changedAfter, changed := stream.transformDataLine(line)
		before = append(before, changedBefore...)
		after = append(after, changedAfter...)
		lines[index] = changed
	}

	stream.block = stream.block[:0]

	var builder strings.Builder
	for _, event := range before {
		builder.WriteString(event)
	}

	for _, line := range lines {
		builder.WriteString(line)
	}

	for _, event := range after {
		builder.WriteString(event)
	}

	return []byte(builder.String())
}

// transformDataLine transforms one data line and returns the events to send
// before and after it, plus the line itself.
func (stream *streamReader) transformDataLine(line string) (before, after []string, changed string) {
	trimmed := strings.TrimRight(line, "\r\n")
	ending := line[len(trimmed):]
	payload := strings.TrimPrefix(trimmed, "data:")
	payload = strings.TrimPrefix(payload, " ")

	if payload == "" || payload == "[DONE]" {
		return nil, nil, line
	}

	root, err := parseJSON([]byte(payload))
	if err != nil {
		return nil, nil, line
	}

	// Every string is restored before the fragments are handled. A value
	// that holds a JSON document of its own is escaped for that document.
	inner := stream.innerJSONNodes(root)

	walk(root, "", func(node *jsonNode, key string) {
		if inner[node] || isInnerJSONKey(key) {
			node.text = restoreInnerJSON(stream.session, node.text)

			return
		}

		node.text = stream.session.Restore(node.text)
	})

	switch stream.format {
	case formatAnthropic:
		before = stream.anthropicEvent(root, ending)
	case formatChat:
		before, after = stream.chatEvent(root, ending)
	case formatCompletions:
		before, after = stream.legacyEvent(root, ending)
	case formatResponses:
		before = stream.responsesEvent(root, ending)
	case formatEmbeddings, formatUnknown:
	}

	return before, after, "data: " + string(root.appendTo(make([]byte, 0, len(payload)))) + ending
}

// innerJSONNodes returns the nodes of this event that hold a JSON document
// under a key that does not name that fact, such as the delta of a function
// argument event.
func (stream *streamReader) innerJSONNodes(root *jsonNode) map[*jsonNode]bool {
	if stream.format != formatResponses {
		return nil
	}

	eventType, _ := nodeString(root, "type")
	if eventType != "response.function_call_arguments.delta" {
		return nil
	}

	delta := memberOf(root, fieldDelta)
	if delta == nil {
		return nil
	}

	return map[*jsonNode]bool{delta: true}
}

// isDataLine reports whether a line carries event data.
func isDataLine(line string) bool {
	return strings.HasPrefix(strings.TrimRight(line, "\r\n"), "data:")
}

// streamRestorer restores one stream of fragments.
type streamRestorer interface {
	Write(piece string) string
	Flush() string
}

// restorerFor returns the restorer for a key, creating it on first use. A
// fragment that is itself JSON gets the escaping restorer.
func (stream *streamReader) restorerFor(key string, shape deltaShape) *restorerState {
	if state, exists := stream.restorers[key]; exists {
		return state
	}

	var restorer streamRestorer

	switch shape {
	case shapeInputJSON, shapeArguments:
		restorer = newJSONRestorer(stream.session)
	case shapeText, shapeThinking, shapeReasoning, shapeLegacyText:
		restorer = stream.session.Restorer()
	}

	state := &restorerState{restorer: restorer, shape: shape}
	stream.restorers[key] = state

	return state
}

// take removes a restorer and returns it.
func (stream *streamReader) take(key string) *restorerState {
	state := stream.restorers[key]
	delete(stream.restorers, key)

	return state
}

// takePrefix removes every restorer under a key prefix, in sorted order so
// the output is stable.
func (stream *streamReader) takePrefix(prefix string) []*restorerState {
	keys := make([]string, 0, len(stream.restorers))

	for key := range stream.restorers {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}

	slices.Sort(keys)

	states := make([]*restorerState, 0, len(keys))
	for _, key := range keys {
		states = append(states, stream.take(key))
	}

	return states
}

// takeAll removes every restorer.
func (stream *streamReader) takeAll() []*restorerState {
	return stream.takePrefix("")
}

// anthropicEvent restores one Anthropic Messages event.
func (stream *streamReader) anthropicEvent(root *jsonNode, ending string) []string {
	eventType, _ := nodeString(root, "type")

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

	deltaType, _ := nodeString(delta, "type")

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

// nodeString returns a string member.
func nodeString(node *jsonNode, key string) (string, bool) {
	member := memberOf(node, key)
	if member == nil || member.kind != jsonString {
		return "", false
	}

	return member.text, true
}

// nodeInt returns an integer member.
func nodeInt(node *jsonNode, key string) (int, bool) {
	member := memberOf(node, key)
	if member == nil || member.kind != jsonNumber {
		return 0, false
	}

	value, err := strconv.Atoi(member.text)
	if err != nil {
		return 0, false
	}

	return value, true
}

// memberOf returns one member of an object.
func memberOf(node *jsonNode, key string) *jsonNode {
	if node == nil || node.kind != jsonObject {
		return nil
	}

	for _, member := range node.members {
		if member.key == key {
			return member.value
		}
	}

	return nil
}

// setString replaces the text of a string member.
func setString(node *jsonNode, key, text string) {
	member := memberOf(node, key)
	if member == nil || member.kind != jsonString {
		return
	}

	member.text = text
}

// setMember replaces a member value, or adds it at the end.
func setMember(node *jsonNode, key string, value *jsonNode) {
	for index := range node.members {
		if node.members[index].key == key {
			node.members[index].value = value

			return
		}
	}

	node.members = append(node.members, jsonMember{key: key, value: value})
}

// objectNode builds an object from named members.
func objectNode(members ...jsonMember) *jsonNode {
	return &jsonNode{kind: jsonObject, members: members}
}

// stringNode builds a string value.
func stringNode(text string) *jsonNode {
	return &jsonNode{kind: jsonString, text: text}
}

// numberNode builds a number value.
func numberNode(number int) *jsonNode {
	return &jsonNode{kind: jsonNumber, text: strconv.Itoa(number)}
}

// nullNode builds a null value.
func nullNode() *jsonNode {
	return &jsonNode{kind: jsonNull}
}

// arrayNode builds an array from values.
func arrayNode(items ...*jsonNode) *jsonNode {
	return &jsonNode{kind: jsonArray, items: items}
}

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

// responsesEvent restores one Responses event.
func (stream *streamReader) responsesEvent(root *jsonNode, ending string) []string {
	eventType, _ := nodeString(root, "type")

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
			jsonMember{key: "type", value: stringNode("response.output_text.delta")},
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
			jsonMember{key: "type", value: stringNode("response.function_call_arguments.delta")},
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
