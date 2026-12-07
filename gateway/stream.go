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
	fieldType         = "type"
	fieldSequence     = "sequence_number"
)

// maxJoinedData limits a multi-line event that the reader joins before it
// parses. One event normally carries one data line, and a huge join would
// cost more than the restore is worth.
const maxJoinedData = 1 << 20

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
	shapeSummary
	shapeRefusal
)

// restorerState is one stream restorer and the fields needed to build the
// event that carries its held-back text.
type restorerState struct {
	key          string
	restorer     streamRestorer
	shape        deltaShape
	index        int
	field        string
	toolIndex    int
	itemID       string
	outputIndex  int
	contentIndex int
	summaryIndex int
}

// flushTask asks for one restorer to be flushed into the event that ends its
// block. The synthetic builder is used only when no held event has the field.
type flushTask struct {
	key       string
	state     *restorerState
	synthetic func(text string) []string
}

// eventResult is what one transformed event contributes.
type eventResult struct {
	root    *jsonNode
	fields  map[string]*jsonNode
	flushes []flushTask
	ok      bool
}

// heldBlock is one transformed event that is waiting for the next event, so a
// trailing label fragment can be resolved into it.
type heldBlock struct {
	root       *jsonNode
	fields     map[string]*jsonNode
	structural []string
	ending     string
	separator  []byte
}

// streamReader turns a server-sent event stream into a restored stream.
//
// It holds one event back. A label can be split across events, and the value
// that completes it belongs at the end of the event before it. Holding one
// event lets the reader append that value to a real event instead of sending
// a synthetic one. The cost is one event of latency.
type streamReader struct {
	body       io.ReadCloser
	reader     *bufio.Reader
	session    *redact.Session
	format     wireFormat
	block      []string
	pending    []byte
	err        error
	restorers  map[string]*restorerState
	held       *heldBlock
	ending     string
	lastSeq    int
	hasLastSeq bool
}

// newStreamReader wraps a streamed reply.
func newStreamReader(body io.ReadCloser, session *redact.Session, format wireFormat) *streamReader {
	return &streamReader{
		body:      body,
		reader:    bufio.NewReader(body),
		session:   session,
		format:    format,
		restorers: map[string]*restorerState{},
		ending:    "\n",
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

// fill reads one line and appends its output to pending. At the end of the
// stream it flushes every restorer, so a reply that dies mid-label still
// gives the client what it held.
func (stream *streamReader) fill() {
	line, err := stream.reader.ReadString('\n')
	if len(line) > 0 {
		stream.pending = append(stream.pending, stream.consume(line)...)
	}

	if err == nil {
		return
	}

	stream.pending = append(stream.pending, stream.flushBlock(nil)...)
	stream.pending = append(stream.pending, stream.finish()...)
	stream.err = err
}

// consume adds a line to the current event and returns output when the event
// is complete. A blank line carries the separator, because a held event keeps
// its separator until it is sent.
func (stream *streamReader) consume(line string) []byte {
	trimmed := strings.TrimRight(line, "\r\n")

	if trimmed == "" {
		return stream.flushBlock([]byte(line))
	}

	// A new event name closes the previous event, for a server that omits the
	// blank line between events.
	if strings.HasPrefix(trimmed, "event:") && len(stream.block) > 0 {
		output := stream.flushBlock(nil)
		stream.block = append(stream.block[:0], line)

		return output
	}

	stream.block = append(stream.block, line)

	return nil
}

// flushBlock transforms one event. One event carries one data line. When a
// provider writes several, this joins them with a newline as the SSE spec
// says, provided the join is small enough to parse.
func (stream *streamReader) flushBlock(separator []byte) []byte {
	if len(stream.block) == 0 {
		return nil
	}

	structural, payloads, ending := splitBlock(stream.block)
	original := stream.block

	stream.block = stream.block[:0]
	stream.ending = ending

	if separator == nil {
		separator = []byte(ending)
	}

	if len(payloads) == 0 {
		output := stream.emitHeld()

		for _, line := range structural {
			output = append(output, line...)
		}

		return append(output, separator...)
	}

	joined := strings.Join(payloads, "\n")
	if len(joined) > maxJoinedData {
		return stream.passThrough(original, separator)
	}

	result := stream.transformEvent(joined)
	if !result.ok {
		return stream.passThrough(original, separator)
	}

	var synthetics []string

	for _, task := range result.flushes {
		text := task.state.restorer.Flush()
		if text == "" {
			continue
		}

		if node := result.fields[task.key]; node != nil {
			appendText(node, text)

			continue
		}

		if node := heldField(stream.held, task.key); node != nil {
			appendText(node, text)

			continue
		}

		synthetics = append(synthetics, task.synthetic(text)...)
	}

	if len(result.fields) > 0 && len(result.flushes) == 0 {
		output := stream.emitHeld()
		stream.held = &heldBlock{
			root:       result.root,
			fields:     result.fields,
			structural: structural,
			ending:     ending,
			separator:  separator,
		}

		return output
	}

	output := stream.emitHeld()

	for _, event := range synthetics {
		output = append(output, event...)
	}

	output = append(output, renderEvent(result.root, structural, ending)...)

	return append(output, separator...)
}

// passThrough sends the original lines when the event cannot be read.
func (stream *streamReader) passThrough(lines []string, separator []byte) []byte {
	output := stream.emitHeld()

	for _, line := range lines {
		output = append(output, line...)
	}

	return append(output, separator...)
}

// splitBlock separates a block into its structural lines, its data payloads
// and the line ending.
func splitBlock(lines []string) (structural, payloads []string, ending string) {
	ending = "\n"

	for _, line := range lines {
		trimmed := strings.TrimRight(line, "\r\n")

		if !isDataLine(trimmed) {
			structural = append(structural, line)

			continue
		}

		if strings.HasSuffix(line, "\r\n") {
			ending = "\r\n"
		}

		payload := strings.TrimPrefix(trimmed, "data:")
		payloads = append(payloads, strings.TrimPrefix(payload, " "))
	}

	return structural, payloads, ending
}

// transformEvent parses one event and lets the format handler restore it.
func (stream *streamReader) transformEvent(payload string) eventResult {
	root, err := parseJSON([]byte(payload))
	if err != nil {
		return eventResult{}
	}

	// Every string is restored before the fragments are handled. A value
	// that holds a JSON document of its own is escaped for that document.
	inner := stream.innerJSONNodes(root)

	walk(root, "", func(node *jsonNode, key string) {
		if inner[node] || isInnerJSONKey(key) {
			node.setText(restoreInnerJSON(stream.session, node.text))

			return
		}

		node.setText(stream.session.Restore(node.text))
	})

	if sequence := memberOf(root, fieldSequence); sequence != nil && sequence.kind == jsonNumber {
		if value, parseErr := strconv.Atoi(sequence.text); parseErr == nil {
			stream.lastSeq = value
			stream.hasLastSeq = true
		}
	}

	result := eventResult{root: root, fields: map[string]*jsonNode{}, ok: true}

	switch stream.format {
	case formatAnthropic:
		stream.anthropicEvent(root, &result)
	case formatChat:
		stream.chatEvent(root, &result)
	case formatCompletions:
		stream.legacyEvent(root, &result)
	case formatResponses:
		stream.responsesEvent(root, &result)
	case formatEmbeddings, formatUnknown:
	}

	return result
}

// finish flushes every restorer at the end of a stream and sends what it
// holds before the error reaches the client.
func (stream *streamReader) finish() []byte {
	var synthetics []string

	for _, state := range stream.takeAll() {
		text := state.restorer.Flush()
		if text == "" {
			continue
		}

		if node := heldField(stream.held, state.key); node != nil {
			appendText(node, text)

			continue
		}

		synthetics = append(synthetics, stream.syntheticFor(state, text, nil)...)
	}

	output := stream.emitHeld()

	for _, event := range synthetics {
		output = append(output, event...)
	}

	return output
}

// emitHeld sends the event that was waiting for a label to finish.
func (stream *streamReader) emitHeld() []byte {
	if stream.held == nil {
		return nil
	}

	held := stream.held
	stream.held = nil

	output := renderEvent(held.root, held.structural, held.ending)

	return append(output, held.separator...)
}

// renderEvent writes one event's structural lines and its data line.
func renderEvent(root *jsonNode, structural []string, ending string) []byte {
	var output []byte

	for _, line := range structural {
		output = append(output, line...)
	}

	if root != nil {
		output = append(output, "data: "...)
		output = append(output, root.appendTo(nil)...)
		output = append(output, ending...)
	}

	return output
}

// heldField returns the held node for one restorer key.
func heldField(held *heldBlock, key string) *jsonNode {
	if held == nil {
		return nil
	}

	return held.fields[key]
}

// appendText adds restored text to a held field and drops its raw bytes.
func appendText(node *jsonNode, text string) {
	if text == "" {
		return
	}

	node.setText(node.text + text)
}

// innerJSONNodes returns the nodes of this event that hold a JSON document
// under a key that does not name that fact, such as the delta of a function
// argument event.
func (stream *streamReader) innerJSONNodes(root *jsonNode) map[*jsonNode]bool {
	if stream.format != formatResponses {
		return nil
	}

	eventType, _ := nodeString(root, fieldType)
	if eventType != "response.function_call_arguments.delta" {
		return nil
	}

	delta := memberOf(root, fieldDelta)
	if delta == nil {
		return nil
	}

	return map[*jsonNode]bool{delta: true}
}

// isDataLine reports whether a trimmed line carries event data.
func isDataLine(trimmed string) bool {
	return strings.HasPrefix(trimmed, "data:")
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
	case shapeText, shapeThinking, shapeReasoning, shapeLegacyText, shapeSummary, shapeRefusal:
		restorer = stream.session.Restorer()
	}

	state := &restorerState{key: key, restorer: restorer, shape: shape}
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

// flushTask builds the work to flush one restorer into a block-end event.
func (stream *streamReader) flushTask(state *restorerState, trigger *jsonNode) flushTask {
	return flushTask{
		key:   state.key,
		state: state,
		synthetic: func(text string) []string {
			return stream.syntheticFor(state, text, trigger)
		},
	}
}

// flushKey appends the task of one restorer.
func (stream *streamReader) flushKey(key string, result *eventResult, trigger *jsonNode) {
	state := stream.take(key)
	if state == nil {
		return
	}

	result.flushes = append(result.flushes, stream.flushTask(state, trigger))
}

// flushPrefix appends the tasks of every restorer under a prefix.
func (stream *streamReader) flushPrefix(prefix string, result *eventResult, trigger *jsonNode) {
	for _, state := range stream.takePrefix(prefix) {
		result.flushes = append(result.flushes, stream.flushTask(state, trigger))
	}
}

// flushAll appends the tasks of every restorer.
func (stream *streamReader) flushAll(result *eventResult, trigger *jsonNode) {
	for _, state := range stream.takeAll() {
		result.flushes = append(result.flushes, stream.flushTask(state, trigger))
	}
}

// syntheticFor builds one delta event for a held fragment. It is used only
// when no held event carries the field, because the provider sent another
// event between the fragment and the block end.
func (stream *streamReader) syntheticFor(state *restorerState, text string, trigger *jsonNode) []string {
	if text == "" {
		return nil
	}

	switch stream.format {
	case formatAnthropic:
		return anthropicSynthetic(state, text, stream.ending)
	case formatChat:
		return chatSynthetic(state, text, trigger, stream.ending)
	case formatCompletions:
		return legacySynthetic(state, text, trigger, stream.ending)
	case formatResponses:
		return responseSynthetic(state, text, trigger, stream.lastSeq, stream.hasLastSeq, stream.ending)
	case formatEmbeddings, formatUnknown:
		return nil
	}

	return nil
}
