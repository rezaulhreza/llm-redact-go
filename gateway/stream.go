package gateway

import (
	"bufio"
	"io"
	"slices"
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
		trimmed := strings.TrimRight(line, "\r\n")
		if !isDataLine(trimmed) {
			continue
		}

		changedBefore, changedAfter, changed := stream.transformDataLine(line, trimmed)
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
func (stream *streamReader) transformDataLine(line, trimmed string) (before, after []string, changed string) {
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
			node.setText(restoreInnerJSON(stream.session, node.text))

			return
		}

		node.setText(stream.session.Restore(node.text))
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
