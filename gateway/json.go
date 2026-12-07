package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// maxJSONDepth limits nesting, so a hostile body cannot exhaust the stack.
const maxJSONDepth = 1000

// labelPattern matches every label this package can write.
var labelPattern = regexp.MustCompile(redact.LabelPattern())

// errNotJSON reports a body that this package cannot walk. The caller then
// passes the body through unchanged.
var errNotJSON = errors.New("gateway: body is not JSON")

// jsonKind names the type of one JSON value.
type jsonKind uint8

const (
	jsonNull jsonKind = iota
	jsonBool
	jsonNumber
	jsonString
	jsonObject
	jsonArray
)

// jsonMember is one key and value of an object, kept in the order the client
// wrote them.
type jsonMember struct {
	key   string
	value *jsonNode
}

// jsonNode is one JSON value.
//
// Numbers keep their source text, and objects keep their member order, so a
// re-emitted body holds the same bytes that prompt caching depends on.
type jsonNode struct {
	kind    jsonKind
	text    string
	raw     string
	boolean bool
	members []jsonMember
	items   []*jsonNode
}

// parseJSON reads one JSON value. Any trailing data is an error, because a
// body that this package cannot rewrite in full must not be rewritten at all.
func parseJSON(body []byte) (*jsonNode, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()

	node, err := decodeValue(decoder, body, 0)
	if err != nil {
		return nil, err
	}

	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errNotJSON
	}

	return node, nil
}

// decodeValue reads the next value from the decoder.
func decodeValue(decoder *json.Decoder, source []byte, depth int) (*jsonNode, error) {
	if depth > maxJSONDepth {
		return nil, errNotJSON
	}

	start := decoder.InputOffset()

	token, err := decoder.Token()
	if err != nil {
		return nil, errNotJSON
	}

	end := decoder.InputOffset()

	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			return decodeObject(decoder, source, depth+1)
		case '[':
			return decodeArray(decoder, source, depth+1)
		}
	case string:
		// The offset can point at the colon or comma before the value, so the
		// raw bytes start at the opening quote.
		raw := source[start:end]
		if quote := bytes.IndexByte(raw, '"'); quote >= 0 {
			raw = raw[quote:]
		}

		return &jsonNode{kind: jsonString, text: value, raw: string(raw)}, nil
	case json.Number:
		return &jsonNode{kind: jsonNumber, text: value.String()}, nil
	case bool:
		return &jsonNode{kind: jsonBool, boolean: value}, nil
	case nil:
		return &jsonNode{kind: jsonNull}, nil
	}

	return nil, errNotJSON
}

// decodeObject reads the members of an object after its opening brace.
func decodeObject(decoder *json.Decoder, source []byte, depth int) (*jsonNode, error) {
	node := &jsonNode{kind: jsonObject}

	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, errNotJSON
		}

		key, ok := token.(string)
		if !ok {
			return nil, errNotJSON
		}

		value, err := decodeValue(decoder, source, depth)
		if err != nil {
			return nil, err
		}

		node.members = append(node.members, jsonMember{key: key, value: value})
	}

	if _, err := decoder.Token(); err != nil {
		return nil, errNotJSON
	}

	return node, nil
}

// decodeArray reads the items of an array after its opening bracket.
func decodeArray(decoder *json.Decoder, source []byte, depth int) (*jsonNode, error) {
	node := &jsonNode{kind: jsonArray}

	for decoder.More() {
		item, err := decodeValue(decoder, source, depth)
		if err != nil {
			return nil, err
		}

		node.items = append(node.items, item)
	}

	if _, err := decoder.Token(); err != nil {
		return nil, errNotJSON
	}

	return node, nil
}

// appendTo renders the node as compact JSON. Key order and number text are
// kept. A string that was not changed is emitted from the raw token bytes, so
// a skipped value such as a signature is byte-identical. A changed string is
// encoded as UTF-8 with only the escapes that JSON requires.
func (node *jsonNode) appendTo(dst []byte) []byte {
	switch node.kind {
	case jsonNull:
		return append(dst, "null"...)
	case jsonBool:
		return appendBool(dst, node.boolean)
	case jsonNumber:
		return append(dst, node.text...)
	case jsonString:
		if node.raw != "" {
			return append(dst, node.raw...)
		}

		return appendJSONString(dst, node.text)
	case jsonArray:
		dst = append(dst, '[')

		for index, item := range node.items {
			if index > 0 {
				dst = append(dst, ',')
			}

			dst = item.appendTo(dst)
		}

		return append(dst, ']')
	case jsonObject:
		dst = append(dst, '{')

		for index, member := range node.members {
			if index > 0 {
				dst = append(dst, ',')
			}

			dst = appendJSONString(dst, member.key)
			dst = append(dst, ':')
			dst = member.value.appendTo(dst)
		}

		return append(dst, '}')
	}

	return dst
}

// appendBool appends a boolean without fmt, which keeps the renderer cheap.
func appendBool(dst []byte, value bool) []byte {
	if value {
		return append(dst, "true"...)
	}

	return append(dst, "false"...)
}

// appendJSONString appends one JSON string with the quotes. The standard
// encoder escapes both HTML characters and U+2028, which changes bytes the
// model saw. This escapes only what JSON requires, so a rewritten body stays
// close to the source.
func appendJSONString(dst []byte, text string) []byte {
	dst = append(dst, '"')
	dst = appendJSONEscaped(dst, text)

	return append(dst, '"')
}

// appendJSONEscaped appends the body of a JSON string, without the quotes.
func appendJSONEscaped(dst []byte, text string) []byte {
	const hex = "0123456789abcdef"

	start := 0

	for index := 0; index < len(text); {
		character := text[index]
		if character < 0x20 || character == '"' || character == '\\' {
			dst = append(dst, text[start:index]...)

			switch character {
			case '"':
				dst = append(dst, '\\', '"')
			case '\\':
				dst = append(dst, '\\', '\\')
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hex[character>>4], hex[character&0xf])
			}

			index++
			start = index

			continue
		}

		if character < 0x80 {
			index++

			continue
		}

		_, size := utf8.DecodeRuneInString(text[index:])
		if size == 1 {
			dst = append(dst, text[start:index]...)
			dst = append(dst, '\\', 'u', 'f', 'f', 'f', 'd')

			index++
			start = index

			continue
		}

		index += size
	}

	return append(dst, text[start:]...)
}

// requestContext is where a request value sits. The rules for a request are
// narrower than for a reply, because an app can put an address in a user id
// or a tool name, and only opaque payloads must stay untouched.
type requestContext struct {
	key            string
	objectType     string
	inSource       bool
	inCacheControl bool
}

// skipRequestString reports whether a request value must stay exactly as it
// arrived. Changing a signature or an opaque payload breaks the API.
func skipRequestString(ctx requestContext, value string) bool {
	if ctx.inCacheControl {
		return true
	}

	switch ctx.key {
	case "signature", "encrypted_content", "model", "role", fieldType:
		return true
	case "data":
		return ctx.inSource || ctx.objectType == "base64" || ctx.objectType == "redacted_thinking"
	}

	return strings.HasPrefix(value, "data:")
}

// walkRequest calls visit for every request string that may hold data, in
// document order. The context says where the value sits, so an opaque payload
// is left alone and a user id is not.
func walkRequest(node *jsonNode, ctx requestContext, visit func(node *jsonNode)) {
	switch node.kind {
	case jsonString:
		if !skipRequestString(ctx, node.text) {
			visit(node)
		}
	case jsonNull, jsonBool, jsonNumber:
	case jsonArray:
		for _, item := range node.items {
			walkRequest(item, ctx, visit)
		}
	case jsonObject:
		objectType := ctx.objectType

		if kind := memberOf(node, fieldType); kind != nil && kind.kind == jsonString {
			objectType = kind.text
		}

		for _, member := range node.members {
			child := ctx
			child.key = member.key
			child.objectType = objectType
			child.inSource = ctx.inSource || member.key == "source"
			child.inCacheControl = ctx.inCacheControl || member.key == "cache_control"

			walkRequest(member.value, child, visit)
		}
	}
}

// skipKey reports whether reply values under a key must stay exactly as they
// arrived. Changing any of these breaks the API, because the value names
// something rather than saying something.
func skipKey(key, value string) bool {
	if key == "" {
		return false
	}

	if strings.HasSuffix(key, "_id") {
		return true
	}

	switch key {
	case "model", "role", fieldType, "id", "signature", "data", "encrypted_content", "media_type", "cache_control", "name":
		return true
	case "url":
		return strings.HasPrefix(value, "data:")
	}

	return false
}

// walk calls visit for every string value in document order, with the key it
// sits under. Values under a skipped key are left alone.
func walk(node *jsonNode, key string, visit func(node *jsonNode, key string)) {
	switch node.kind {
	case jsonString:
		if !skipKey(key, node.text) {
			visit(node, key)
		}
	case jsonNull, jsonBool, jsonNumber:
	case jsonArray:
		for _, item := range node.items {
			walk(item, key, visit)
		}
	case jsonObject:
		for _, member := range node.members {
			walk(member.value, member.key, visit)
		}
	}
}

// isInnerJSONKey reports whether a value holds a JSON document of its own,
// such as the arguments of a tool call. A value restored there needs escaping
// for the inner document, not only for the outer one.
func isInnerJSONKey(key string) bool {
	return key == "arguments" || key == "partial_json"
}

// restoreInnerJSON replaces whole labels with their value, escaped for a JSON
// string body.
func restoreInnerJSON(session *redact.Session, text string) string {
	if !strings.Contains(text, "[") {
		return text
	}

	return labelPattern.ReplaceAllStringFunc(text, func(label string) string {
		original := session.Restore(label)
		if original == label {
			return label
		}

		return escapeJSONString(original)
	})
}

// redactJSON rewrites every string value of a JSON body with one Turns call,
// so a value that one part of the body asks for is removed from every part.
func redactJSON(body []byte, session *redact.Session) ([]byte, error) {
	root, err := parseJSON(body)
	if err != nil {
		return nil, err
	}

	nodes := make([]*jsonNode, 0, 16)
	values := make([]string, 0, 16)

	walkRequest(root, requestContext{}, func(node *jsonNode) {
		nodes = append(nodes, node)
		values = append(values, node.text)
	})

	// An untouched body keeps the exact bytes the client sent.
	if len(values) == 0 {
		return body, nil
	}

	redacted, err := session.Turns(values)
	if err != nil {
		return nil, err
	}

	changed := false

	for index, node := range nodes {
		if redacted[index] != node.text {
			node.setText(redacted[index])

			changed = true
		}
	}

	// An untouched body keeps the exact bytes the client sent.
	if !changed {
		return body, nil
	}

	return root.appendTo(make([]byte, 0, len(body))), nil
}

// restoreJSON puts labels back in every string value of a JSON body. A body
// that cannot be read as JSON comes back unchanged, so an unfamiliar reply is
// never damaged.
func restoreJSON(body []byte, session *redact.Session) []byte {
	root, err := parseJSON(body)
	if err != nil {
		return body
	}

	changed := false

	walk(root, "", func(node *jsonNode, key string) {
		restored := session.Restore(node.text)

		if isInnerJSONKey(key) {
			restored = restoreInnerJSON(session, node.text)
		}

		if restored != node.text {
			node.setText(restored)

			changed = true
		}
	})

	if !changed {
		return body
	}

	return root.appendTo(make([]byte, 0, len(body)))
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

// setText replaces a string value and drops the raw bytes, so the new value
// is encoded for this document. An unchanged value keeps the client's bytes.
func (node *jsonNode) setText(text string) {
	if node.text == text {
		return
	}

	node.text = text
	node.raw = ""
}

// setString replaces the text of a string member.
func setString(node *jsonNode, key, text string) {
	member := memberOf(node, key)
	if member == nil || member.kind != jsonString {
		return
	}

	member.setText(text)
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
