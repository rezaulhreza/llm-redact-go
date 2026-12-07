package gateway

import (
	"encoding/base64"
	"errors"
	"net/url"
	"path"
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
	"github.com/rezaulhreza/llm-redact-go/office"
)

// The media types of the three Office Open XML formats.
const (
	wordMediaType   = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	excelMediaType  = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	slidesMediaType = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
)

// attachmentError reports a base64 or data URL attachment that the gateway
// cannot read.
type attachmentError struct {
	kind string
}

// Error returns a message that names the shape and the setting.
func (err *attachmentError) Error() string {
	return "llm-redact blocked this request because it holds " + err.kind +
		" it cannot read. Set attachments: allow to send attachments unread."
}

// attachment is one payload in a request that may hold a file or an image.
type attachment struct {
	kind      string
	mediaType string
	payload   string
	prefix    string
	isDataURL bool
	isBase64  bool
}

// redactTarget is one string value that goes through the session.
type redactTarget struct {
	node   *jsonNode
	value  string
	encode func(string) string
}

// documentTarget is one Office Open XML attachment.
type documentTarget struct {
	node *jsonNode
	item attachment
	data []byte
}

// redactJSONWithAttachments rewrites a JSON body and inspects its attachments.
// A readable text attachment is redacted in place. An opaque attachment is
// refused unless allow is set, in which case it passes unchanged and is
// counted.
func redactJSONWithAttachments(body []byte, session *redact.Session, allow bool) ([]byte, int, error) {
	root, err := parseJSON(body)
	if err != nil {
		return nil, 0, err
	}

	targets := make([]redactTarget, 0, 16)
	documents := make([]documentTarget, 0, 1)
	attachments := 0
	blocked := ""

	collectRequest(root, requestContext{}, allow, &targets, &documents, &attachments, &blocked)

	if blocked != "" {
		return nil, attachments, &attachmentError{kind: blocked}
	}

	changed := false

	if len(targets) > 0 {
		values := make([]string, len(targets))
		for index, target := range targets {
			values[index] = target.value
		}

		redacted, err := session.Turns(values)
		if err != nil {
			return nil, attachments, err
		}

		for index, target := range targets {
			if redacted[index] == target.value {
				continue
			}

			text := redacted[index]
			if target.encode != nil {
				text = target.encode(text)
			}

			target.node.setText(text)

			changed = true
		}
	}

	for _, document := range documents {
		redacted, err := office.Redact(session, document.data)
		if err != nil {
			var blockedErr *redact.BlockedError
			if errors.As(err, &blockedErr) {
				return nil, attachments, err
			}

			if allow {
				continue
			}

			return nil, attachments, &attachmentError{kind: document.item.kind}
		}

		if string(redacted) == string(document.data) {
			continue
		}

		document.node.setText(document.item.encode(string(redacted)))

		changed = true
	}

	// An untouched body keeps the exact bytes the client sent.
	if !changed {
		return body, attachments, nil
	}

	return root.appendTo(make([]byte, 0, len(body))), attachments, nil
}

// collectRequest gathers the strings to redact in document order and counts
// the attachments. It stops treating a value as data when the shape says it
// is an attachment.
func collectRequest(
	node *jsonNode,
	ctx requestContext,
	allow bool,
	targets *[]redactTarget,
	documents *[]documentTarget,
	attachments *int,
	blocked *string,
) {
	switch node.kind {
	case jsonString:
		if ignoredAttachmentKey(ctx) {
			return
		}

		if info, ok := attachmentFor(node, ctx); ok {
			*attachments++

			handleAttachment(node, info, allow, targets, documents, blocked)

			return
		}

		if !skipRequestString(ctx, node.text) {
			*targets = append(*targets, redactTarget{node: node, value: node.text})
		}
	case jsonNull, jsonBool, jsonNumber:
	case jsonArray:
		for _, item := range node.items {
			collectRequest(item, ctx, allow, targets, documents, attachments, blocked)
		}
	case jsonObject:
		objectType := ctx.objectType

		if kind := memberOf(node, fieldType); kind != nil && kind.kind == jsonString {
			objectType = kind.text
		}

		for _, member := range node.members {
			child := requestContext{
				key:            member.key,
				objectType:     objectType,
				parentType:     ctx.objectType,
				inCacheControl: ctx.inCacheControl || member.key == "cache_control",
				parent:         node,
			}

			collectRequest(member.value, child, allow, targets, documents, attachments, blocked)
		}
	}
}

// handleAttachment reads a text or Office attachment, or records why it was
// refused.
func handleAttachment(
	node *jsonNode,
	info attachment,
	allow bool,
	targets *[]redactTarget,
	documents *[]documentTarget,
	blocked *string,
) {
	if info.ooxml() {
		if data, decoded := info.decode(); decoded {
			*documents = append(*documents, documentTarget{node: node, item: info, data: []byte(data)})

			return
		}
	}

	if info.textBased() {
		if text, decoded := info.decode(); decoded {
			*targets = append(*targets, redactTarget{node: node, value: text, encode: info.encode})

			return
		}
	}

	if !allow && *blocked == "" {
		*blocked = info.kind
	}
}

// ignoredAttachmentKey reports a value that must not be treated as an
// attachment, because it is opaque metadata or an opaque payload of its own.
func ignoredAttachmentKey(ctx requestContext) bool {
	if ctx.inCacheControl || ctx.objectType == "redacted_thinking" {
		return true
	}

	switch ctx.key {
	case "signature", "encrypted_content", "model", "role", fieldType:
		return true
	}

	return false
}

// attachmentFor reports whether a string is an attachment, and where its
// media type comes from.
func attachmentFor(node *jsonNode, ctx requestContext) (attachment, bool) {
	if ctx.key == "file_data" {
		if strings.HasPrefix(strings.ToLower(node.text), "data:") {
			info, ok := parseDataURL(node.text)
			if ok {
				info.kind = "a data URL file attachment"
			}

			return info, ok
		}

		return attachment{
			kind:      "a base64 file attachment",
			mediaType: mediaFromParent(ctx.parent),
			payload:   node.text,
			isBase64:  true,
		}, true
	}

	if strings.HasPrefix(strings.ToLower(node.text), "data:") {
		return parseDataURL(node.text)
	}

	if ctx.key == "data" && ctx.objectType == "base64" {
		kind := "a base64 attachment"

		switch ctx.parentType {
		case "document":
			kind = "a base64 document attachment"
		case "image":
			kind = "a base64 image attachment"
		}

		return attachment{
			kind:      kind,
			mediaType: mediaFromParent(ctx.parent),
			payload:   node.text,
			isBase64:  true,
		}, true
	}

	return attachment{}, false
}

// parseDataURL reads the media type and payload of a data URL.
func parseDataURL(value string) (attachment, bool) {
	const scheme = "data:"

	rest := value[len(scheme):]

	meta, payload, found := strings.Cut(rest, ",")
	if !found {
		return attachment{kind: "a data URL attachment", payload: rest, isDataURL: true}, true
	}

	original := meta
	isBase64 := strings.HasSuffix(strings.ToLower(meta), ";base64")

	if isBase64 {
		meta = meta[:len(meta)-len(";base64")]
	}

	if semicolon := strings.IndexByte(meta, ';'); semicolon >= 0 {
		meta = meta[:semicolon]
	}

	media := strings.TrimSpace(meta)
	if media == "" {
		media = "text/plain"
	}

	return attachment{
		kind:      "a data URL attachment",
		mediaType: media,
		payload:   payload,
		prefix:    value[:len(scheme)+len(original)+1],
		isDataURL: true,
		isBase64:  isBase64,
	}, true
}

// mediaFromParent reads the media type or the file name of an attachment.
func mediaFromParent(parent *jsonNode) string {
	if parent == nil {
		return ""
	}

	if media, ok := nodeString(parent, "media_type"); ok {
		return media
	}

	if name, ok := nodeString(parent, "filename"); ok {
		return mediaFromFilename(name)
	}

	return ""
}

// mediaFromFilename names the media type of a text file.
func mediaFromFilename(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".txt":
		return "text/plain"
	case ".csv":
		return "text/csv"
	case ".md", ".markdown":
		return "text/markdown"
	case ".json":
		return mediaJSON
	case ".html", ".htm":
		return "text/html"
	case ".docx":
		return wordMediaType
	case ".xlsx":
		return excelMediaType
	case ".pptx":
		return slidesMediaType
	}

	return ""
}

// ooxml reports whether the media type is an Office Open XML document.
func (item attachment) ooxml() bool {
	switch strings.ToLower(item.mediaType) {
	case wordMediaType, excelMediaType, slidesMediaType:
		return true
	}

	return false
}

// textBased reports whether the media type holds text that can be read.
func (item attachment) textBased() bool {
	media := strings.ToLower(item.mediaType)

	return strings.HasPrefix(media, "text/") || media == mediaJSON || strings.HasSuffix(media, "+json")
}

// decode returns the text of a readable attachment.
func (item attachment) decode() (string, bool) {
	if item.isDataURL && !item.isBase64 {
		text, err := url.PathUnescape(item.payload)
		if err != nil {
			return "", false
		}

		return text, true
	}

	payload := strings.Map(func(character rune) rune {
		switch character {
		case '\r', '\n', ' ', '\t':
			return -1
		}

		return character
	}, item.payload)

	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := encoding.DecodeString(payload); err == nil {
			return string(decoded), true
		}
	}

	return "", false
}

// encode writes redacted text back into the attachment.
func (item attachment) encode(text string) string {
	if item.isDataURL && !item.isBase64 {
		return item.prefix + url.PathEscape(text)
	}

	return item.prefix + base64.StdEncoding.EncodeToString([]byte(text))
}
