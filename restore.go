package redact

import "strings"

// maxLabelDigits is the number of digits a label can hold. Labels are
// numbered from 1, so twenty digits is far more than any conversation needs,
// and a longer number is not treated as a label.
const maxLabelDigits = 20

// longestLabel is the length of the longest label this package can write,
// such as "[CARD_SECURITY_CODE_1]". StreamRestorer holds back a fragment that
// is shorter than this, because a label can still grow into it.
var longestLabel = func() int {
	longest := 0

	for _, kind := range Kinds() {
		length := len(strings.ToUpper(string(kind))) + len("[]_") + maxLabelDigits
		if length > longest {
			longest = length
		}
	}

	return longest
}()

// MaxLabelLength returns the length of the longest label this package can
// write, such as [CARD_SECURITY_CODE_1]. A fragment shorter than this can
// still grow into a label, so a caller that restores a reply in pieces holds
// back a trailing fragment shorter than this.
func MaxLabelLength() int {
	return longestLabel
}

// Restore returns text with the labels this session wrote replaced by the
// values they stand for. A label that this session did not write is left as
// it is.
//
// Use it on a reply from a model that repeats a label. The value comes back
// as it was first written in the conversation. A card number read out in
// pieces comes back as one number, and a value that was typed in capitals
// comes back in capitals.
//
// Restore works from the values of one conversation, which the session keeps
// in memory. A session that has seen more than one conversation would put the
// values of one person into the text of another, so use one session per
// conversation.
//
// Any label this session wrote is replaced, even when the user typed it
// rather than the model, and even when the label appears in a place where it
// means something else. Text that must keep a label as it is should not be
// passed through Restore.
//
// Restore reads the values kept in memory by the session, so a session that
// is no longer needed should be discarded.
func (session *Session) Restore(text string) string {
	session.mu.Lock()
	defer session.mu.Unlock()

	return restore(text, session.originals)
}

// restore replaces whole labels with their values. A '[' that does not start
// a known label is copied through, so text that uses brackets for something
// else is not damaged.
func restore(text string, originals map[string]string) string {
	if len(originals) == 0 || !strings.Contains(text, "[") {
		return text
	}

	var builder strings.Builder
	builder.Grow(len(text))

	for {
		start := strings.IndexByte(text, '[')
		if start < 0 {
			builder.WriteString(text)
			return builder.String()
		}

		builder.WriteString(text[:start])

		length := labelLength(text[start:])
		if length == 0 {
			builder.WriteByte('[')

			text = text[start+1:]

			continue
		}

		label := text[start : start+length]

		value, known := originals[label]
		if !known {
			builder.WriteString(label)

			text = text[start+length:]

			continue
		}

		builder.WriteString(value)

		text = text[start+length:]
	}
}

// labelLength returns the length of the label at the start of text, or zero
// when text does not start with a label-shaped run.
func labelLength(text string) int {
	if len(text) < 4 || text[0] != '[' {
		return 0
	}
	// Search no further than the longest label. A longer run cannot be one.
	tail := text[1:]
	if len(tail) > longestLabel-1 {
		tail = tail[:longestLabel-1]
	}

	for index := range len(tail) {
		if tail[index] == ']' {
			return index + 2
		}

		if !isLabelCharacter(tail[index]) {
			return 0
		}
	}

	return 0
}

// isLabelCharacter reports whether a character can appear inside a label.
// Labels hold the kind in capitals and a number, joined by an underscore.
func isLabelCharacter(character byte) bool {
	isUpper := character >= 'A' && character <= 'Z'
	isDigit := character >= '0' && character <= '9'

	return isUpper || isDigit || character == '_'
}

// StreamRestorer restores labels in a reply that arrives in pieces, such as
// one from a streaming language-model API.
//
// A label can be split across two pieces. Write therefore holds back a
// trailing fragment that could still become a label, and returns it with a
// later write or on Flush. The fragment starts at the last '[' and is held
// only while it is shorter than the longest label and holds no character that
// a label cannot hold. A newly written label is complete as soon as its ']'
// arrives, so a stream that ends with a label needs no special care beyond
// Flush.
//
// Use one StreamRestorer for one stream, from one goroutine, and call Flush
// when the stream ends.
type StreamRestorer struct {
	session *Session
	pending string
}

// Restorer returns a StreamRestorer for this session.
func (session *Session) Restorer() *StreamRestorer {
	return &StreamRestorer{session: session}
}

// Write adds the next piece of the reply and returns the text that is safe to
// pass on. It returns "" while the piece could still be the start of a label,
// and when the piece ends inside one.
func (restorer *StreamRestorer) Write(piece string) string {
	head, tail := splitLabelPrefix(restorer.pending + piece)
	restorer.pending = tail

	return restorer.session.Restore(head)
}

// Flush returns what is left and clears the buffer. Call it once the stream
// has ended, and then discard the restorer.
func (restorer *StreamRestorer) Flush() string {
	pending := restorer.pending
	restorer.pending = ""

	return restorer.session.Restore(pending)
}

// splitLabelPrefix splits text before a trailing fragment that could still
// become a label. Everything before that fragment is complete, apart from a
// whole label inside it, which Restore handles.
func splitLabelPrefix(text string) (string, string) {
	start := strings.LastIndexByte(text, '[')
	if start < 0 {
		return text, ""
	}

	tail := text[start:]
	if len(tail) > longestLabel || !isLabelPrefix(tail[1:]) {
		return text, ""
	}

	return text[:start], tail
}

// isLabelPrefix reports whether every byte of text can appear inside a label
// after the opening bracket. A ']' ends the label, so it is not one of them,
// and a fragment that holds one is complete.
func isLabelPrefix(text string) bool {
	for index := range len(text) {
		if !isLabelCharacter(text[index]) {
			return false
		}
	}

	return true
}
