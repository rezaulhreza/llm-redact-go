package office

import (
	"bytes"
	"regexp"
	"sort"
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// labelPattern matches every label the redact package can write.
var labelPattern = regexp.MustCompile(redact.LabelPattern())

// partKind names the text layout of one part.
type partKind uint8

const (
	partWord partKind = iota + 1
	partPowerPoint
	partExcelStrings
	partExcelSheet
	partProps
)

// span is one range in a part.
type span struct {
	start, end int
}

// textElement is one text element in a part. The join fields are its span in
// the paragraph or string text.
type textElement struct {
	tagStart, tagEnd     int
	innerStart, innerEnd int
	joinStart, joinEnd   int
}

// numericCell is one worksheet cell whose value is digits.
type numericCell struct {
	cellStart, cellEnd   int
	tagEnd               int
	valueStart, valueEnd int
	digits               string
}

// edit replaces one range of a part, or inserts text when start equals end.
type edit struct {
	start, end int
	text       string
}

// parsePart finds every turn in one part.
func parsePart(item *part, kind partKind) ([]*turn, error) {
	switch kind {
	case partWord:
		return parseParagraphs(item, "<w:p", "</w:p>", "<w:t", "</w:t>"), nil
	case partPowerPoint:
		return parseParagraphs(item, "<a:p", "</a:p>", "<a:t", "</a:t>"), nil
	case partExcelStrings:
		return parseContainers(item, "<si", "</si>"), nil
	case partExcelSheet:
		turns := parseContainers(item, "<is", "</is>")
		turns = append(turns, parseCells(item)...)

		return turns, nil
	case partProps:
		return parseProperties(item), nil
	}

	return nil, nil
}

// parseParagraphs makes one turn from every paragraph.
func parseParagraphs(item *part, open, closeTag, textOpen, textClose string) []*turn {
	var turns []*turn

	for _, container := range findContainers(item.data, open, closeTag) {
		elements := findTextElements(item.data, container, textOpen, textClose)
		if turn := newTurn(item, elements); turn != nil {
			turns = append(turns, turn)
		}
	}

	return turns
}

// parseContainers makes one turn from every shared or inline string.
func parseContainers(item *part, open, closeTag string) []*turn {
	var turns []*turn

	for _, container := range findContainers(item.data, open, closeTag) {
		elements := findTextElements(item.data, container, "<t", "</t>")
		if turn := newTurn(item, elements); turn != nil {
			turns = append(turns, turn)
		}
	}

	return turns
}

// newTurn joins the text of one paragraph or string.
func newTurn(item *part, elements []textElement) *turn {
	if len(elements) == 0 {
		return nil
	}

	var builder strings.Builder

	offset := 0

	for index := range elements {
		elements[index].joinStart = offset
		offset += elements[index].innerEnd - elements[index].innerStart
		elements[index].joinEnd = offset

		builder.Write(item.data[elements[index].innerStart:elements[index].innerEnd])
	}

	if builder.Len() == 0 {
		return nil
	}

	return &turn{part: item, input: builder.String(), text: elements}
}

// findContainers returns the spans of every container element.
func findContainers(data []byte, open, closeTag string) []span {
	var spans []span

	offset := 0

	for offset < len(data) {
		at := bytes.Index(data[offset:], []byte(open))
		if at < 0 {
			break
		}

		at += offset
		after := at + len(open)

		if after >= len(data) || !isTagBoundary(data[after]) {
			offset = after

			continue
		}

		tagEnd := bytes.IndexByte(data[at:], '>')
		if tagEnd < 0 {
			break
		}

		tagEnd += at

		if data[tagEnd-1] == '/' {
			offset = tagEnd + 1

			continue
		}

		closeAt := bytes.Index(data[tagEnd:], []byte(closeTag))
		if closeAt < 0 {
			break
		}

		closeAt += tagEnd
		spans = append(spans, span{start: at, end: closeAt + len(closeTag)})
		offset = closeAt + len(closeTag)
	}

	return spans
}

// findTextElements returns every text element inside a span.
func findTextElements(data []byte, container span, open, closeTag string) []textElement {
	var elements []textElement

	offset := container.start

	for offset < container.end {
		at := bytes.Index(data[offset:container.end], []byte(open))
		if at < 0 {
			break
		}

		at += offset
		after := at + len(open)

		if after >= container.end || !isTagBoundary(data[after]) {
			offset = after

			continue
		}

		tagEnd := bytes.IndexByte(data[at:container.end], '>')
		if tagEnd < 0 {
			break
		}

		tagEnd += at

		if data[tagEnd-1] == '/' {
			offset = tagEnd + 1

			continue
		}

		closeAt := bytes.Index(data[tagEnd:container.end], []byte(closeTag))
		if closeAt < 0 {
			break
		}

		closeAt += tagEnd
		elements = append(elements, textElement{
			tagStart:   at,
			tagEnd:     tagEnd,
			innerStart: tagEnd + 1,
			innerEnd:   closeAt,
		})

		offset = closeAt + len(closeTag)
	}

	return elements
}

// isTagBoundary reports whether a byte can follow a tag name.
func isTagBoundary(character byte) bool {
	switch character {
	case '>', '/', ' ', '\t', '\r', '\n':
		return true
	}

	return false
}

// findNumericCells returns every cell whose value is digits.
func findNumericCells(data []byte) []numericCell {
	var cells []numericCell

	offset := 0

	for offset < len(data) {
		at := bytes.Index(data[offset:], []byte("<c"))
		if at < 0 {
			break
		}

		at += offset
		after := at + len("<c")

		if after >= len(data) || !isTagBoundary(data[after]) {
			offset = after

			continue
		}

		tagEnd := bytes.IndexByte(data[at:], '>')
		if tagEnd < 0 {
			break
		}

		tagEnd += at

		if data[tagEnd-1] == '/' {
			offset = tagEnd + 1

			continue
		}

		closeAt := bytes.Index(data[tagEnd:], []byte("</c>"))
		if closeAt < 0 {
			break
		}

		closeAt += tagEnd

		cell, ok := numericCellIn(data, at, tagEnd, closeAt)
		if ok {
			cells = append(cells, cell)
		}

		offset = closeAt + len("</c>")
	}

	return cells
}

// numericCellIn reads one cell if it holds plain digits and no formula.
func numericCellIn(data []byte, start, tagEnd, closeAt int) (numericCell, bool) {
	startTag := data[start : tagEnd+1]
	if cellType(startTag) != "" && cellType(startTag) != "n" {
		return numericCell{}, false
	}

	body := data[tagEnd+1 : closeAt]
	if bytes.Contains(body, []byte("<f")) {
		return numericCell{}, false
	}

	valueAt := bytes.Index(body, []byte("<v"))
	if valueAt < 0 {
		return numericCell{}, false
	}

	after := valueAt + len("<v")
	if after >= len(body) || !isTagBoundary(body[after]) {
		return numericCell{}, false
	}

	valueTagEnd := bytes.IndexByte(body[valueAt:], '>')
	if valueTagEnd < 0 {
		return numericCell{}, false
	}

	valueTagEnd += valueAt

	if body[valueTagEnd-1] == '/' {
		return numericCell{}, false
	}

	valueClose := bytes.Index(body[valueTagEnd:], []byte("</v>"))
	if valueClose < 0 {
		return numericCell{}, false
	}

	valueClose += valueTagEnd
	digits := strings.TrimSpace(string(body[valueTagEnd+1 : valueClose]))

	if digits == "" || !allDigits(digits) {
		return numericCell{}, false
	}

	return numericCell{
		cellStart:  start,
		cellEnd:    closeAt + len("</c>"),
		tagEnd:     tagEnd,
		valueStart: tagEnd + 1 + valueTagEnd + 1,
		valueEnd:   tagEnd + 1 + valueClose,
		digits:     digits,
	}, true
}

// cellType returns the value of the t attribute of a cell start tag.
func cellType(tag []byte) string {
	for _, quote := range []byte{'"', '\''} {
		at := bytes.Index(tag, []byte("t="+string(quote)))
		if at < 0 {
			continue
		}

		end := bytes.IndexByte(tag[at+3:], quote)
		if end < 0 {
			return ""
		}

		return string(tag[at+3 : at+3+end])
	}

	return ""
}

// allDigits reports whether every byte is a decimal digit.
func allDigits(text string) bool {
	for index := range len(text) {
		if text[index] < '0' || text[index] > '9' {
			return false
		}
	}

	return true
}

// parseCells makes one turn from every numeric cell.
func parseCells(item *part) []*turn {
	var turns []*turn

	for _, cell := range findNumericCells(item.data) {
		turns = append(turns, &turn{part: item, input: cell.digits, cell: &cell})
	}

	return turns
}

// propertyNames are the document properties that can hold a person.
var propertyNames = map[string]bool{
	"creator":        true,
	"lastModifiedBy": true,
	"title":          true,
	"subject":        true,
	"description":    true,
	"keywords":       true,
	"category":       true,
	"contentStatus":  true,
	"Company":        true,
	"Manager":        true,
}

// parseProperties makes one turn from every property element.
func parseProperties(item *part) []*turn {
	var turns []*turn

	offset := 0

	for offset < len(item.data) {
		at := bytes.IndexByte(item.data[offset:], '<')
		if at < 0 {
			break
		}

		at += offset

		if at+1 >= len(item.data) || item.data[at+1] == '/' || item.data[at+1] == '!' || item.data[at+1] == '?' {
			offset = at + 1

			continue
		}

		tagEnd := bytes.IndexByte(item.data[at:], '>')
		if tagEnd < 0 {
			break
		}

		tagEnd += at

		nameEnd := at + 1
		for nameEnd < tagEnd && !isTagBoundary(item.data[nameEnd]) {
			nameEnd++
		}

		name := string(item.data[at+1 : nameEnd])
		if colon := strings.LastIndexByte(name, ':'); colon >= 0 {
			name = name[colon+1:]
		}

		if !propertyNames[name] || item.data[tagEnd-1] == '/' {
			offset = tagEnd + 1

			continue
		}

		closeTag := "</" + string(item.data[at+1:nameEnd]) + ">"

		closeAt := bytes.Index(item.data[tagEnd:], []byte(closeTag))
		if closeAt < 0 {
			break
		}

		closeAt += tagEnd
		element := textElement{
			tagStart:   at,
			tagEnd:     tagEnd,
			innerStart: tagEnd + 1,
			innerEnd:   closeAt,
		}
		element.joinStart = 0
		element.joinEnd = closeAt - (tagEnd + 1)

		if element.joinEnd > 0 {
			turns = append(turns, &turn{
				part:  item,
				input: string(item.data[element.innerStart:element.innerEnd]),
				text:  []textElement{element},
			})
		}

		offset = closeAt + len(closeTag)
	}

	return turns
}

// buildEdits returns every edit for one part.
func buildEdits(item *part) []edit {
	var edits []edit

	for _, turn := range item.turns {
		edits = append(edits, turn.edits...)
	}

	sort.Slice(edits, func(first, second int) bool {
		return edits[first].start < edits[second].start
	})

	return edits
}

// applyEdits writes the edits into a copy of the part.
func applyEdits(data []byte, edits []edit) []byte {
	if len(edits) == 0 {
		return data
	}

	output := make([]byte, 0, len(data))
	offset := 0

	for _, one := range edits {
		if one.start < offset {
			continue
		}

		output = append(output, data[offset:one.start]...)
		output = append(output, one.text...)
		offset = one.end
	}

	return append(output, data[offset:]...)
}

// editsForTurn turns the redacted text of one turn into edits.
func editsForTurn(session *redact.Session, turn *turn) []edit {
	if turn.output == turn.input {
		return nil
	}

	if turn.cell != nil {
		return []edit{{
			start: turn.cell.cellStart,
			end:   turn.cell.cellEnd,
			text:  inlineStringCell(turn.part.data, *turn.cell, turn.output),
		}}
	}

	replacements := replacementEdits(session, turn.input, turn.output)

	var edits []edit

	for _, element := range turn.text {
		text := elementText(turn.input, element, replacements)
		old := string(turn.part.data[element.innerStart:element.innerEnd])

		if text != old {
			edits = append(edits, edit{start: element.innerStart, end: element.innerEnd, text: text})
		}

		if strings.HasPrefix(text, " ") || strings.HasSuffix(text, " ") {
			if !bytes.Contains(turn.part.data[element.tagStart:element.tagEnd], []byte("xml:space=")) {
				edits = append(edits, edit{start: element.tagEnd, end: element.tagEnd, text: ` xml:space="preserve"`})
			}
		}
	}

	return edits
}

// replacementEdits finds the spans of the input that became labels.
//
// The session can restore a label to the value it stands for, so the span of
// each label can be found in the input without the private finding offsets.
func replacementEdits(session *redact.Session, input, output string) []edit {
	matches := labelPattern.FindAllStringIndex(output, -1)
	edits := make([]edit, 0, len(matches))

	offset := 0

	for _, match := range matches {
		label := output[match[0]:match[1]]

		value := session.Restore(label)
		if value == label {
			continue
		}

		at := strings.Index(input[offset:], value)
		if at < 0 {
			continue
		}

		at += offset
		edits = append(edits, edit{start: at, end: at + len(value), text: label})
		offset = at + len(value)
	}

	if applyString(input, edits) != output {
		// A label that the client typed, or an overlapping match, made the
		// mapping ambiguous. Put the redacted text in the first run so the
		// values still leave the document.
		return []edit{{start: 0, end: len(input), text: output}}
	}

	return edits
}

// elementText returns one run's part of the redacted paragraph.
func elementText(input string, element textElement, edits []edit) string {
	var builder strings.Builder

	position := element.joinStart

	for _, one := range edits {
		if one.end <= element.joinStart {
			continue
		}

		if one.start >= element.joinEnd {
			break
		}

		if one.start < element.joinStart {
			if one.end > position {
				position = min(one.end, element.joinEnd)
			}

			continue
		}

		if one.start < position {
			continue
		}

		builder.WriteString(input[position:one.start])
		builder.WriteString(one.text)

		if one.end > position {
			position = min(one.end, element.joinEnd)
		}
	}

	builder.WriteString(input[position:element.joinEnd])

	return builder.String()
}

// applyString applies edits to a string.
func applyString(input string, edits []edit) string {
	var builder strings.Builder

	offset := 0

	for _, one := range edits {
		if one.start < offset {
			continue
		}

		builder.WriteString(input[offset:one.start])
		builder.WriteString(one.text)

		offset = one.end
	}

	builder.WriteString(input[offset:])

	return builder.String()
}

// inlineStringCell writes a numeric cell as an inline string with a label.
func inlineStringCell(data []byte, cell numericCell, label string) string {
	tag := setCellType(string(data[cell.cellStart:cell.tagEnd+1]), "inlineStr")

	return tag + "<is><t>" + label + "</t></is></c>"
}

// setCellType replaces the t attribute of a cell start tag.
func setCellType(tag, kind string) string {
	for _, quote := range []byte{'"', '\''} {
		at := strings.Index(tag, "t="+string(quote))
		if at < 0 {
			continue
		}

		end := strings.IndexByte(tag[at+3:], quote)
		if end < 0 {
			continue
		}

		return tag[:at] + `t="` + kind + `"` + tag[at+3+end+1:]
	}

	return tag[:len(tag)-1] + ` t="` + kind + `">`
}
