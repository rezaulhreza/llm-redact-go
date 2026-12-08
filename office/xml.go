package office

import (
	"bytes"
	"regexp"
	"slices"
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
)

var (
	// labelPattern matches every label the redact package can write.
	labelPattern = regexp.MustCompile(redact.LabelPattern())

	commentStart     = []byte("<!--")
	commentEnd       = []byte("-->")
	cdataStart       = []byte("<![CDATA[")
	cdataEnd         = []byte("]]>")
	piStart          = []byte("<?")
	piEnd            = []byte("?>")
	declarationStart = []byte("<!")
	cellOpenTag      = []byte("<c")
	cellCloseTag     = []byte("</c>")
	valueOpenTag     = []byte("<v")
	valueCloseTag    = []byte("</v>")
	formulaOpenTag   = []byte("<f")
)

// tagValue names the value element of a worksheet cell.
const tagValue = "v"

// textElement is one text node or attribute value in a part. The join fields
// are its span in the paragraph or standalone text.
type textElement struct {
	tagStart, tagEnd     int
	innerStart, innerEnd int
	joinStart, joinEnd   int
}

// numericCell is one worksheet cell whose value is digits.
type numericCell struct {
	cellStart, cellEnd int
	tagEnd             int
	digits             string
}

// attributeValue is the value range of one attribute.
type attributeValue struct {
	start, end int
}

// edit replaces one range of a part, or inserts text when start equals end.
type edit struct {
	start, end int
	text       string
}

// openElement is one element on the parser stack.
type openElement struct {
	name      string
	tagStart  int
	tagEnd    int
	paragraph *paragraph
	isCell    bool
	cellType  string
}

// paragraph collects the text elements of one Word or DrawingML paragraph.
// A nested paragraph has its own collector, so the outer paragraph keeps the
// runs after a text box.
type paragraph struct {
	start    int
	elements []textElement
}

// parser walks one XML part.
type parser struct {
	item  *part
	data  []byte
	stack []openElement
	turns []*turn
}

// parsePart finds every turn in one XML part, in document order.
func parsePart(item *part) []*turn {
	walk := &parser{item: item, data: item.data}

	for _, cell := range findNumericCells(item.data) {
		walk.turns = append(walk.turns, &turn{part: item, anchor: cell.cellStart, input: cell.digits, cell: &cell})
	}

	walk.run()

	slices.SortStableFunc(walk.turns, func(first, second *turn) int {
		return first.anchor - second.anchor
	})

	return walk.turns
}

// run reads tags, text nodes and attribute values.
func (walk *parser) run() {
	offset := 0

	for offset < len(walk.data) {
		at := bytes.IndexByte(walk.data[offset:], '<')
		if at < 0 {
			walk.text(offset, len(walk.data))

			break
		}

		at += offset
		walk.text(offset, at)

		switch {
		case bytes.HasPrefix(walk.data[at:], commentStart):
			end := bytes.Index(walk.data[at+len(commentStart):], commentEnd)
			if end < 0 {
				offset = len(walk.data)

				continue
			}

			offset = at + len(commentStart) + end + len(commentEnd)
		case bytes.HasPrefix(walk.data[at:], cdataStart):
			start := at + len(cdataStart)

			end := bytes.Index(walk.data[start:], cdataEnd)
			if end < 0 {
				walk.text(start, len(walk.data))
				offset = len(walk.data)

				continue
			}

			walk.text(start, start+end)
			offset = start + end + len(cdataEnd)
		case bytes.HasPrefix(walk.data[at:], piStart):
			end := bytes.Index(walk.data[at+len(piStart):], piEnd)
			if end < 0 {
				offset = len(walk.data)

				continue
			}

			offset = at + len(piStart) + end + len(piEnd)
		case bytes.HasPrefix(walk.data[at:], declarationStart):
			end := bytes.IndexByte(walk.data[at:], '>')
			if end < 0 {
				offset = len(walk.data)

				continue
			}

			offset = at + end + 1
		default:
			offset = walk.tag(at)
		}
	}

	walk.closeAll()
}

// tag reads one start or end tag and returns the next offset.
func (walk *parser) tag(start int) int {
	end := bytes.IndexByte(walk.data[start:], '>')
	if end < 0 {
		return len(walk.data)
	}

	end += start

	closing := start+1 < len(walk.data) && walk.data[start+1] == '/'
	name := tagName(walk.data, start, end)
	selfClosing := !closing && end > start && walk.data[end-1] == '/'

	if closing {
		walk.close(name)

		return end + 1
	}

	walk.attributes(start, end)

	element := openElement{name: name, tagStart: start, tagEnd: end}

	switch name {
	case "w:p", "a:p":
		element.paragraph = &paragraph{start: start}
	case "c":
		element.isCell = true
		element.cellType = attributeValueOf(walk.data, start, end, "t")
	}

	if !selfClosing {
		walk.stack = append(walk.stack, element)
	}

	return end + 1
}

// attributes makes a turn from every value that may hold data.
func (walk *parser) attributes(start, end int) {
	for _, attribute := range parseAttributes(walk.data, start, end) {
		if attribute.start >= attribute.end {
			continue
		}

		value := string(walk.data[attribute.start:attribute.end])
		if structuralAttribute(attribute.name, value) {
			continue
		}

		walk.turns = append(walk.turns, &turn{
			part:      walk.item,
			anchor:    attribute.start,
			input:     value,
			attribute: &attributeValue{start: attribute.start, end: attribute.end},
		})
	}
}

// text makes a turn, or adds the text to the open paragraph.
func (walk *parser) text(start, end int) {
	if start >= end || len(bytes.TrimSpace(walk.data[start:end])) == 0 {
		return
	}

	parent := walk.top()
	if parent != nil && isParagraphText(parent.name) {
		if open := walk.paragraph(); open != nil {
			open.elements = append(open.elements, textElement{
				tagStart:   parent.tagStart,
				tagEnd:     parent.tagEnd,
				innerStart: start,
				innerEnd:   end,
			})

			return
		}
	}

	if parent != nil && parent.name == tagValue {
		if kind, ok := walk.cellType(); ok && kind != "str" {
			// A numeric, shared string or boolean value is structural. The
			// numeric cell rewrite covers the one case that holds data.
			return
		}
	}

	element := textElement{innerStart: start, innerEnd: end, joinEnd: end - start}
	if parent != nil && isTextElement(parent.name) {
		element.tagStart = parent.tagStart
		element.tagEnd = parent.tagEnd
	}

	walk.turns = append(walk.turns, &turn{part: walk.item, anchor: start, input: string(walk.data[start:end]), text: []textElement{element}})
}

// top returns the innermost open element.
func (walk *parser) top() *openElement {
	if len(walk.stack) == 0 {
		return nil
	}

	return &walk.stack[len(walk.stack)-1]
}

// paragraph returns the innermost open paragraph.
func (walk *parser) paragraph() *paragraph {
	for _, element := range slices.Backward(walk.stack) {
		if element.paragraph != nil {
			return element.paragraph
		}
	}

	return nil
}

// cellType returns the type of the innermost open cell.
func (walk *parser) cellType() (string, bool) {
	for _, element := range slices.Backward(walk.stack) {
		if element.isCell {
			return element.cellType, true
		}
	}

	return "", false
}

// close pops one element and finishes a paragraph.
func (walk *parser) close(name string) {
	for index, element := range slices.Backward(walk.stack) {
		if element.name != name {
			continue
		}

		for above := len(walk.stack) - 1; above >= index; above-- {
			if walk.stack[above].paragraph != nil {
				walk.finish(walk.stack[above].paragraph)
			}
		}

		walk.stack = walk.stack[:index]

		return
	}
}

// closeAll finishes every open paragraph at the end of a part.
func (walk *parser) closeAll() {
	for index := range walk.stack {
		if walk.stack[index].paragraph != nil {
			walk.finish(walk.stack[index].paragraph)
		}
	}

	walk.stack = walk.stack[:0]
}

// finish makes one turn from a paragraph.
func (walk *parser) finish(open *paragraph) {
	if len(open.elements) == 0 {
		return
	}

	var builder strings.Builder

	offset := 0

	for index := range open.elements {
		open.elements[index].joinStart = offset
		offset += open.elements[index].innerEnd - open.elements[index].innerStart
		open.elements[index].joinEnd = offset

		builder.Write(walk.data[open.elements[index].innerStart:open.elements[index].innerEnd])
	}

	if builder.Len() == 0 {
		return
	}

	walk.turns = append(walk.turns, &turn{part: walk.item, anchor: open.start, input: builder.String(), text: open.elements})
}

// tagName returns the name of a start or end tag.
func tagName(data []byte, start, end int) string {
	index := start + 1
	if index < end && data[index] == '/' {
		index++
	}

	nameEnd := index
	for nameEnd < end && !isTagBoundary(data[nameEnd]) {
		nameEnd++
	}

	return string(data[index:nameEnd])
}

// attributeValueOf returns one attribute value of a start tag.
func attributeValueOf(data []byte, start, end int, name string) string {
	for _, attribute := range parseAttributes(data, start, end) {
		if attribute.name == name {
			return string(data[attribute.start:attribute.end])
		}
	}

	return ""
}

// attribute is one parsed attribute and its value range.
type attribute struct {
	name       string
	start, end int
}

// parseAttributes reads the attributes of a start tag.
func parseAttributes(data []byte, start, end int) []attribute {
	index := start + 1
	for index < end && !isTagBoundary(data[index]) {
		index++
	}

	var attributes []attribute

	for {
		index = skipSpace(data, index, end)
		if index >= end || data[index] == '/' || data[index] == '>' {
			break
		}

		nameStart := index
		for index < end && data[index] != '=' && !isSpace(data[index]) {
			index++
		}

		name := string(data[nameStart:index])

		index = skipSpace(data, index, end)
		if index >= end || data[index] != '=' {
			break
		}

		index = skipSpace(data, index+1, end)
		if index >= end || (data[index] != '"' && data[index] != '\'') {
			break
		}

		quote := data[index]
		valueStart := index + 1
		index = valueStart

		for index < end && data[index] != quote {
			index++
		}

		attributes = append(attributes, attribute{name: name, start: valueStart, end: index})

		if index < end {
			index++
		}
	}

	return attributes
}

// skipSpace returns the next index that is not whitespace.
func skipSpace(data []byte, index, end int) int {
	for index < end && isSpace(data[index]) {
		index++
	}

	return index
}

// isSpace reports whether a byte is whitespace in a tag.
func isSpace(character byte) bool {
	switch character {
	case ' ', '\t', '\r', '\n':
		return true
	}

	return false
}

// isTagBoundary reports whether a byte can follow a tag name.
func isTagBoundary(character byte) bool {
	return character == '>' || character == '/' || isSpace(character)
}

// isParagraphText reports whether an element is joined into a paragraph.
func isParagraphText(name string) bool {
	switch name {
	case "w:t", "w:delText", "w:instrText", "a:t":
		return true
	}

	return false
}

// isTextElement reports whether an element holds a text node.
func isTextElement(name string) bool {
	return name == "t" || isParagraphText(name)
}

// structuralAttributes must not change, because they name or index something
// rather than say something. A short number is a row, column or style index.
var structuralAttributes = map[string]bool{
	"Id":          true,
	"id":          true,
	"r:id":        true,
	"r:embed":     true,
	"r:link":      true,
	"Type":        true,
	"ContentType": true,
	"PartName":    true,
	"Extension":   true,
	"ref":         true,
	"r":           true,
	"s":           true,
	"t":           true,
	"w14:paraId":  true,
	"w14:textId":  true,
}

// structuralAttribute reports whether an attribute value must stay. The rule
// is deliberately narrow. A namespace, id, relationship or short index breaks
// the document when it changes, while alt text, a sheet name, a table name, a
// relationship Target and a cell value can hold a person.
func structuralAttribute(name, value string) bool {
	if name == "xmlns" || strings.HasPrefix(name, "xmlns:") {
		return true
	}

	if strings.HasPrefix(name, "w:rsid") {
		return true
	}

	if structuralAttributes[name] {
		return true
	}

	return allDigits(value) && len(value) < 7
}

// findNumericCells returns every cell whose value is digits.
func findNumericCells(data []byte) []numericCell {
	var cells []numericCell

	offset := 0

	for offset < len(data) {
		at := bytes.Index(data[offset:], cellOpenTag)
		if at < 0 {
			break
		}

		at += offset
		after := at + len(cellOpenTag)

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

		closeAt := bytes.Index(data[tagEnd:], cellCloseTag)
		if closeAt < 0 {
			break
		}

		closeAt += tagEnd

		cell, ok := numericCellIn(data, at, tagEnd, closeAt)
		if ok {
			cells = append(cells, cell)
		}

		offset = closeAt + len(cellCloseTag)
	}

	return cells
}

// numericCellIn reads one cell if it holds plain digits and no formula.
func numericCellIn(data []byte, start, tagEnd, closeAt int) (numericCell, bool) {
	cellType := attributeValueOf(data, start, tagEnd, "t")
	if cellType != "" && cellType != "n" {
		return numericCell{}, false
	}

	body := data[tagEnd+1 : closeAt]
	if bytes.Contains(body, formulaOpenTag) {
		return numericCell{}, false
	}

	valueAt := bytes.Index(body, valueOpenTag)
	if valueAt < 0 {
		return numericCell{}, false
	}

	after := valueAt + len(valueOpenTag)
	if after >= len(body) || !isTagBoundary(body[after]) {
		return numericCell{}, false
	}

	valueTagEnd := bytes.IndexByte(body[valueAt:], '>')
	if valueTagEnd < 0 {
		return numericCell{}, false
	}

	valueTagEnd += valueAt

	if valueTagEnd < len(body) && body[valueTagEnd-1] == '/' {
		return numericCell{}, false
	}

	valueClose := bytes.Index(body[valueTagEnd:], valueCloseTag)
	if valueClose < 0 {
		return numericCell{}, false
	}

	valueClose += valueTagEnd
	digits := strings.TrimSpace(string(body[valueTagEnd+1 : valueClose]))

	if digits == "" || !allDigits(digits) {
		return numericCell{}, false
	}

	return numericCell{
		cellStart: start,
		cellEnd:   closeAt + len(cellCloseTag),
		tagEnd:    tagEnd,
		digits:    digits,
	}, true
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

// buildEdits returns every edit for one part.
func buildEdits(item *part) []edit {
	var edits []edit

	for _, turn := range item.turns {
		edits = append(edits, turn.edits...)
	}

	slices.SortFunc(edits, func(first, second edit) int {
		return first.start - second.start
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

	if turn.attribute != nil {
		return []edit{{start: turn.attribute.start, end: turn.attribute.end, text: turn.output}}
	}

	replacements := replacementEdits(session, turn.input, turn.output)

	var edits []edit

	for _, element := range turn.text {
		text := elementText(turn.input, element, replacements)
		old := string(turn.part.data[element.innerStart:element.innerEnd])

		if text != old {
			edits = append(edits, edit{start: element.innerStart, end: element.innerEnd, text: text})
		}

		if element.tagEnd > element.tagStart && (strings.HasPrefix(text, " ") || strings.HasSuffix(text, " ")) {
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
