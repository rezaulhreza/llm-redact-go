package office

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// entry is one file in a test archive.
type entry struct {
	name string
	data string
}

// buildZip writes the entries in order.
func buildZip(tb testing.TB, entries []entry) []byte {
	tb.Helper()

	var buffer bytes.Buffer

	writer := zip.NewWriter(&buffer)

	for _, item := range entries {
		file, err := writer.Create(item.name)
		if err != nil {
			tb.Fatalf("Create(%q) error = %v", item.name, err)
		}

		if _, err := file.Write([]byte(item.data)); err != nil {
			tb.Fatalf("Write(%q) error = %v", item.name, err)
		}
	}

	if err := writer.Close(); err != nil {
		tb.Fatalf("Close() error = %v", err)
	}

	return buffer.Bytes()
}

// archiveEntry returns one entry from a zip.
func archiveEntry(t *testing.T, document []byte, name string) []byte {
	t.Helper()

	reader, err := zip.NewReader(bytes.NewReader(document), int64(len(document)))
	if err != nil {
		t.Fatalf("NewReader() error = %v", err)
	}

	for _, file := range reader.File {
		if file.Name != name {
			continue
		}

		read, err := file.Open()
		if err != nil {
			t.Fatalf("Open(%q) error = %v", name, err)
		}

		data, err := io.ReadAll(read)
		_ = read.Close()

		if err != nil {
			t.Fatalf("ReadAll(%q) error = %v", name, err)
		}

		return data
	}

	t.Fatalf("entry %q is missing", name)

	return nil
}

// archiveRaw returns the raw compressed bytes of one entry.
func archiveRaw(t *testing.T, document []byte, name string) []byte {
	t.Helper()

	reader, err := zip.NewReader(bytes.NewReader(document), int64(len(document)))
	if err != nil {
		t.Fatalf("NewReader() error = %v", err)
	}

	for _, file := range reader.File {
		if file.Name != name {
			continue
		}

		read, err := file.OpenRaw()
		if err != nil {
			t.Fatalf("OpenRaw(%q) error = %v", name, err)
		}

		data, err := io.ReadAll(read)
		if err != nil {
			t.Fatalf("ReadAll(%q) error = %v", name, err)
		}

		return data
	}

	t.Fatalf("entry %q is missing", name)

	return nil
}

// wordContentTypes is the content types part of a Word file.
const wordContentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>`

// wordDocument holds the runs that a Word file needs.
const wordDocument = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>
<w:p><w:r><w:t>Contact sam</w:t></w:r><w:r><w:t>@exa</w:t></w:r><w:r><w:t>mple.com please</w:t></w:r></w:p>
<w:p><w:r><w:t>What is your passport number?</w:t></w:r></w:p>
<w:p><w:r><w:t>AB1234567</w:t></w:r></w:p>
</w:body></w:document>`

// wordFixture builds a Word document with a header, a comment, properties
// and an untouched image.
func wordFixture(t *testing.T) []byte {
	t.Helper()

	return buildZip(t, []entry{
		{name: "[Content_Types].xml", data: wordContentTypes},
		{name: "word/document.xml", data: wordDocument},
		{name: "word/header1.xml", data: `<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:p><w:r><w:t>sam@example.com</w:t></w:r></w:p></w:hdr>`},
		{name: "word/comments.xml", data: `<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment><w:p><w:r><w:t>ask sam@example.com</w:t></w:r></w:p></w:comment></w:comments>`},
		{name: "docProps/core.xml", data: `<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Sam &lt;sam@example.com&gt;</dc:creator><cp:lastModifiedBy>sam@example.com</cp:lastModifiedBy><dc:title>Report</dc:title></cp:coreProperties>`},
		{name: "word/media/image1.png", data: "not really a png"},
		{name: "word/styles.xml", data: `<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>`},
	})
}

func TestDetect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		document []byte
		want     Format
		ok       bool
	}{
		{name: "word", document: wordFixture(t), want: Word, ok: true},
		{name: "excel", document: excelFixture(t), want: Excel, ok: true},
		{name: "powerpoint", document: powerpointFixture(t), want: PowerPoint, ok: true},
		{name: "plain zip", document: buildZip(t, []entry{{name: "a.txt", data: "hello"}}), ok: false},
		{name: "garbage", document: []byte("not a zip"), ok: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, ok := Detect(test.document)
			if ok != test.ok {
				t.Fatalf("Detect() ok = %v, want %v", ok, test.ok)
			}

			if got != test.want {
				t.Errorf("Detect() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestRedactWord(t *testing.T) {
	t.Parallel()

	document := wordFixture(t)
	session := redact.NewPolicy().Session()

	output, err := Redact(session, document)
	if err != nil {
		t.Fatalf("Redact() error = %v", err)
	}

	body := string(archiveEntry(t, output, "word/document.xml"))

	if strings.Contains(body, "sam@example.com") {
		t.Errorf("document holds the email: %s", body)
	}

	if !strings.Contains(body, "[EMAIL_1]") {
		t.Errorf("document holds no email label: %s", body)
	}

	if !strings.Contains(body, "[PASSPORT_1]") {
		t.Errorf("document holds no passport label: %s", body)
	}

	// The label belongs to the first run it touches, and the third run keeps
	// its leading space with xml:space.
	if !strings.Contains(body, "<w:r><w:t>Contact [EMAIL_1]</w:t></w:r>") {
		t.Errorf("label is not in the first run: %s", body)
	}

	if !strings.Contains(body, `<w:t xml:space="preserve"> please</w:t>`) {
		t.Errorf("third run lost its leading space: %s", body)
	}

	for _, name := range []string{"word/header1.xml", "word/comments.xml", "docProps/core.xml"} {
		part := string(archiveEntry(t, output, name))
		if strings.Contains(part, "sam@example.com") {
			t.Errorf("%s holds the email: %s", name, part)
		}

		if !strings.Contains(part, "[EMAIL_1]") {
			t.Errorf("%s holds no label: %s", name, part)
		}
	}

	// Untouched entries keep their bytes.
	if got, want := archiveRaw(t, output, "word/media/image1.png"), archiveRaw(t, document, "word/media/image1.png"); !bytes.Equal(got, want) {
		t.Error("the image entry changed")
	}

	checkEntries(t, document, output)
}

// checkEntries asserts that the names and order of entries did not change.
func checkEntries(t *testing.T, before, after []byte) {
	t.Helper()

	first, err := zip.NewReader(bytes.NewReader(before), int64(len(before)))
	if err != nil {
		t.Fatalf("NewReader() error = %v", err)
	}

	second, err := zip.NewReader(bytes.NewReader(after), int64(len(after)))
	if err != nil {
		t.Fatalf("NewReader() error = %v", err)
	}

	if len(first.File) != len(second.File) {
		t.Fatalf("entries = %d, want %d", len(second.File), len(first.File))
	}

	for index := range first.File {
		if first.File[index].Name != second.File[index].Name {
			t.Errorf("entry %d = %q, want %q", index, second.File[index].Name, first.File[index].Name)
		}

		if first.File[index].Method != second.File[index].Method {
			t.Errorf("entry %q method = %d, want %d", first.File[index].Name, second.File[index].Method, first.File[index].Method)
		}
	}
}

func TestRedactExcel(t *testing.T) {
	t.Parallel()

	document := excelFixture(t)

	output, err := Redact(redact.NewPolicy().Session(), document)
	if err != nil {
		t.Fatalf("Redact() error = %v", err)
	}

	shared := string(archiveEntry(t, output, "xl/sharedStrings.xml"))
	if strings.Contains(shared, "sam@example.com") || !strings.Contains(shared, "[EMAIL_1]") {
		t.Errorf("shared strings = %s, want the label", shared)
	}

	sheet := string(archiveEntry(t, output, "xl/worksheets/sheet1.xml"))
	if strings.Contains(sheet, "4111111111111111") {
		t.Errorf("sheet holds the card number: %s", sheet)
	}

	if !strings.Contains(sheet, `<c r="B1" t="inlineStr"><is><t>[CARD_NUMBER_1]</t></is></c>`) {
		t.Errorf("numeric cell was not replaced: %s", sheet)
	}

	if !strings.Contains(sheet, "inline [EMAIL_1]") {
		t.Errorf("inline string was not redacted: %s", sheet)
	}

	checkEntries(t, document, output)
}

func TestRedactPowerPoint(t *testing.T) {
	t.Parallel()

	document := powerpointFixture(t)

	output, err := Redact(redact.NewPolicy().Session(), document)
	if err != nil {
		t.Fatalf("Redact() error = %v", err)
	}

	for _, name := range []string{"ppt/slides/slide1.xml", "ppt/notesSlides/notesSlide1.xml"} {
		part := string(archiveEntry(t, output, name))
		if strings.Contains(part, "slide@example.com") || strings.Contains(part, "notes@example.com") {
			t.Errorf("%s holds an address: %s", name, part)
		}

		if !strings.Contains(part, "[EMAIL_1]") && !strings.Contains(part, "[EMAIL_2]") {
			t.Errorf("%s holds no label: %s", name, part)
		}
	}

	checkEntries(t, document, output)
}

func TestRedactSafety(t *testing.T) {
	t.Parallel()

	document := wordFixture(t)

	if _, err := RedactWithOptions(redact.NewPolicy().Session(), document, Options{MaxUncompressed: 10}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("small limit error = %v, want ErrTooLarge", err)
	}

	if _, err := RedactWithOptions(redact.NewPolicy().Session(), document, Options{MaxEntries: 2}); !errors.Is(err, ErrTooManyEntries) {
		t.Errorf("small entry limit error = %v, want ErrTooManyEntries", err)
	}

	unsafe := buildZip(t, []entry{
		{name: "[Content_Types].xml", data: wordContentTypes},
		{name: "../evil.xml", data: "x"},
	})

	if _, err := Redact(redact.NewPolicy().Session(), unsafe); !errors.Is(err, ErrUnsafePath) {
		t.Errorf("unsafe path error = %v, want ErrUnsafePath", err)
	}

	if _, err := Redact(redact.NewPolicy().Session(), buildZip(t, []entry{{name: "a.txt", data: "x"}})); !errors.Is(err, ErrNotOffice) {
		t.Errorf("plain zip error = %v, want ErrNotOffice", err)
	}
}

func TestRedactBlockedPassesThrough(t *testing.T) {
	t.Parallel()

	document := wordFixture(t)
	session := redact.NewPolicy().Block(redact.Email).Session()

	_, err := Redact(session, document)

	var blocked *redact.BlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("Redact() error = %v, want *redact.BlockedError", err)
	}
}

func TestRedactUnchangedReturnsInput(t *testing.T) {
	t.Parallel()

	document := buildZip(t, []entry{
		{name: "[Content_Types].xml", data: wordContentTypes},
		{name: "word/document.xml", data: `<w:document xmlns:w="x"><w:body><w:p><w:r><w:t>nothing here</w:t></w:r></w:p></w:body></w:document>`},
	})

	output, err := Redact(redact.NewPolicy().Session(), document)
	if err != nil {
		t.Fatalf("Redact() error = %v", err)
	}

	if !bytes.Equal(output, document) {
		t.Error("an unchanged document was rewritten")
	}
}

// excelContentTypes is the content types part of an Excel file.
const excelContentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
</Types>`

func excelFixture(t *testing.T) []byte {
	t.Helper()

	return buildZip(t, []entry{
		{name: "[Content_Types].xml", data: excelContentTypes},
		{name: "xl/workbook.xml", data: `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>`},
		{name: "xl/sharedStrings.xml", data: `<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>sam@example.com</t></si></sst>`},
		{name: "xl/worksheets/sheet1.xml", data: `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row><c r="A1" t="s"><v>0</v></c><c r="B1"><v>4111111111111111</v></c><c r="C1"><is><t>inline sam@example.com</t></is></c></row></sheetData></worksheet>`},
		{name: "xl/media/image1.png", data: "image"},
	})
}

// powerpointContentTypes is the content types part of a PowerPoint file.
const powerpointContentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
</Types>`

func powerpointFixture(t *testing.T) []byte {
	t.Helper()

	return buildZip(t, []entry{
		{name: "[Content_Types].xml", data: powerpointContentTypes},
		{name: "ppt/presentation.xml", data: `<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>`},
		{name: "ppt/slides/slide1.xml", data: `<p:sld xmlns:p="x" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:p><a:r><a:t>slide</a:t></a:r><a:r><a:t>@example.com</a:t></a:r></a:p></p:sld>`},
		{name: "ppt/notesSlides/notesSlide1.xml", data: `<p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:p><a:r><a:t>notes@example.com</a:t></a:r></a:p></p:notes>`},
	})
}

func FuzzTextRewriter(f *testing.F) {
	f.Add("<w:p><w:r><w:t>hello</w:t></w:r></w:p>")
	f.Add("<w:p><w:r><w:t>a[EMAIL_1]b</w:t></w:r></w:p>")

	f.Fuzz(func(_ *testing.T, input string) {
		item := &part{data: []byte(input)}

		turns := parsePart(item)

		session := redact.NewPolicy().Session()
		inputs := make([]string, len(turns))

		for index, turn := range turns {
			inputs[index] = turn.input
		}

		outputs, err := session.Turns(inputs)
		if err != nil {
			return
		}

		for index, turn := range turns {
			turn.output = outputs[index]
			turn.edits = editsForTurn(session, turn)
		}

		_ = applyEdits(item.data, buildEdits(item))
	})
}

// minimalWord is a Word document with no data.
const minimalWord = `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>text</w:t></w:r></w:p></w:body></w:document>`

// redactDocument redacts a Word fixture with one extra part.
func redactDocument(t *testing.T, main string, extra []entry) []byte {
	t.Helper()

	entries := []entry{
		{name: "[Content_Types].xml", data: wordContentTypes},
		{name: "word/document.xml", data: main},
	}
	entries = append(entries, extra...)

	document := buildZip(t, entries)

	output, err := Redact(redact.NewPolicy().Session(), document)
	if err != nil {
		t.Fatalf("Redact() error = %v", err)
	}

	return output
}

// partHasLabel asserts that a part keeps no address and holds a label.
func partHasLabel(t *testing.T, output []byte, name string, substrings ...string) {
	t.Helper()

	part := string(archiveEntry(t, output, name))

	if strings.Contains(part, "sam@example.com") || strings.Contains(part, "owner@example.com") {
		t.Errorf("%s holds an address: %s", name, part)
	}

	if !strings.Contains(part, "[EMAIL_1]") {
		t.Errorf("%s holds no label: %s", name, part)
	}

	for _, want := range substrings {
		if !strings.Contains(part, want) {
			t.Errorf("%s = %s, want %q", name, part, want)
		}
	}
}

func TestRedactDocumentLeaks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "text box run after nested paragraph",
			body: `<w:p><w:r><w:t>before </w:t></w:r><w:r><w:txbxContent><w:p><w:r><w:t>inner text</w:t></w:r></w:p></w:txbxContent></w:r><w:r><w:t>after sam@example.com</w:t></w:r></w:p>`,
			want: []string{`<w:t>after [EMAIL_1]</w:t>`},
		},
		{
			name: "deleted text",
			body: `<w:p><w:del><w:r><w:delText>mail sam@example.com</w:delText></w:r></w:del></w:p>`,
			want: []string{`<w:delText>mail [EMAIL_1]</w:delText>`},
		},
		{
			name: "field instruction",
			body: `<w:p><w:r><w:instrText> HYPERLINK "mailto:sam@example.com" </w:instrText></w:r></w:p>`,
			want: []string{`mailto:[EMAIL_1]`},
		},
		{
			name: "alt text",
			body: `<w:p><w:r><w:drawing><wp:docPr id="1" name="pic" descr="sam@example.com"/></w:drawing></w:r></w:p>`,
			want: []string{`descr="[EMAIL_1]"`, `id="1"`},
		},
		{
			name: "table caption",
			body: `<w:tbl><w:tblPr><w:tblCaption w:val="sam@example.com"/></w:tblPr></w:tbl>`,
			want: []string{`w:val="[EMAIL_1]"`},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			main := `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"><w:body>` + test.body + `</w:body></w:document>`
			output := redactDocument(t, main, nil)
			partHasLabel(t, output, "word/document.xml", test.want...)
		})
	}
}

func TestRedactPartLeaks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		part string
		xml  string
		want []string
	}{
		{
			name: "glossary",
			part: "word/glossary/document.xml",
			xml:  `<w:document xmlns:w="x"><w:body><w:p><w:r><w:t>sam@example.com</w:t></w:r></w:p></w:body></w:document>`,
		},
		{
			name: "chart title",
			part: "word/charts/chart1.xml",
			xml:  `<c:chartSpace xmlns:c="c" xmlns:a="a"><c:title><c:tx><c:rich><a:p><a:r><a:t>sam@example.com</a:t></a:r></a:p></c:rich></c:tx></c:title></c:chartSpace>`,
		},
		{
			name: "custom properties",
			part: "docProps/custom.xml",
			xml:  `<Properties xmlns:vt="vt"><property><vt:lpwstr>sam@example.com</vt:lpwstr></property></Properties>`,
		},
		{
			name: "relationship target",
			part: "word/_rels/document.xml.rels",
			xml:  `<Relationships><Relationship Id="rId1" Type="http://example.com/hyperlink" Target="mailto:sam@example.com"/></Relationships>`,
			want: []string{`Id="rId1"`, `Type="http://example.com/hyperlink"`, `Target="mailto:[EMAIL_1]"`},
		},
		{
			name: "excel comments",
			part: "xl/comments1.xml",
			xml:  `<comments><comment><text><t>sam@example.com</t></text></comment></comments>`,
		},
		{
			name: "word threaded comments",
			part: "word/threadedComments/threadedComment1.xml",
			xml:  `<w15:threadedComment xmlns:w="x"><w:p><w:r><w:t>sam@example.com</w:t></w:r></w:p></w15:threadedComment>`,
		},
		{
			name: "sheet name",
			part: "xl/workbook.xml",
			xml:  `<workbook><sheets><sheet name="sam@example.com" sheetId="1" r:id="rId1"/></sheets></workbook>`,
			want: []string{`name="[EMAIL_1]"`, `sheetId="1"`, `r:id="rId1"`},
		},
		{
			name: "string cell",
			part: "xl/worksheets/sheet1.xml",
			xml:  `<worksheet><sheetData><row><c r="A1" t="str"><v>sam@example.com</v></c></row></sheetData></worksheet>`,
			want: []string{`<c r="A1" t="str"><v>[EMAIL_1]</v></c>`},
		},
		{
			name: "powerpoint comments",
			part: "ppt/comments/comment1.xml",
			xml:  `<p:cm xmlns:p="p" xmlns:a="a"><p:txBody><a:p><a:r><a:t>sam@example.com</a:t></a:r></a:p></p:txBody></p:cm>`,
		},
		{
			name: "powerpoint threaded comments",
			part: "ppt/comments/threadedComment1.xml",
			xml:  `<p:threadedComment xmlns:p="p" xmlns:a="a"><a:p><a:r><a:t>sam@example.com</a:t></a:r></a:p></p:threadedComment>`,
		},
		{
			name: "diagram data",
			part: "word/diagrams/data1.xml",
			xml:  `<dgm:dataModel xmlns:dgm="dgm" xmlns:a="a"><a:p><a:r><a:t>sam@example.com</a:t></a:r></a:p></dgm:dataModel>`,
		},
		{
			name: "slide layout",
			part: "ppt/slideLayouts/slideLayout1.xml",
			xml:  `<p:sldLayout xmlns:p="p" xmlns:a="a"><a:p><a:r><a:t>sam@example.com</a:t></a:r></a:p></p:sldLayout>`,
		},
		{
			name: "slide master",
			part: "ppt/slideMasters/slideMaster1.xml",
			xml:  `<p:sldMaster xmlns:p="p" xmlns:a="a"><a:p><a:r><a:t>sam@example.com</a:t></a:r></a:p></p:sldMaster>`,
		},
		{
			name: "unknown part",
			part: "customXml/item1.xml",
			xml:  `<root>sam@example.com</root>`,
		},
		{
			name: "excel table name",
			part: "xl/tables/table1.xml",
			xml:  `<table name="sam@example.com" displayName="sam@example.com" id="1"/>`,
			want: []string{`name="[EMAIL_1]"`, `displayName="[EMAIL_1]"`, `id="1"`},
		},
		{
			name: "excel chart value",
			part: "xl/charts/chart1.xml",
			xml:  `<c:chartSpace xmlns:c="c"><c:pt><c:v>sam@example.com</c:v></c:pt></c:chartSpace>`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			output := redactDocument(t, minimalWord, []entry{{name: test.part, data: test.xml}})
			partHasLabel(t, output, test.part, test.want...)
		})
	}
}

func TestStructuralAttributesStay(t *testing.T) {
	t.Parallel()

	main := `<w:document xmlns:w="w" xmlns:r="r"><w:body><w:p w:rsidR="00AB" w14:paraId="1A2B3C4D"><w:r><w:t>mail sam@example.com</w:t></w:r></w:p><w:tbl><w:tblPr><w:tblStyle w:val="TableGrid"/><w:tblCaption w:val="123"/></w:tblPr></w:tbl></w:body></w:document>`
	output := redactDocument(t, main, nil)
	part := string(archiveEntry(t, output, "word/document.xml"))

	for _, want := range []string{`xmlns:w="w"`, `xmlns:r="r"`, `w:rsidR="00AB"`, `w14:paraId="1A2B3C4D"`, `w:val="TableGrid"`, `w:val="123"`} {
		if !strings.Contains(part, want) {
			t.Errorf("document = %s, want %q kept", part, want)
		}
	}
}
