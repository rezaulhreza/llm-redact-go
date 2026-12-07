package gateway

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"testing"
)

// officeFixture is one minimal Office file in a gateway request.
type officeFixture struct {
	name     string
	media    string
	mainPath string
	entries  [][2]string
}

// buildOffice writes a minimal archive for a fixture.
func buildOffice(t *testing.T, entries [][2]string) []byte {
	t.Helper()

	var buffer bytes.Buffer

	writer := zip.NewWriter(&buffer)

	for _, item := range entries {
		file, err := writer.Create(item[0])
		if err != nil {
			t.Fatalf("Create(%q) error = %v", item[0], err)
		}

		if _, err := file.Write([]byte(item[1])); err != nil {
			t.Fatalf("Write(%q) error = %v", item[0], err)
		}
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	return buffer.Bytes()
}

// officeEntry reads one entry from an archive.
func officeEntry(t *testing.T, document []byte, name string) string {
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

		return string(data)
	}

	t.Fatalf("entry %q is missing", name)

	return ""
}

// officeFixtures returns one file for each Office format.
func officeFixtures() []officeFixture {
	wordTypes := `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`
	excelTypes := `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>`
	slidesTypes := `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>`

	return []officeFixture{
		{
			name:     "word",
			media:    wordMediaType,
			mainPath: "word/document.xml",
			entries: [][2]string{
				{"[Content_Types].xml", wordTypes},
				{"word/document.xml", `<w:document xmlns:w="x"><w:body><w:p><w:r><w:t>mail ` + attachmentEmail + `</w:t></w:r></w:p></w:body></w:document>`},
			},
		},
		{
			name:     "excel",
			media:    excelMediaType,
			mainPath: "xl/worksheets/sheet1.xml",
			entries: [][2]string{
				{"[Content_Types].xml", excelTypes},
				{"xl/workbook.xml", `<workbook xmlns="x"/>`},
				{"xl/worksheets/sheet1.xml", `<worksheet xmlns="x"><sheetData><row><c r="A1" t="inlineStr"><is><t>` + attachmentEmail + `</t></is></c></row></sheetData></worksheet>`},
			},
		},
		{
			name:     "powerpoint",
			media:    slidesMediaType,
			mainPath: "ppt/slides/slide1.xml",
			entries: [][2]string{
				{"[Content_Types].xml", slidesTypes},
				{"ppt/presentation.xml", `<p:presentation xmlns:p="x"/>`},
				{"ppt/slides/slide1.xml", `<p:sld xmlns:p="x" xmlns:a="a"><a:p><a:r><a:t>` + attachmentEmail + `</a:t></a:r></a:p></p:sld>`},
			},
		},
	}
}

func TestGatewayRedactsOfficeAttachments(t *testing.T) {
	t.Parallel()

	for _, fixture := range officeFixtures() {
		t.Run(fixture.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			gateway := newAttachmentGateway(t, fake, false)

			document := buildOffice(t, fixture.entries)
			value := encodeDataURL(fixture.media, string(document))

			response, reply := post(t, gateway.Client(), gateway.URL+"/local/v1/responses", "application/json", []byte(responsesFile(value)))
			if response.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d, want 204, body = %s", response.StatusCode, reply)
			}

			sent := attachmentAt(t, fake.lastCall(t).body, []any{"input", 0, "content", 0, "file_data"})
			part := officeEntry(t, []byte(decodeAttachment(t, sent)), fixture.mainPath)

			if !containsLabel(part) {
				t.Errorf("%s holds no label: %s", fixture.mainPath, part)
			}

			if containsEmail(part) {
				t.Errorf("%s holds the address: %s", fixture.mainPath, part)
			}
		})
	}
}

// containsLabel reports whether a part holds any label.
func containsLabel(part string) bool {
	return bytes.Contains([]byte(part), []byte("[")) && bytes.Contains([]byte(part), []byte("]"))
}

// containsEmail reports whether a part holds the test address.
func containsEmail(part string) bool {
	return bytes.Contains([]byte(part), []byte(attachmentEmail))
}

func TestGatewayRefusesFakeOfficeAttachment(t *testing.T) {
	t.Parallel()

	fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	gateway := newAttachmentGateway(t, fake, false)

	value := encodeDataURL(wordMediaType, "not a zip")

	response, reply := post(t, gateway.Client(), gateway.URL+"/local/v1/responses", "application/json", []byte(responsesFile(value)))
	if response.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415, body = %s", response.StatusCode, reply)
	}

	allowing := newAttachmentGateway(t, fake, true)

	response, _ = post(t, allowing.Client(), allowing.URL+"/local/v1/responses", "application/json", []byte(responsesFile(value)))
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("allow status = %d, want 204", response.StatusCode)
	}
}
