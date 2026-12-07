package office

import (
	"fmt"
	"strings"
	"testing"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// benchmarkDocument builds a Word file of about one megabyte.
func benchmarkDocument(b *testing.B) []byte {
	b.Helper()

	var body strings.Builder

	body.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n")
	body.WriteString(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>`)

	for index := range 9000 {
		fmt.Fprintf(&body, `<w:p><w:r><w:t>Paragraph %d from sam@example.com with ordinary text to reach a megabyte.</w:t></w:r></w:p>`, index)
	}

	body.WriteString(`</w:body></w:document>`)

	return buildZip(b, []entry{
		{name: "[Content_Types].xml", data: wordContentTypes},
		{name: "word/document.xml", data: body.String()},
		{name: "word/styles.xml", data: `<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>`},
	})
}

func BenchmarkRedactWord(b *testing.B) {
	document := benchmarkDocument(b)
	b.ReportAllocs()
	b.SetBytes(int64(len(document)))

	for b.Loop() {
		if _, err := Redact(redact.NewPolicy().Session(), document); err != nil {
			b.Fatalf("Redact() error = %v", err)
		}
	}
}
