package redact

import (
	"strings"
	"testing"
)

// benchSink keeps a result alive so the compiler cannot remove the work.
var benchSink string

// proseBlock is a paragraph of an email thread, with the numbers and dates
// that a support conversation holds.
const proseBlock = "Hello, thanks for the message. We checked the order on 3 March " +
	"and the courier says it arrives tomorrow at about 10:30. The reference " +
	"for the call is 4471 and the team will write again once the refund is " +
	"with the bank. If anything else comes up, reply to this thread and we " +
	"will pick it up the same day.\n\n"

// codeBlock is a block of Go code, the other half of a request from a
// developer tool.
const codeBlock = "func (server *Server) handleRequest(ctx context.Context, request *Request) (*Response, error) {\n" +
	"\tif request == nil {\n\t\treturn nil, errors.New(\"missing request\")\n\t}\n" +
	"\tcustomer, err := server.store.Customer(ctx, request.CustomerID)\n" +
	"\tif err != nil {\n\t\treturn nil, fmt.Errorf(\"loading the customer: %w\", err)\n\t}\n" +
	"\tresponse := &Response{Customer: customer, Status: statusReady}\n" +
	"\tfor _, line := range request.Lines {\n\t\tresponse.Total += line.Price * line.Quantity\n\t}\n" +
	"\treturn response, nil\n}\n\n"

// mixedText returns text of about size bytes, made of prose and code with a
// few personal values, which is what a request from a coding agent looks like.
func mixedText(size int) string {
	var builder strings.Builder
	builder.Grow(size + 2048)

	builder.WriteString("Write to sam.taylor@example.co.uk about card 4111 1111 1111 1111.\n\n")
	builder.WriteString("The key is sk_live_abcdefghijklmnopqrstuvwx and the build passed.\n\n")
	builder.WriteString("Call 07700 900123 if the deploy fails on the staging box.\n\n")

	for builder.Len() < size {
		builder.WriteString(proseBlock)
		builder.WriteString(codeBlock)
	}

	return builder.String()[:size]
}

// plainText returns text of about size bytes with no value that any detector
// looks for, so the cost of the scans alone shows.
func plainText(size int) string {
	var builder strings.Builder
	builder.Grow(size + 1024)

	block := strings.ReplaceAll(proseBlock, "3 March", "Tuesday")
	block = strings.ReplaceAll(block, "10:30", "midday")

	block = strings.ReplaceAll(block, "4471", "soon")
	for builder.Len() < size {
		builder.WriteString(block)
		builder.WriteString(codeBlock)
	}

	return builder.String()[:size]
}

// denseText returns text of about size bytes where most lines hold a value,
// which is the worst case for the detectors.
func denseText(size int) string {
	var builder strings.Builder
	builder.Grow(size + 1024)

	line := "Mail sam@example.com, card 4111 1111 1111 1111, call 07700 900123, " +
		"IBAN GB29 NWBK 6016 1331 9268 19, key sk_live_abcdefghijklmnopqrstuvwx.\n"
	for builder.Len() < size {
		builder.WriteString(line)
	}

	return builder.String()[:size]
}

// BenchmarkSessionText measures one request through a new session. The three
// shapes are the realistic mix, text with no values at all, and text that is
// dense with values.
func BenchmarkSessionText(b *testing.B) {
	sizes := []struct {
		name string
		size int
	}{
		{name: "10KB", size: 10 << 10},
		{name: "100KB", size: 100 << 10},
		{name: "1MB", size: 1 << 20},
	}

	for _, size := range sizes {
		b.Run("mixed/"+size.name, func(b *testing.B) {
			benchmarkText(b, mixedText(size.size))
		})
	}

	b.Run("plain/1MB", func(b *testing.B) {
		benchmarkText(b, plainText(1<<20))
	})

	b.Run("dense/1MB", func(b *testing.B) {
		benchmarkText(b, denseText(1<<20))
	})
}

// benchmarkText runs one piece of text through a new session on every
// iteration, which is what a gateway does for one request.
func benchmarkText(b *testing.B, text string) {
	b.Helper()
	b.ReportAllocs()
	b.SetBytes(int64(len(text)))

	for b.Loop() {
		session := NewPolicy().Session()

		output, err := session.Text(text)
		if err != nil {
			b.Fatal(err)
		}

		benchSink = output
	}

	_ = benchSink
}
