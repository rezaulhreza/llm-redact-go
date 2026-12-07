package gateway

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	redact "github.com/rezaulhreza/llm-redact-go"
)

// encodeGzip compresses a body with gzip.
func encodeGzip(t *testing.T, body []byte) []byte {
	t.Helper()

	var compressed bytes.Buffer

	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(body); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	return compressed.Bytes()
}

// encodeZlib compresses a body with zlib.
func encodeZlib(t *testing.T, body []byte) []byte {
	t.Helper()

	var compressed bytes.Buffer

	writer := zlib.NewWriter(&compressed)
	if _, err := writer.Write(body); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	return compressed.Bytes()
}

// encodeDeflate compresses a body with raw deflate.
func encodeDeflate(t *testing.T, body []byte) []byte {
	t.Helper()

	var compressed bytes.Buffer

	writer, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		t.Fatalf("NewWriter() error = %v", err)
	}

	if _, err := writer.Write(body); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	return compressed.Bytes()
}

// encodeZstd compresses a body with zstd.
func encodeZstd(t *testing.T, body []byte) []byte {
	t.Helper()

	var compressed bytes.Buffer

	writer, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatalf("NewWriter() error = %v", err)
	}

	if _, err := writer.Write(body); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	return compressed.Bytes()
}

func TestRequestEncodings(t *testing.T) {
	t.Parallel()

	body := []byte(`{"content":"user@example.com"}`)

	tests := []struct {
		name     string
		encoding string
		encode   func(*testing.T, []byte) []byte
		status   int
		naming   string
	}{
		{name: "gzip", encoding: "gzip", encode: encodeGzip, status: http.StatusOK},
		{name: "zlib deflate", encoding: "deflate", encode: encodeZlib, status: http.StatusOK},
		{name: "raw deflate", encoding: "deflate", encode: encodeDeflate, status: http.StatusOK},
		{name: "zstd", encoding: "zstd", encode: encodeZstd, status: http.StatusOK},
		{name: "identity", encoding: "identity", encode: func(_ *testing.T, in []byte) []byte { return in }, status: http.StatusOK},
		{name: "brotli", encoding: "br", encode: func(_ *testing.T, in []byte) []byte { return in }, status: http.StatusUnsupportedMediaType, naming: "br"},
		{name: "compress", encoding: "compress", encode: func(_ *testing.T, in []byte) []byte { return in }, status: http.StatusUnsupportedMediaType, naming: "compress"},
		{name: "unknown", encoding: "x-custom", encode: func(_ *testing.T, in []byte) []byte { return in }, status: http.StatusUnsupportedMediaType, naming: "x-custom"},
		{name: "stacked", encoding: "gzip, br", encode: func(_ *testing.T, in []byte) []byte { return in }, status: http.StatusUnsupportedMediaType, naming: "gzip, br"},
		{name: "corrupt gzip", encoding: "gzip", encode: func(_ *testing.T, in []byte) []byte { return in }, status: http.StatusUnsupportedMediaType, naming: "gzip"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			gateway := newTestGateway(t, redact.NewPolicy(), map[string]string{"anthropic": fake.server.URL})

			encoded := test.encode(t, body)

			request, err := http.NewRequest(http.MethodPost, gateway.URL+"/anthropic/v1/messages", bytes.NewReader(encoded))
			if err != nil {
				t.Fatalf("NewRequest() error = %v", err)
			}

			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Content-Encoding", test.encoding)

			response, err := gateway.Client().Do(request)
			if err != nil {
				t.Fatalf("Do() error = %v", err)
			}

			reply, err := io.ReadAll(response.Body)
			_ = response.Body.Close()

			if err != nil {
				t.Fatalf("ReadAll() error = %v", err)
			}

			if response.StatusCode != test.status {
				t.Fatalf("status = %d, want %d, body = %s", response.StatusCode, test.status, reply)
			}

			if test.status != http.StatusOK {
				if fake.callCount() != 0 {
					t.Error("the upstream was called for an encoding the gateway cannot read")
				}

				if !strings.Contains(string(reply), test.naming) {
					t.Errorf("reply = %s, want it to name %q", reply, test.naming)
				}

				return
			}

			call := fake.lastCall(t)
			if got := call.headers.Get("Content-Encoding"); got != "" {
				t.Errorf("upstream Content-Encoding = %q, want none", got)
			}

			if strings.Contains(string(call.body), "user@example.com") {
				t.Errorf("upstream body holds the address: %s", call.body)
			}

			if !json.Valid(call.body) || !strings.Contains(string(call.body), "[EMAIL_1]") {
				t.Errorf("upstream body = %s, want redacted JSON", call.body)
			}
		})
	}
}
