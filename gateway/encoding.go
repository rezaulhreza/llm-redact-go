package gateway

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// encodingError reports a request body that the gateway cannot read. A
// privacy control must not forward what it cannot inspect.
type encodingError struct {
	encoding string
	reason   string
}

// Error returns a message that names the encoding and never the value.
func (err *encodingError) Error() string {
	if err.reason != "" {
		return "the request body is not valid " + err.encoding
	}

	return "the request body uses an encoding the gateway cannot read: " + err.encoding
}

// decodeRequestBody opens one Content-Encoding. Only identity, gzip, deflate
// and zstd are accepted. Anything else is refused, including a stack of
// encodings, because the gateway cannot know what it holds.
func decodeRequestBody(header string, data []byte, limit int64) ([]byte, error) {
	encoding := strings.ToLower(strings.TrimSpace(header))

	switch encoding {
	case "", "identity":
		return data, nil
	case "gzip":
		return decodeGzip(data, limit)
	case "deflate":
		return decodeDeflate(data, limit)
	case "zstd":
		return decodeZstd(data, limit)
	}

	return nil, &encodingError{encoding: header}
}

// decodeGzip opens a gzip body.
func decodeGzip(data []byte, limit int64) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, &encodingError{encoding: "gzip", reason: err.Error()}
	}

	defer reader.Close() //nolint:errcheck // a read-only gzip stream has nothing to flush

	decoded, err := readLimited(reader, limit)
	if err != nil {
		return nil, wrapDecodeError("gzip", err)
	}

	return decoded, nil
}

// decodeDeflate opens a zlib body, then a raw deflate body, because HTTP
// clients use both forms for "deflate".
func decodeDeflate(data []byte, limit int64) ([]byte, error) {
	reader, err := zlib.NewReader(bytes.NewReader(data))
	if err == nil {
		decoded, readErr := readLimited(reader, limit)
		_ = reader.Close()

		if readErr == nil {
			return decoded, nil
		}

		if errors.Is(readErr, errBodyTooLarge) {
			return nil, readErr
		}
	}

	raw := flate.NewReader(bytes.NewReader(data))

	defer raw.Close() //nolint:errcheck // a read-only flate stream has nothing to flush

	decoded, err := readLimited(raw, limit)
	if err != nil {
		return nil, wrapDecodeError("deflate", err)
	}

	return decoded, nil
}

// decodeZstd opens a zstd body.
func decodeZstd(data []byte, limit int64) ([]byte, error) {
	reader, err := zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, &encodingError{encoding: "zstd", reason: err.Error()}
	}

	defer reader.Close()

	decoded, err := readLimited(reader, limit)
	if err != nil {
		return nil, wrapDecodeError("zstd", err)
	}

	return decoded, nil
}

// wrapDecodeError keeps a body that is too large, and turns any other read
// failure into an encodingError that names the encoding.
func wrapDecodeError(encoding string, err error) error {
	if errors.Is(err, errBodyTooLarge) {
		return err
	}

	return &encodingError{encoding: encoding, reason: err.Error()}
}
