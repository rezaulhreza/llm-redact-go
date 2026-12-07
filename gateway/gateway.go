package gateway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// mediaJSON names a JSON body or reply.
const mediaJSON = "application/json"

// defaultMaxBodyBytes is the request limit when Config leaves it unset. A
// coding agent can send a large prompt, so the limit is generous.
const defaultMaxBodyBytes int64 = 32 << 20

// Config describes one Gateway.
type Config struct {
	// Upstreams maps a route name to an origin, for example "anthropic" to
	// "https://api.anthropic.com". The origin may include a path prefix.
	// Plain http is allowed, for a model on this machine.
	Upstreams map[string]string
	// Policy decides what is masked, blocked or left alone. It is required.
	Policy *redact.Policy
	// Logger receives one line per request. A nil Logger discards the lines.
	Logger *slog.Logger
	// MaxBodyBytes limits a request body. Zero means 32 MiB.
	MaxBodyBytes int64
	// AllowUninspectable forwards a body that is not text, JSON or a form.
	// The zero value refuses it, because a privacy control must not forward
	// what it cannot read.
	AllowUninspectable bool
	// AllowAttachments forwards base64 and data URL attachments that the
	// gateway cannot read. The zero value refuses them. A text-based
	// attachment is always read and redacted.
	AllowAttachments bool
}

// Gateway is a reverse proxy that redacts requests and restores replies.
//
// Create one with New and serve it. A Gateway is safe for concurrent use.
type Gateway struct {
	routes             map[string]*url.URL
	policy             *redact.Policy
	logger             *slog.Logger
	maxBody            int64
	allowUninspectable bool
	allowAttachments   bool
	proxy              *httputil.ReverseProxy
}

// New returns a Gateway for the config. It validates every upstream URL and
// reports the route name when one is wrong.
func New(cfg Config) (*Gateway, error) {
	if cfg.Policy == nil {
		return nil, errors.New("gateway: a policy is required")
	}

	if len(cfg.Upstreams) == 0 {
		return nil, errors.New("gateway: at least one upstream is required")
	}

	if cfg.MaxBodyBytes < 0 {
		return nil, errors.New("gateway: MaxBodyBytes must not be negative")
	}

	routes := make(map[string]*url.URL, len(cfg.Upstreams))

	for name, origin := range cfg.Upstreams {
		parsed, err := parseOrigin(name, origin)
		if err != nil {
			return nil, err
		}

		routes[name] = parsed
	}

	maxBody := cfg.MaxBodyBytes
	if maxBody == 0 {
		maxBody = defaultMaxBodyBytes
	}

	gateway := &Gateway{
		routes:             routes,
		policy:             cfg.Policy,
		logger:             cfg.Logger,
		maxBody:            maxBody,
		allowUninspectable: cfg.AllowUninspectable,
		allowAttachments:   cfg.AllowAttachments,
	}
	gateway.proxy = &httputil.ReverseProxy{
		Rewrite:        gateway.rewriteRequest,
		ModifyResponse: gateway.modifyResponse,
		ErrorHandler:   gateway.handleUpstreamError,
		// A streamed reply is forwarded as it arrives, because a client such
		// as Claude Code stalls when events are held back.
		FlushInterval: -1,
		ErrorLog:      proxyErrorLogger(cfg.Logger),
	}

	return gateway, nil
}

// proxyErrorLogger sends the proxy's own errors to the config logger at
// Debug. With no logger they are discarded, never written to the standard
// logger.
func proxyErrorLogger(logger *slog.Logger) *log.Logger {
	if logger == nil {
		return log.New(io.Discard, "", 0)
	}

	return slog.NewLogLogger(logger.Handler(), slog.LevelDebug)
}

// parseOrigin checks one upstream and returns it. A credential in the URL is
// refused, because it would appear in an error or a log line.
func parseOrigin(name, origin string) (*url.URL, error) {
	if name == "" || strings.ContainsAny(name, "/?#") {
		return nil, fmt.Errorf("gateway: route name %q must be one path segment", name)
	}

	parsed, err := url.Parse(origin)
	if err != nil {
		return nil, fmt.Errorf("gateway: upstream %q is not a URL: %w", name, err)
	}

	isHTTP := parsed.Scheme == "http" || parsed.Scheme == "https"
	if !isHTTP || parsed.Host == "" {
		return nil, fmt.Errorf("gateway: upstream %q must be an http or https URL with a host, got %q", name, origin)
	}

	if parsed.User != nil {
		return nil, fmt.Errorf("gateway: upstream %q must not hold a credential", name)
	}

	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("gateway: upstream %q must not hold a query or fragment", name)
	}

	return parsed, nil
}

// ServeHTTP routes the request by its first path segment, redacts the body,
// and forwards it. It answers for itself when it blocks a request or cannot
// find a route.
func (gateway *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	recorder := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	route := ""

	defer func() {
		gateway.logRequest(route, r, recorder.status, start)
	}()

	name, rest, ok := splitPath(r.URL.Path)
	if !ok {
		writeGatewayError(recorder, http.StatusNotFound, "the path does not name an upstream", "llm_redact_unknown_route", formatUnknown)

		return
	}

	route = name

	upstream, found := gateway.routes[name]
	if !found {
		writeGatewayError(recorder, http.StatusNotFound, "unknown route "+strconv.Quote(name), "llm_redact_unknown_route", formatUnknown)

		return
	}

	// One session per request is correct. Each request carries the whole
	// conversation with the real values, and labels are numbered in document
	// order, so the same value gets the same label in every request. The same
	// session restores the reply.
	session := gateway.policy.Session()
	state := &requestState{
		upstream: upstream,
		restPath: rest,
		format:   formatForPath(rest),
		session:  session,
	}

	r = r.WithContext(context.WithValue(r.Context(), stateKey{}, state))

	if err := gateway.prepareRequest(r, state); err != nil {
		var blocked *redact.BlockedError
		if errors.As(err, &blocked) {
			writeBlocked(recorder, state.format, blocked)

			return
		}

		var attachmentErr *attachmentError
		if errors.As(err, &attachmentErr) {
			writeGatewayError(recorder, http.StatusUnsupportedMediaType, attachmentErr.Error(), "llm_redact_attachment", state.format)

			return
		}

		var uninspectable *uninspectableError
		if errors.As(err, &uninspectable) {
			writeGatewayError(recorder, http.StatusUnsupportedMediaType, uninspectable.Error(), "llm_redact_uninspectable", state.format)

			return
		}

		var encodingErr *encodingError
		if errors.As(err, &encodingErr) {
			writeGatewayError(recorder, http.StatusUnsupportedMediaType, encodingErr.Error(), "llm_redact_unsupported_encoding", state.format)

			return
		}

		if errors.Is(err, errBodyTooLarge) {
			writeGatewayError(recorder, http.StatusRequestEntityTooLarge, "the request body is larger than the gateway limit", "llm_redact_body_too_large", state.format)

			return
		}

		writeGatewayError(recorder, http.StatusBadRequest, "the request body could not be read", "llm_redact_bad_body", state.format)

		return
	}

	gateway.proxy.ServeHTTP(recorder, r)
}

// requestState carries the route and the session to the proxy callbacks.
type requestState struct {
	upstream    *url.URL
	restPath    string
	format      wireFormat
	session     *redact.Session
	attachments int
}

// stateKey is the context key of the request state. The type is unexported,
// so no other package can collide with it.
type stateKey struct{}

// prepareRequest redacts the query values and the body before the upstream
// sees either.
func (gateway *Gateway) prepareRequest(r *http.Request, state *requestState) error {
	if err := redactQuery(r, state.session); err != nil {
		return err
	}

	return gateway.prepareBody(r, state)
}

// prepareBody reads the request body, redacts what it can inspect, and
// replaces the body with an uncompressed result. A body that the gateway
// cannot read is refused unless the config allows it through.
func (gateway *Gateway) prepareBody(r *http.Request, state *requestState) error {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}

	original, err := readLimited(r.Body, gateway.maxBody)
	if err != nil {
		return err
	}

	data, err := decodeRequestBody(r.Header.Get("Content-Encoding"), original, gateway.maxBody)
	if err != nil {
		return err
	}

	media := mediaType(r.Header.Get("Content-Type"))

	rewritten, attachments, err := gateway.inspectBody(data, media, state.session)
	if err != nil {
		return err
	}

	state.attachments += attachments

	restoreBody(r, rewritten)
	r.Header.Del("Content-Encoding")

	return nil
}

// inspectBody redacts one decoded body by its media type.
func (gateway *Gateway) inspectBody(data []byte, media string, session *redact.Session) ([]byte, int, error) {
	if len(data) == 0 {
		return data, 0, nil
	}

	isJSON := isJSONMedia(media)
	isText := strings.HasPrefix(media, "text/")
	isForm := media == "application/x-www-form-urlencoded"

	switch {
	case isJSON || (media == "" && looksLikeJSON(data)):
		redacted, attachments, err := redactJSONWithAttachments(data, session, gateway.allowAttachments)
		if err == nil {
			return redacted, attachments, nil
		}

		if !errors.Is(err, errNotJSON) {
			return nil, attachments, err
		}

		return gateway.uninspectable(data, media)
	case isText:
		redacted, err := session.Text(string(data))
		if err != nil {
			return nil, 0, err
		}

		if redacted == string(data) {
			return data, 0, nil
		}

		return []byte(redacted), 0, nil
	case isForm:
		form, err := redactForm(data, session)

		return form, 0, err
	}

	return gateway.uninspectable(data, media)
}

// uninspectable forwards a body when the config allows it, and refuses it
// otherwise.
func (gateway *Gateway) uninspectable(data []byte, media string) ([]byte, int, error) {
	if gateway.allowUninspectable {
		return data, 0, nil
	}

	return nil, 0, &uninspectableError{media: media}
}

// looksLikeJSON reports whether the first non-space byte starts a JSON object
// or array.
func looksLikeJSON(data []byte) bool {
	for _, character := range data {
		switch character {
		case ' ', '\t', '\r', '\n':
			continue
		case '{', '[':
			return true
		}

		return false
	}

	return false
}

// restoreBody puts body back on the request and fixes the length.
func restoreBody(r *http.Request, body []byte) {
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	r.TransferEncoding = nil
}

// readLimited reads a body up to limit bytes. One byte more is enough to
// tell that the body is too large.
func readLimited(body io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("gateway: reading body: %w", err)
	}

	if int64(len(data)) > limit {
		return nil, errBodyTooLarge
	}

	return data, nil
}

// errBodyTooLarge reports a request over the configured limit.
var errBodyTooLarge = errors.New("gateway: request body too large")

// rewriteRequest sets the upstream URL and asks for an uncompressed reply,
// so the reply can be restored before it reaches the client.
func (gateway *Gateway) rewriteRequest(proxyRequest *httputil.ProxyRequest) {
	state, ok := proxyRequest.In.Context().Value(stateKey{}).(*requestState)
	if !ok {
		// Leave an empty URL, so the transport fails and the error handler
		// answers. Forwarding would send the request to the client's URL.
		proxyRequest.Out.URL = &url.URL{}

		return
	}

	proxyRequest.Out.URL.Scheme = state.upstream.Scheme
	proxyRequest.Out.URL.Host = state.upstream.Host
	proxyRequest.Out.URL.Path = joinPath(state.upstream.Path, state.restPath)
	proxyRequest.Out.URL.RawPath = ""
	proxyRequest.Out.URL.RawQuery = proxyRequest.In.URL.RawQuery
	proxyRequest.Out.Host = ""
	proxyRequest.Out.Header.Set("Accept-Encoding", "identity")
}

// modifyResponse restores a buffered reply and forwards a streamed reply
// through a transforming reader.
func (gateway *Gateway) modifyResponse(response *http.Response) error {
	state, ok := response.Request.Context().Value(stateKey{}).(*requestState)
	if !ok {
		return nil
	}

	if strings.EqualFold(response.Header.Get("Content-Encoding"), "gzip") {
		reader, err := gzip.NewReader(response.Body)
		if err != nil {
			return fmt.Errorf("gateway: opening gzip reply: %w", err)
		}

		response.Body = &bodyReader{Reader: reader, Closer: response.Body}
		response.Header.Del("Content-Encoding")
		response.Header.Del("Content-Length")
		response.ContentLength = -1
	}

	media := mediaType(response.Header.Get("Content-Type"))
	if media == "" {
		media = sniffReply(response)
	}

	switch {
	case media == "text/event-stream":
		gateway.streamResponse(response, state.session)
	case isJSONMedia(media):
		return gateway.restoreResponse(response, state.session)
	}

	return nil
}

// sniffReply finds the type of a reply that has no usable Content-Type. It
// peeks at the first non-space byte, so no body is consumed.
func sniffReply(response *http.Response) string {
	reader := bufio.NewReader(response.Body)
	response.Body = &bodyReader{Reader: reader, Closer: response.Body}

	offset := 0

	for offset < 64 {
		sample, _ := reader.Peek(offset + 1)
		if offset >= len(sample) {
			return ""
		}

		character := sample[offset]
		if character == ' ' || character == '\t' || character == '\r' || character == '\n' {
			offset++

			continue
		}

		switch character {
		case '{', '[':
			return mediaJSON
		case 'd', 'e':
			start, _ := reader.Peek(offset + 6)
			if offset+6 <= len(start) {
				prefix := string(start[offset : offset+6])
				if strings.HasPrefix(prefix, "data:") || strings.HasPrefix(prefix, "event:") {
					return "text/event-stream"
				}
			}
		}

		return ""
	}

	return ""
}

// restoreResponse applies Session.Restore to a buffered JSON reply.
func (gateway *Gateway) restoreResponse(response *http.Response, session *redact.Session) error {
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return fmt.Errorf("gateway: reading reply: %w", err)
	}

	restored := restoreJSON(body, session)
	response.Body = io.NopCloser(bytes.NewReader(restored))
	response.ContentLength = int64(len(restored))
	response.Header.Set("Content-Length", strconv.Itoa(len(restored)))
	response.Header.Del("Transfer-Encoding")
	response.TransferEncoding = nil

	return nil
}

// streamResponse replaces a streamed reply with a reader that restores each
// event. The length is dropped, because the restored stream has a different
// size and must go out as it arrives.
func (gateway *Gateway) streamResponse(response *http.Response, session *redact.Session) {
	state, _ := response.Request.Context().Value(stateKey{}).(*requestState)
	if state == nil {
		return
	}

	response.Body = newStreamReader(response.Body, session, state.format)
	response.Header.Del("Content-Length")
	response.ContentLength = -1
}

// handleUpstreamError answers a failed upstream call without leaking the
// error text, which can hold an address.
func (gateway *Gateway) handleUpstreamError(w http.ResponseWriter, r *http.Request, _ error) {
	state, _ := r.Context().Value(stateKey{}).(*requestState)

	format := formatUnknown
	if state != nil {
		format = state.format
	}

	writeGatewayError(w, http.StatusBadGateway, "the upstream did not answer", "llm_redact_upstream_error", format)
}

// logRequest writes one line per request with counts, never with values.
func (gateway *Gateway) logRequest(route string, r *http.Request, status int, start time.Time) {
	if gateway.logger == nil {
		return
	}

	counts := map[string]int{}
	attachments := 0

	if state, ok := r.Context().Value(stateKey{}).(*requestState); ok {
		attachments = state.attachments

		for _, finding := range state.session.Findings() {
			counts[finding.Kind.String()]++
		}
	}

	gateway.logger.Info(
		"request",
		slog.String("method", r.Method),
		slog.String("route", route),
		slog.String("path", r.URL.Path),
		slog.Int("status", status),
		slog.Duration("duration", time.Since(start)),
		slog.Any("findings", counts),
		slog.Int("attachments", attachments),
	)
}

// statusWriter records the status code that the proxy or the handler wrote.
type statusWriter struct {
	http.ResponseWriter
	status int
}

// WriteHeader records the status and passes it on.
func (writer *statusWriter) WriteHeader(status int) {
	writer.status = status
	writer.ResponseWriter.WriteHeader(status)
}

// Write passes the bytes on. The status is already 200 unless a handler
// wrote another one.
func (writer *statusWriter) Write(data []byte) (int, error) {
	return writer.ResponseWriter.Write(data)
}

// Unwrap lets http.ResponseController find the underlying writer, so a
// streamed reply is flushed as it arrives.
func (writer *statusWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}

// bodyReader joins a decompressor to the body it opened, so Close releases
// both.
type bodyReader struct {
	io.Reader
	io.Closer
}

// splitPath returns the first segment of a path and the rest, with its
// leading slash.
func splitPath(path string) (name, rest string, ok bool) {
	path = strings.TrimPrefix(path, "/")
	if path == "" {
		return "", "", false
	}

	index := strings.IndexByte(path, '/')
	if index < 0 {
		return path, "", true
	}

	return path[:index], path[index:], true
}

// joinPath joins an upstream path prefix and the client path. Exactly one
// slash sits between them, and the prefix is kept.
func joinPath(prefix, rest string) string {
	prefix = strings.TrimSuffix(prefix, "/")

	if !strings.HasPrefix(rest, "/") {
		rest = "/" + rest
	}

	if prefix == "" {
		if rest == "/" {
			return "/"
		}

		return rest
	}

	if rest == "/" {
		return prefix + "/"
	}

	return prefix + rest
}

// mediaType returns the media type without parameters. A malformed header
// gives an empty type, which is treated as an unknown body.
func mediaType(header string) string {
	parsed, _, err := mime.ParseMediaType(header)
	if err != nil {
		return ""
	}

	return parsed
}

// isJSONMedia reports whether a media type holds JSON.
func isJSONMedia(media string) bool {
	return media == mediaJSON || strings.HasSuffix(media, "+json")
}

// providerError is the error body that Anthropic clients expect.
type providerError struct {
	Type  string         `json:"type"`
	Error providerDetail `json:"error"`
}

// providerDetail is the inner error of a providerError.
type providerDetail struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

// gatewayError is the error body that OpenAI clients and the command line
// expect.
type gatewayError struct {
	Error gatewayDetail `json:"error"`
}

// gatewayDetail is the inner error of a gatewayError.
type gatewayDetail struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    string `json:"code"`
}

// writeGatewayError answers with a JSON error in the shape the provider uses,
// so the client shows the message instead of failing on a parse.
func writeGatewayError(w http.ResponseWriter, status int, message, code string, format wireFormat) {
	w.Header().Set("Content-Type", mediaJSON)
	w.WriteHeader(status)

	// A server error tells the client to retry. A client error does not.
	errorType := "invalid_request_error"

	if status >= http.StatusInternalServerError {
		if format == formatAnthropic {
			errorType = "api_error"
		} else {
			errorType = "server_error"
		}
	}

	// Both shapes hold only strings, so the marshal cannot fail.
	var body []byte

	if format == formatAnthropic {
		body, _ = json.Marshal(providerError{
			Type:  "error",
			Error: providerDetail{Type: errorType, Message: message},
		})
	} else {
		body, _ = json.Marshal(gatewayError{
			Error: gatewayDetail{Message: message, Type: errorType, Code: code},
		})
	}

	_, _ = w.Write(body)
}

// writeBlocked answers a blocked request in the provider's error shape and
// names the kind, never the value.
func writeBlocked(w http.ResponseWriter, format wireFormat, blocked *redact.BlockedError) {
	names := make([]string, len(blocked.Kinds))
	for index, kind := range blocked.Kinds {
		names[index] = kind.String()
	}

	message := "llm-redact blocked this request."

	switch len(names) {
	case 0:
	case 1:
		message = "llm-redact blocked this request because it holds " + article(names[0]) + names[0] + "."
	default:
		message = "llm-redact blocked this request because it holds " + strings.Join(names, ", ") + "."
	}

	w.Header().Set("X-LLM-Redact", "blocked")
	writeGatewayError(w, http.StatusBadRequest, message, "llm_redact_blocked", format)
}

// article returns "a" or "an" for a kind name.
func article(name string) string {
	if name == "" {
		return "a "
	}

	if strings.ContainsRune("aeio", rune(name[0])) {
		return "an "
	}

	return "a "
}

// wireFormat names the API shape of a request, which decides how a streamed
// reply is read.
type wireFormat uint8

const (
	formatUnknown wireFormat = iota
	formatAnthropic
	formatChat
	formatCompletions
	formatResponses
	formatEmbeddings
)

// formatForPath names the wire format from the path suffix, so any route name
// works for any provider.
func formatForPath(path string) wireFormat {
	switch {
	case strings.HasSuffix(path, "/messages/count_tokens"):
		return formatAnthropic
	case strings.HasSuffix(path, "/messages"):
		return formatAnthropic
	case strings.HasSuffix(path, "/chat/completions"):
		return formatChat
	case strings.HasSuffix(path, "/completions"):
		return formatCompletions
	case strings.HasSuffix(path, "/responses"):
		return formatResponses
	case strings.HasSuffix(path, "/embeddings"):
		return formatEmbeddings
	}

	return formatUnknown
}
