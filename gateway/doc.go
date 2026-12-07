// Package gateway is a local reverse proxy that redacts personal data and
// credentials from the requests it sends to a language-model provider, then
// puts the original values back in the reply.
//
// Route the client at a local address, for example
// http://127.0.0.1:8787/anthropic, and the first path segment selects the
// upstream. The proxy rewrites JSON request bodies and both buffered and
// streamed replies. Header values and bodies never reach the log.
//
// A URL or file id that points at an attachment is left alone, because the
// data is already on the provider side or at a public address.
//
// A Gateway is safe for concurrent use. The policy is copied for each
// request, so one conversation cannot see another conversation's labels.
package gateway
