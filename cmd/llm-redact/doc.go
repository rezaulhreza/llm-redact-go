// Command llm-redact runs a local proxy that removes personal data and
// credentials from model requests, and redacts text from the command line.
//
// The serve command reads a YAML config, listens on a local address, and
// routes by the first path segment. The check command prints redacted text
// and a summary of what it found.
package main
