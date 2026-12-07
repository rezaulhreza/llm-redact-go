# Contributing

## Before you start

Open an issue for a change that adds a kind or changes a rule the library
already has, so the check can be agreed before you write the code.

The module needs the Go version named in `go.mod`, which is 1.25 today. The
lint job needs golangci-lint 2, and the repository config in `.golangci.yml`
uses the version 2 format.

## Checks

Run these before you send a change.

```bash
gofmt -l .
go vet ./...
go test -race ./...
golangci-lint run
go test -run '^$' -fuzz FuzzSessionText -fuzztime 30s .
```

`gofmt -l .` must print nothing. Fix a file with `gofmt -w` rather than by hand.

## A new identifier

1. Write the corpus case first, in `testdata/cases.json`. Add three cases for a
   value that has a check digit. One case holds a valid value and expects the
   label. One case holds a value with a wrong check digit and expects the text
   unchanged. One case holds a valid value with no context word, when the rule
   needs a context word, and expects the text unchanged.
2. Write the detector in the package. Link the official specification in the
   comment, next to the check, so a reader can confirm the rule.
3. Run every test. `corpus_test.go` runs the file, so a new case runs without
   new Go code.

A sample number must be a made-up value or one published in the official
specification. Never use a real person's number, a real card number or a real
key. A sample in a comment follows the same rule.

## Commits

Write the subject in the imperative mood, as a short description of what the
change does. Put the reason in the body when the diff does not show it. Keep
one logical change per commit.

## Licence

A contribution is under the MIT licence in `LICENSE`.
