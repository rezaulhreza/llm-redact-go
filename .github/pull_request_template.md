## What this changes

<!-- One or two sentences. Say why the change is needed. -->

## Checks

- [ ] A corpus case is added in `testdata/cases.json` for a change to a detection rule.
- [ ] `gofmt -l .` prints nothing.
- [ ] `go vet ./...` passes.
- [ ] `go test -race ./...` passes.
- [ ] `golangci-lint run` passes.
- [ ] `CHANGELOG.md` has an entry under `Unreleased`, or the change needs none.

## Test data

- [ ] Every sample is a made-up value or one published in an official specification.
