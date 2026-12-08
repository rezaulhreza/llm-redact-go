# Changelog

All notable changes to this project are recorded in this file.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-08

### Added

- An evaluation against two public synthetic datasets, NVIDIA Nemotron-PII and
  ai4privacy OpenPII 1.5M, with 10,000 records from each. One runner scores
  this package and Microsoft Presidio, in a raw view and in an in-scope view,
  with Presidio also scored at a 0.5 threshold. The method, the per-kind
  numbers and the limits are in `eval/README.md`.

### Changed

- A run of digits with no phone separator now needs a nearby phone word. Text
  that held a bare phone number with no such word no longer has that number
  masked, so a caller that relied on the old rule sees fewer findings. A
  number with separators is still found unless a label for another field is
  closer.

### Fixed

- A social security number shaped value under a label for another identifier,
  such as a tax ID, a passport or a record number, is no longer reported as a
  social security number.
- A run of numbers now ends at a full stop with a space after it, and at a line
  break. A phone number or an account number no longer takes the number of the
  next sentence or list item.
- An amount of money, such as 2,500.00, is no longer reported as an account
  number.
- A phone number is only reported when the whole run of digits is one. A run
  that is too long is left alone, rather than redacted in part. A digit run
  that touches text in another script, such as CJK, now ends at that text, so
  the whole number is found.
- A latitude and a longitude, such as 51.5074, -0.1278, are no longer reported
  as a phone number.
- A run of digits with no phone separator of its own needs a phone word near
  it, such as "phone", "call" or "fax". A label for another field, such as an
  account, a record or a customer number, keeps a number that has separators
  too.
- An account number is no longer read from the next field of a form, such as a
  routing number or a customer ID. The answer stops at a line break, a semicolon,
  a pipe, a colon or a word that names another field.
- A range of dates, such as "01.02.2020 - 03.04.2021", is no longer reported as
  a phone number.
- A number written after an account label is no longer reported as a phone
  number.
- A social security number is no longer taken from the first nine digits of a
  phone number. An answer window now ends at the end of the run of numbers, so
  a value is never cut out of a longer one.
- A date after an account label is no longer reported as an account number.

## [0.3.0] - 2026-12-08

### Changed

- `LabelPattern()` captures the kind in the first group and the number in the
  second. Before, the first group held the number.

## [0.2.0] - 2026-12-08

### Added

- An `office` package that redacts Word, Excel and PowerPoint files without
  changing their other parts. Every XML part is scanned, including text boxes,
  deleted text, field instructions, alt text, comments, charts, diagrams,
  layouts, relationships and unknown parts. Attribute values are redacted
  unless they are a structural id, reference or short index.
- Office attachments in the gateway are decoded and redacted.
- `llm-redact check -o` writes a redacted Office document.
- The README names the check digit behind each identifier.

### Changed

- `llm-redact check` accepts flags after the file name.

### Security

- Refuse base64 and data URL attachments in a request by default, because the
  proxy cannot read them. `attachments: allow` forwards them unread. A
  text-based attachment is decoded and redacted instead.
- Refuse Chat Completions audio attachments by default.
- Treat a data URL as an attachment only under a key that carries one, so a
  message that starts with `Data:` is redacted as text.

## [0.1.1] - 2026-12-07

### Fixed

- `llm-redact version` prints the module version when the binary was built with `go install`.

## [0.1.0] - 2026-12-07

### Added

- The `redact` package, with a policy per kind and a session per conversation.
- Detectors for card data, bank details, email addresses, phone numbers, UK
  postcodes, national identifiers for 14 countries, travel documents and
  credentials.
- Restore for a buffered reply and for a reply that arrives as a stream.
- The `gateway` package, a local proxy for the Anthropic Messages, OpenAI Chat
  Completions and OpenAI Responses wire formats.
- Fail-closed handling for a body that the proxy cannot read or decode.
- The `llm-redact` command, with `serve`, `check` and `version`.
- A shared test corpus in `testdata/cases.json` for ports to other languages.

[Unreleased]: https://github.com/rezaulhreza/llm-redact-go/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/rezaulhreza/llm-redact-go/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/rezaulhreza/llm-redact-go/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/rezaulhreza/llm-redact-go/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/rezaulhreza/llm-redact-go/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/rezaulhreza/llm-redact-go/releases/tag/v0.1.0
