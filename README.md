# llm-redact

[![Go Reference](https://pkg.go.dev/badge/github.com/rezaulhreza/llm-redact-go.svg)](https://pkg.go.dev/github.com/rezaulhreza/llm-redact-go)
[![CI](https://github.com/rezaulhreza/llm-redact-go/actions/workflows/ci.yml/badge.svg)](https://github.com/rezaulhreza/llm-redact-go/actions/workflows/ci.yml)

Redacts personal data and secrets from LLM requests, then puts the real values
back in the reply. A Go library and a local proxy.

```
Your app sends

  Charge card 4242 4242 4242 4242 and email the receipt to sam@example.com.

The model receives

  Charge card [CARD_NUMBER_1] and email the receipt to [EMAIL_1].

Your app gets back

  Charged card 4242 4242 4242 4242. The receipt goes to sam@example.com.
```

## Library or proxy

Use the library when you write the code that calls the model.
Use the proxy when the client is a tool you did not write, such as Claude Code,
Codex or OpenCode, or an app in another language.

## Install

```bash
go get github.com/rezaulhreza/llm-redact-go
go install github.com/rezaulhreza/llm-redact-go/cmd/llm-redact@latest
```

Release binaries for Linux, macOS and Windows are on the
[releases page](https://github.com/rezaulhreza/llm-redact-go/releases). The API
reference is on [pkg.go.dev](https://pkg.go.dev/github.com/rezaulhreza/llm-redact-go).

## Library

```go
package main

import (
	"errors"
	"fmt"

	redact "github.com/rezaulhreza/llm-redact-go"
)

func main() {
	session := redact.NewPolicy().
		Mask(redact.PersonalData()...).
		Block(redact.Secrets()...).
		Session()

	masked, err := session.Text("Email sam@example.com about card 4242 4242 4242 4242.")

	var blocked *redact.BlockedError
	if errors.As(err, &blocked) {
		fmt.Println(blocked)
		return
	}

	fmt.Println(masked)
	fmt.Println(session.Restore("I wrote to [EMAIL_1], and [CARD_NUMBER_1] is declined."))
}
```

The session keeps the original values, because Restore needs them. Use one
session per conversation. A shared session would give one person's values to
another person through Restore.

## Proxy

```bash
llm-redact serve
```

The proxy listens on 127.0.0.1:8787. The first path segment names the upstream,
so each client adds the route name to the local address.

### Claude Code

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic
```

### Codex

Put this in `~/.codex/config.toml`.

```toml
model_provider = "llm-redact"

[model_providers.llm-redact]
name = "llm-redact"
base_url = "http://127.0.0.1:8787/openai/v1"
wire_api = "responses"
env_key = "OPENAI_API_KEY"
```

### OpenCode

```json
{
  "$schema": "https://opencode.ai/config.json",
  "providers": {
    "anthropic": {
      "settings": { "baseURL": "http://127.0.0.1:8787/anthropic/v1" }
    }
  }
}
```

For an OpenAI-compatible provider, set `settings.baseURL` to
`http://127.0.0.1:8787/openai/v1`. OpenCode 1.x uses `provider` and `options`
in place of `providers` and `settings`.

### Any OpenAI-compatible SDK

Set the base URL to `http://127.0.0.1:8787/openai/v1`.

```bash
curl http://127.0.0.1:8787/openai/v1/chat/completions \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"your-model","messages":[{"role":"user","content":"Email sam@example.com about the delivery."}]}'
```

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8787/openai/v1")

reply = client.chat.completions.create(
    model="your-model",
    messages=[{"role": "user", "content": "Email sam@example.com about the delivery."}],
)

print(reply.choices[0].message.content)
```

A model running on your own machine needs none of this.

## Configuration

Pass a YAML file with `-config`. Every field has a default, so a file can hold
only the parts you change.

```yaml
listen: 127.0.0.1:8787

upstreams:
  anthropic: https://api.anthropic.com
  openai: https://api.openai.com
  openrouter: https://openrouter.ai/api
  vllm: http://127.0.0.1:8000

uninspectable: block
attachments: block

policy:
  default: mask
  block: [secrets]
  allow: []
  audit: []
```

The policy takes one action in each list. A list holds kind names such as
`email` or `uk_ni_number`, or the groups `secrets`, `personal_data`,
`national_ids` and `travel_documents`. A kind that no list names keeps the
default action.

A body that the proxy cannot read is refused by default. That covers a
compressed body it cannot decode and a body that is not text, JSON or a form.
The client gets a 415, and the body does not reach the provider. Set
`uninspectable: allow` to forward such a body instead.

A base64 image, document or data URL attachment is refused by default,
because the proxy cannot read its contents. Set `attachments: allow` to send
such attachments unread. An attachment whose media type is text, JSON or HTML
is decoded and redacted instead, and a Word, Excel or PowerPoint attachment is
read part by part and redacted.

## Check a file

```bash
llm-redact check file.txt
llm-redact check -o redacted.docx report.docx
```

The command writes the redacted text to standard output and one line per kind
to standard error. It exits with 0 when nothing was masked, 1 when a value was
masked, and 2 when the file is unreadable or the policy blocks a value. A Word,
Excel or PowerPoint file needs `-o`, and the redacted document is written to
that path. Other files can also be written with `-o`.

## What it finds

| Group | Kinds |
| --- | --- |
| Personal data | Card numbers, card security codes, card expiry dates, IBANs, sort codes, account numbers, dates of birth, email addresses, phone numbers, UK postcodes |
| National identifiers | UK NI number, US SSN, ITIN and EIN, Canada SIN, Germany tax ID, France NIR, Spain DNI and NIE, Italy fiscal code, Netherlands BSN, Poland PESEL, Sweden personnummer, Belgium national number, Australia TFN, Medicare and ABN, India Aadhaar and PAN, Brazil CPF |
| Travel documents | Passport numbers, passport machine-readable zones |
| Secrets | AWS access keys, GitHub, GitLab, OpenAI, Anthropic, Stripe, Slack and Google keys, private keys, JWTs, and values assigned to names such as `password` and `api_key` |

Many identifiers end in a check digit, worked out from the other digits. A
typo or a random number of the same length almost always fails the check, so
order numbers and tracking numbers are left alone.

| Check | Used for |
| --- | --- |
| [Luhn](https://en.wikipedia.org/wiki/Luhn_algorithm) | Card numbers, Canada SIN, Sweden personnummer |
| [ISO 7064 mod 97-10](https://en.wikipedia.org/wiki/International_Bank_Account_Number#Validating_the_IBAN) | IBANs |
| [Verhoeff](https://en.wikipedia.org/wiki/Verhoeff_algorithm) | India Aadhaar |
| ISO 7064 mod 11,10 | Germany tax ID |
| Weighted sum, mod 11 | Netherlands BSN, Australia TFN, Brazil CPF |
| Weighted sum, mod 10 | Poland PESEL, Australia Medicare |
| Weighted sum, mod 89 | Australia ABN |
| Mod 97 key | France NIR, Belgium national number |
| Check letter | Spain DNI and NIE, Italy fiscal code |
| [ICAO 9303](https://www.icao.int/publications/pages/publication.aspx?docnum=9303) 7-3-1 | Passport machine-readable zones |

A card number must also start like a real card brand. A digit-only identifier with no check digit needs a nearby word that names it,
such as `SSN` or `Steuer-ID`. A passport number needs a word such as
`passport` or `Reisepass` near it.

## What it does not find

- Names.
- Street addresses.
- US ZIP codes.
- Corsican social security numbers, which write 2A or 2B for the department.
- Identity card machine-readable zones, which have three lines.

Rules can miss data. This reduces what leaves your machine. It is not a
compliance guarantee.

## What it does not read

- PDF files, because their text cannot be changed in place reliably.
- Images and scans, because reading their text needs OCR.

Word, Excel and PowerPoint files are read part by part. Paragraphs, shared and
inline strings, numeric cells and document properties are redacted, and every
other entry keeps its bytes.

## Speed

Apple M2.

| Library | Time |
| --- | --- |
| 1 MB of mixed prose and code | 21 ms |
| 1 MB with nothing to find | 5.6 ms |
| 1 MB dense with findings | 140 ms |

| Proxy, request body | Through the proxy | Direct |
| --- | --- | --- |
| 11 KB | 0.44 ms | 0.05 ms |
| 201 KB | 3.8 ms | 0.09 ms |

Both proxy columns call the same local test server, so the difference is the
cost of the proxy.

Run `go test -bench . -benchmem ./...` to reproduce the numbers on your
machine.

## Accuracy

This measures the kinds that both tools claim on two public synthetic datasets
of 10,000 records each, in the in-scope view defined in
[eval/README.md](eval/README.md).

| Dataset | Tool | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: |
| Nemotron-PII | llm-redact | 98.2% | 76.0% | 85.7% |
| Nemotron-PII | Presidio, threshold 0.5 | 86.2% | 74.0% | 79.7% |
| OpenPII | llm-redact | 98.0% | 86.3% | 91.8% |
| OpenPII | Presidio, threshold 0.5 | 97.7% | 54.3% | 69.8% |

Matching is by span overlap. The method, the raw view and the limits are in
[eval/README.md](eval/README.md).

## Memory

The original values live only in the memory of the process, for one request.
Go cannot reliably wipe a string, so the values stay until the garbage
collector reuses that memory. Run the proxy on your own machine.

## Ports

`testdata/cases.json` describes the expected behaviour without Go code, so a
port to another language can run the same cases.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you send a change. Report a
security problem through [SECURITY.md](SECURITY.md). The code is under the
[MIT licence](LICENSE).
