# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Report a vulnerability

Report a vulnerability through GitHub private vulnerability reporting. Open the
[Security tab](https://github.com/rezaulhreza/llm-redact-go/security) of the
repository, choose "Report a vulnerability", and send the report there. The
report stays private until a fix is ready.

Do not open a public issue for a vulnerability. Never paste real personal data,
a real card number or a real key in an issue or a report. Use made-up values
that reproduce the problem.

A missed detection counts as a security report when the value leaves the
machine. A path that lets a value reach the provider, the log or the client
without redaction also counts.

## What to expect

I will acknowledge the report within a few days and tell you what I found. The
project has no bug bounty, so the report earns credit in the release notes if
you want it.

## Scope

The scope is the library and the proxy in this repository. A problem in a model
provider, a client such as Claude Code, or the network between them is out of
scope. Report such a problem to that vendor.

The proxy starts on 127.0.0.1 and refuses any other listen address. Do not put
it on a network interface that other machines can reach. A session holds the
original values of one conversation in memory, so never share a session between
users.
