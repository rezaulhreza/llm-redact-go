# Evaluation

How well does llm-redact find the kinds of data it claims to find, and how does
Microsoft Presidio compare on the kinds that both tools claim?

This is a small, fixed evaluation. It scores one sample per dataset, with one
seed, and commits the numbers. It is not a leaderboard, and the confidence
interval is not computed. A difference of a point or two is not meaningful.

## Datasets

| dataset | licence | split | sample | language | source |
|---|---|---|---:|---|---|
| NVIDIA Nemotron-PII | CC BY 4.0 | test | 10,000 of 50,000 | English | https://huggingface.co/datasets/nvidia/Nemotron-PII |
| ai4privacy OpenPII 1.5M | CC BY 4.0 | validation | 10,000 of 326,463 | 30 languages | https://huggingface.co/datasets/ai4privacy/pii-masking-openpii-1.5m |

The licence was checked on each dataset page before download. Both datasets are
synthetic and both permit commercial use with attribution. No real personal
data is downloaded.

Nemotron-PII is English only and labels 55 kinds of PII and PHI. OpenPII 1.5M
labels 19 kinds in 30 languages. The OpenPII sample is not filtered by language,
so both tools are scored on text that neither was built for.

SecretBench is not used. The repository is MIT, but the data itself needs a
signed data protection agreement and a Google Cloud account, so it cannot be
downloaded here. The gitleaks test fixtures were rejected as circular because
this package copies gitleaks rules. The evaluation therefore has no secrets
dataset.

Each sample is drawn with `random.Random(42).sample(range(n), 10000)`. The
script prints the sample size and the source URL.

## Data format

Every record is one JSON object on one line.

```json
{"id":"row-123","text":"...","spans":[{"start":10,"end":26,"label":"EMAIL"}]}
```

Offsets are UTF-8 byte offsets, the same convention as `redact.Finding`. The
download script converts the character offsets in the source data and drops a
span that does not line up with the text. Both samples dropped zero spans.

`id` holds the source row index as well as the dataset uid, because the
Nemotron uid repeats in the source. Without the row index, two records share an
id and predictions are scored against the wrong text.

## Label mapping

The mapping files are in `eval/mapping/`. Only labels with the same meaning are
mapped.

| kind | Nemotron-PII | OpenPII 1.5M |
|---|---|---|
| card_number | credit_debit_card | CREDITCARDNUMBER |
| card_security_code | cvv | |
| account_number | account_number | |
| date_of_birth | date_of_birth | |
| email | email | EMAIL |
| phone | phone_number, fax_number | TELEPHONENUM |
| postcode | postcode | ZIPCODE |
| us_ssn | ssn | |
| passport | | PASSPORTNUM |
| generic_secret | api_key, password | |

Two related labels drive the false positive rule without being mapped.
Nemotron `national_id` is related to passport. OpenPII `SOCIALNUM` and `TAXNUM`
are related to us_ssn. A finding of a related kind is a false positive, because
the dataset labels that sort of thing and this package did not match it.

Labels that this package never claims are reported as `not claimed` and do not
affect precision. They include names, street addresses, cities, organisations,
usernames, URLs, IP addresses, dates, ages, genders and several country ID
formats.

`postcode` and `account_number` are mapped even though the package finds the UK
formats only. The low recall in the tables is a real scope limit, not a mapping
error.

## Method

Each record is scanned as one text with the default policy, through
`redact.Scan`. A fresh session per record would add label bookkeeping and would
not change the spans, because a record is one turn.

Records are independent, so a worker pool of `runtime.NumCPU()` scans them and
the results are merged in file order. The work inside one text is sequential by
design, because each detector reads the text left by the detector before it.

Matching is one to one. Exact mode needs the same byte span. Overlap mode needs
at least one shared byte. A finding takes the first unmatched gold span of the
same kind in text order, so one finding cannot claim two gold spans and one gold
span cannot be claimed twice.

Precision is `TP/(TP+FP)`, recall is `TP/(TP+FN)`, F1 is the harmonic mean and
F2 weights recall twice. The overall row is a micro average over the kinds that
the dataset maps. The extra kinds for names and addresses are excluded from the
overall row.

Per-record time is measured around each `Scan` call. p50 and p95 are
nearest-rank over those times. Throughput is records divided by the wall time of
the scan phase, with all cores.

## Reproduce

```bash
git worktree add ../llm-redact-go-eval -b eval main
cd ../llm-redact-go-eval

export EVAL_WORK=/path/to/eval-work
uv venv "$EVAL_WORK/.venv"
uv pip install --python "$EVAL_WORK/.venv/bin/python" pyarrow presidio-analyzer
"$EVAL_WORK/.venv/bin/python" -m spacy download en_core_web_lg

python3 eval/scripts/download.py --work "$EVAL_WORK"

go run ./eval/runner \
  -gold "$EVAL_WORK/data/nemotron-pii.jsonl" \
  -mapping eval/mapping/nemotron-pii.json \
  -out eval/results/nemotron-pii-llm-redact.csv

go run ./eval/runner \
  -gold "$EVAL_WORK/data/ai4privacy-openpii.jsonl" \
  -mapping eval/mapping/ai4privacy-openpii.json \
  -out eval/results/ai4privacy-openpii-llm-redact.csv

"$EVAL_WORK/.venv/bin/python" eval/scripts/presidio_eval.py --work "$EVAL_WORK"
```

The Presidio script runs `presidio-analyzer` with the default recognisers, the
English spaCy model `en_core_web_lg` (about 600 MB) and no score threshold. It
writes predictions as JSONL and calls the Go runner, so one scorer defines both
sets of numbers. Names and addresses are scored with the runner's `-extra` flag,
which maps `PERSON` and `LOCATION` to gold name and address labels without
teaching the package a new kind.

Run the checks before committing.

```bash
gofmt -l .
go vet ./...
go test -race ./...
golangci-lint run
```

## Results

All tables use overlap matching. The exact-span numbers are in the CSV files,
which hold one row per kind and mode.

### Overall, every kind the dataset maps

| dataset | tool | TP | FP | FN | precision | recall | F1 | F2 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Nemotron-PII | llm-redact | 10,381 | 714 | 5,886 | 93.6% | 63.8% | 75.9% | 68.2% |
| Nemotron-PII | Presidio | 9,867 | 8,138 | 6,400 | 54.8% | 60.7% | 57.6% | 59.4% |
| OpenPII | llm-redact | 9,234 | 432 | 7,113 | 95.5% | 56.5% | 71.0% | 61.5% |
| OpenPII | Presidio | 7,653 | 2,815 | 8,694 | 73.1% | 46.8% | 57.1% | 50.4% |

The overall row is not a fair comparison on its own. It includes kinds that one
tool does not attempt, such as CVV, postcode and date of birth for Presidio.

### Kinds that both tools claim

This is the comparison that matters.

| dataset | tool | TP | FP | FN | precision | recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|
| Nemotron-PII | llm-redact | 8,147 | 647 | 3,970 | 92.6% | 67.2% | 77.9% |
| Nemotron-PII | Presidio | 9,867 | 8,138 | 2,250 | 54.8% | 81.4% | 65.5% |
| OpenPII | llm-redact | 9,214 | 413 | 4,102 | 95.7% | 69.2% | 80.3% |
| OpenPII | Presidio | 7,653 | 2,815 | 5,663 | 73.1% | 57.5% | 64.4% |

Nemotron has five common kinds, card number, account number, email, phone and
US SSN. OpenPII has four, card number, email, phone and passport.

### Per kind, llm-redact

Nemotron-PII.

| kind | gold | TP | FP | FN | precision | recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| card_number | 1,342 | 153 | 42 | 1,189 | 78.5% | 11.4% | 19.9% |
| card_security_code | 489 | 471 | 2 | 18 | 99.6% | 96.3% | 97.9% |
| account_number | 1,729 | 890 | 185 | 839 | 82.8% | 51.5% | 63.5% |
| date_of_birth | 1,808 | 1,707 | 55 | 101 | 96.9% | 94.4% | 95.6% |
| email | 5,442 | 5,415 | 15 | 27 | 99.7% | 99.5% | 99.6% |
| phone | 3,023 | 1,113 | 247 | 1,910 | 81.8% | 36.8% | 50.8% |
| postcode | 651 | 15 | 0 | 636 | 100.0% | 2.3% | 4.5% |
| us_ssn | 581 | 576 | 158 | 5 | 78.5% | 99.1% | 87.6% |
| generic_secret | 1,202 | 41 | 10 | 1,161 | 80.4% | 3.4% | 6.5% |

Seven passport findings were false positives. Passport is not a claimed kind
for this dataset, so they are outside the overall row.

OpenPII.

| kind | gold | TP | FP | FN | precision | recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| card_number | 2,316 | 157 | 23 | 2,159 | 87.2% | 6.8% | 12.6% |
| email | 5,453 | 5,434 | 10 | 19 | 99.8% | 99.7% | 99.7% |
| phone | 4,057 | 3,324 | 326 | 733 | 91.1% | 81.9% | 86.3% |
| postcode | 3,031 | 20 | 19 | 3,011 | 51.3% | 0.7% | 1.3% |
| passport | 1,490 | 299 | 54 | 1,191 | 84.7% | 20.1% | 32.4% |

No gold us_ssn spans exist in this dataset. The 41 US SSN findings are false
positives on social and tax numbers.

### Per kind, Presidio, common kinds

Nemotron-PII.

| kind | gold | precision | recall | F1 |
|---|---:|---:|---:|---:|
| card_number | 1,342 | 79.0% | 11.5% | 20.0% |
| account_number | 1,729 | 19.1% | 51.2% | 27.8% |
| email | 5,442 | 99.7% | 99.2% | 99.5% |
| phone | 3,023 | 48.9% | 94.3% | 64.4% |
| us_ssn | 581 | 30.0% | 99.5% | 46.1% |

OpenPII.

| kind | gold | precision | recall | F1 |
|---|---:|---:|---:|---:|
| card_number | 2,316 | 95.7% | 6.6% | 12.4% |
| email | 5,453 | 99.8% | 98.2% | 99.0% |
| phone | 4,057 | 51.1% | 46.5% | 48.7% |
| passport | 1,490 | 20.6% | 17.2% | 18.8% |

### Names and addresses, Presidio only

llm-redact does not claim names or addresses, so it returns nothing for these
spans. The numbers show what a tool with a language model adds to this
evaluation.

| dataset | entity | gold | precision | recall | F1 |
|---|---|---:|---:|---:|---:|
| Nemotron-PII | person | 14,523 | 80.0% | 55.1% | 65.3% |
| Nemotron-PII | location | 4,487 | 33.3% | 51.1% | 40.3% |
| OpenPII | person | 15,868 | 22.2% | 42.7% | 29.2% |
| OpenPII | location | 11,540 | 28.2% | 11.7% | 16.6% |

The person figures are span level. One Presidio `PERSON` span often covers a
first name and a last name that the dataset labels as two spans, so matching one
gold span leaves the other as a false negative. The same applies to a location
that covers a street and a city.

### Runtime

| dataset | llm-redact p50 | llm-redact p95 | llm-redact throughput | Presidio throughput, 4 processes |
|---|---:|---:|---:|---:|
| Nemotron-PII | 0.06 ms | 0.29 ms | 69,000 records/s | 106 records/s |
| OpenPII | 0.02 ms | 0.11 ms | 171,000 records/s | 274 records/s |

Presidio spends about 9.5 ms of wall time per record on Nemotron and 3.6 ms on
OpenPII, with four worker processes and the large spaCy model. The Go package
is about two orders of magnitude faster because it uses rules and checksums.

## What the numbers show

Card number recall is limited by the datasets, not by the detector. Only 11.5%
of Nemotron card numbers and 9.6% of OpenPII card numbers pass the Luhn check.
A detector that validates the check digit can find almost all of the valid ones
and none of the rest. Precision is the useful card number here.

Phone recall on Nemotron is 36.8% because the package claims UK formats and
numbers with a leading plus sign. Plain US numbers such as `832-362-6936` are
not claimed. Presidio finds them, which explains its 94.3% recall and 48.9%
precision on the same spans.

Postcode and account number are UK-format detectors. Against US ZIP codes and
international account numbers they find almost nothing. The tables say so
plainly.

The context-dependent kinds are the next gap. Passport recall is 20.1% on
OpenPII because a passport number alone is not claimed without a nearby word
such as "passport". Dates of birth and some national IDs behave the same way.

False positives cluster in loose number runs. A date range is taken for a phone
number. A 16-digit run inside coordinates or an IBAN passes Luhn by chance and
is taken for a card number. A date near an "account number" label is taken for
an account number. A 9-digit prefix of a 10-digit phone number is taken for an
SSN when an SSN word is nearby.

Presidio has the same kind of trouble on numbers, with far lower precision on
account numbers, phones and SSNs. Its strength is recall on US phone numbers and
its name and location detection, which this package does not attempt.

## Limits

The data is synthetic. Gold labels are machine generated and some are wrong. In
Nemotron, the words "Temporary Password" are sometimes labelled as a password.

The sample is 10,000 records per dataset. A rate near 0% or 100% can move by a
few tenths of a point with another sample.

OpenPII is multilingual and the sample keeps every language. Both tools are
English first, so the scores understate what each could do on English alone.

The package scope is narrower than the datasets. It claims UK phone, postcode
and account number formats, plus numbers with a leading plus sign. It claims
specific country ID formats rather than a generic national ID. The mapping and
the tables make this gap visible.

Presidio uses `en_core_web_lg` and no score threshold. A threshold would raise
precision and lower recall. A small model would lower the name and location
scores.

The label mapping is a judgement. `postcode`, `account_number` and `passport`
are the choices most likely to be disputed, and each one is explained in the
mapping file.

## Files

- `eval/runner/` scans a dataset or scores a predictions file, and holds the
  metric code and its tests.
- `eval/mapping/` holds the dataset label mappings and the Presidio entity map.
- `eval/scripts/download.py` downloads, samples and converts the datasets.
- `eval/scripts/presidio_eval.py` runs Presidio and scores its predictions.
- `eval/results/` holds the committed CSV output.
