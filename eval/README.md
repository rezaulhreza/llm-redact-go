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
`eval/scripts/test_offsets.py` tests the conversion with CJK text, accented
letters, combining marks, emoji and several scripts in one string.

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

Exact mode trims leading and trailing whitespace from both gold and predicted
spans before it compares them. Some OpenPII gold phone spans end with a space,
and without the trim exact mode counts a correct finding as a miss. Overlap mode
uses the spans as delivered, because whitespace does not change whether two
spans share a byte.

Precision is `TP/(TP+FP)`, recall is `TP/(TP+FN)`, F1 is the harmonic mean and
F2 weights recall twice. The overall row is a micro average over the kinds that
the dataset maps. The extra kinds for names and addresses are excluded from the
overall row.

Per-record time is measured around each `Scan` call. p50 and p95 are
nearest-rank over those times. Throughput is records divided by the wall time of
the scan phase, with all cores.

## Two views

The raw view scores every gold span. It answers the question "what does the tool
do on the dataset as delivered".

The in-scope view removes gold spans whose value no format rule could accept as
real. It answers the question "what does the tool do on values that are actually
valid". The same filter applies to both tools, so the comparison stays fair.

| kind | in scope when |
|---|---|
| card_number | the digits pass Luhn, with a length of 8 to 19 |
| iban | the value passes the ISO 13616 mod-97 check |
| us_ssn | the area is not 000, 666 or 900 and above, the group is not 00 and the serial is not 0000 |
| postcode | the value matches the UK postcode pattern. A non-UK postcode is reported as not claimed, with a count |
| phone | the value starts with a plus sign, is a formatted NANP number, or is a UK number with separators. A bare digit run is reported as not claimed, with a count |
| passport | six to nine letters and digits, with at least one digit, after removing spaces, dots and dashes |

`redact.IsCardNumber` is exported, but the view uses the Luhn check alone so
that a card with an unusual brand prefix stays in scope and counts as a miss.
The package does not export its IBAN, SSN, postcode or passport validators, and
the runner is a separate package, so `eval/runner/scope.go` repeats those small
checks and tests them.

A gold span outside the view is removed from the gold set. A finding that
overlaps it is neither a true positive nor a false positive, because the
comparison has no verdict for that value. The runner prints the removed count by
reason and the unscored findings.

Raw results stay in `eval/results/<dataset>-<tool>.csv`. In-scope results add
`-inscope` to the file name. Presidio threshold runs add `-t50`.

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
  -gold "$EVAL_WORK/data/nemotron-pii.jsonl" \
  -mapping eval/mapping/nemotron-pii.json \
  -scope in-scope \
  -out eval/results/nemotron-pii-llm-redact-inscope.csv

go run ./eval/runner \
  -gold "$EVAL_WORK/data/ai4privacy-openpii.jsonl" \
  -mapping eval/mapping/ai4privacy-openpii.json \
  -out eval/results/ai4privacy-openpii-llm-redact.csv

go run ./eval/runner \
  -gold "$EVAL_WORK/data/ai4privacy-openpii.jsonl" \
  -mapping eval/mapping/ai4privacy-openpii.json \
  -scope in-scope \
  -out eval/results/ai4privacy-openpii-llm-redact-inscope.csv

"$EVAL_WORK/.venv/bin/python" eval/scripts/presidio_eval.py --work "$EVAL_WORK"
"$EVAL_WORK/.venv/bin/python" eval/scripts/presidio_eval.py --work "$EVAL_WORK" --threshold 0.5
```

The Presidio script runs `presidio-analyzer` with the default recognisers, the
English spaCy model `en_core_web_lg` (about 600 MB) and a score threshold that
defaults to zero. It writes predictions as JSONL and calls the Go runner, so one
scorer defines both sets of numbers. The `-t50` predictions keep only detections
with a score of 0.5 or more.

The script writes the raw CSV. Score the same predictions again with `-scope
in-scope` to get the second view, for example:

```bash
go run ./eval/runner \
  -gold "$EVAL_WORK/data/nemotron-pii.jsonl" \
  -mapping eval/mapping/nemotron-pii.json \
  -predictions "$EVAL_WORK/predictions/nemotron-pii-presidio-t50.jsonl" \
  -extra person=first_name,last_name \
  -extra location=street_address,city,county \
  -scope in-scope \
  -tool presidio \
  -out eval/results/nemotron-pii-presidio-t50-inscope.csv
```

Names and addresses are scored with the runner's `-extra` flag, which maps
`PERSON` and `LOCATION` to gold name and address labels without teaching the
package a new kind.

Run the checks before committing.

```bash
gofmt -l .
go vet ./...
go test -race ./...
golangci-lint run
python3 -m unittest discover -s eval/scripts -p "test_*.py"
```

## Results

All tables use overlap matching unless the heading says otherwise. A table that
shows both views gives the raw numbers first and the in-scope numbers second.
The CSV files hold one row per kind and mode.

### Overall, every kind the dataset maps

| dataset | tool | view | TP | FP | FN | precision | recall | F1 |
|---|---|---|---:|---:|---:|---:|---:|---:|
| Nemotron-PII | llm-redact | raw | 10,381 | 714 | 5,886 | 93.6% | 63.8% | 75.9% |
| Nemotron-PII | llm-redact | in scope | 10,345 | 692 | 3,837 | 93.7% | 72.9% | 82.0% |
| Nemotron-PII | Presidio | raw | 9,867 | 8,138 | 6,400 | 54.8% | 60.7% | 57.6% |
| Nemotron-PII | Presidio | in scope | 9,704 | 7,778 | 4,478 | 55.5% | 68.4% | 61.3% |
| OpenPII | llm-redact | raw | 9,234 | 432 | 7,113 | 95.5% | 56.5% | 71.0% |
| OpenPII | llm-redact | in scope | 9,081 | 432 | 1,353 | 95.5% | 87.0% | 91.1% |
| OpenPII | Presidio | raw | 7,653 | 2,815 | 8,694 | 73.1% | 46.8% | 57.1% |
| OpenPII | Presidio | in scope | 7,230 | 2,718 | 3,204 | 72.7% | 69.3% | 70.9% |

The overall row includes kinds that one tool does not attempt, such as CVV,
postcode and date of birth for Presidio.

### Kinds that both tools claim

| dataset | tool | view | TP | FP | FN | precision | recall | F1 |
|---|---|---|---:|---:|---:|---:|---:|---:|
| Nemotron-PII | llm-redact | raw | 8,147 | 647 | 3,970 | 92.6% | 67.2% | 77.9% |
| Nemotron-PII | llm-redact | in scope | 8,111 | 625 | 2,557 | 92.8% | 76.0% | 83.6% |
| Nemotron-PII | Presidio | raw | 9,867 | 8,138 | 2,250 | 54.8% | 81.4% | 65.5% |
| Nemotron-PII | Presidio | in scope | 9,704 | 7,778 | 964 | 55.5% | 91.0% | 68.9% |
| OpenPII | llm-redact | raw | 9,214 | 413 | 4,102 | 95.7% | 69.2% | 80.3% |
| OpenPII | llm-redact | in scope | 9,061 | 413 | 1,353 | 95.6% | 87.0% | 91.1% |
| OpenPII | Presidio | raw | 7,653 | 2,815 | 5,663 | 73.1% | 57.5% | 64.4% |
| OpenPII | Presidio | in scope | 7,230 | 2,718 | 3,184 | 72.7% | 69.4% | 71.0% |

Nemotron has five common kinds, card number, account number, email, phone and
US SSN. OpenPII has four, card number, email, phone and passport.

### Exact-mode overall

| dataset | tool | raw precision | raw recall | raw F1 | scope precision | scope recall | scope F1 |
|---|---|---:|---:|---:|---:|---:|---:|
| Nemotron-PII | llm-redact | 93.1% | 63.5% | 75.5% | 93.3% | 72.6% | 81.7% |
| Nemotron-PII | Presidio | 53.3% | 59.0% | 56.0% | 54.0% | 66.6% | 59.6% |
| OpenPII | llm-redact | 90.5% | 53.5% | 67.3% | 91.9% | 83.8% | 87.7% |
| OpenPII | Presidio | 69.1% | 44.3% | 54.0% | 69.4% | 66.1% | 67.7% |

OpenPII holds gold spans with a trailing space. The trim rule recovers 198 phone
matches for llm-redact and 172 for Presidio in exact mode.

### Per kind, llm-redact, both views

Nemotron-PII.

| kind | gold raw | gold scope | raw TP | raw FP | raw FN | raw P | raw R | raw F1 | scope TP | scope FP | scope FN | scope P | scope R | scope F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| card_number | 1,342 | 155 | 153 | 42 | 1,189 | 78.5% | 11.4% | 19.9% | 153 | 42 | 2 | 78.5% | 98.7% | 87.4% |
| card_security_code | 489 | 489 | 471 | 2 | 18 | 99.6% | 96.3% | 97.9% | 471 | 2 | 18 | 99.6% | 96.3% | 97.9% |
| account_number | 1,729 | 1,729 | 890 | 185 | 839 | 82.8% | 51.5% | 63.5% | 890 | 180 | 839 | 83.2% | 51.5% | 63.6% |
| date_of_birth | 1,808 | 1,808 | 1,707 | 55 | 101 | 96.9% | 94.4% | 95.6% | 1,707 | 55 | 101 | 96.9% | 94.4% | 95.6% |
| email | 5,442 | 5,442 | 5,415 | 15 | 27 | 99.7% | 99.5% | 99.6% | 5,415 | 15 | 27 | 99.7% | 99.5% | 99.6% |
| phone | 3,023 | 2,762 | 1,113 | 247 | 1,910 | 81.8% | 36.8% | 50.8% | 1,077 | 233 | 1,685 | 82.2% | 39.0% | 52.9% |
| postcode | 651 | 15 | 15 | 0 | 636 | 100.0% | 2.3% | 4.5% | 15 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| us_ssn | 581 | 580 | 576 | 158 | 5 | 78.5% | 99.1% | 87.6% | 576 | 155 | 4 | 78.8% | 99.3% | 87.9% |
| passport | 0 | 0 | 0 | 7 | 0 | 0.0% | 0.0% | 0.0% | 0 | 7 | 0 | 0.0% | 0.0% | 0.0% |
| generic_secret | 1,202 | 1,202 | 41 | 10 | 1,161 | 80.4% | 3.4% | 6.5% | 41 | 10 | 1,161 | 80.4% | 3.4% | 6.5% |

Seven passport findings were false positives. Passport is a related kind, not a
claimed kind, for this dataset, so the findings are outside the overall row.

OpenPII.

| kind | gold raw | gold scope | raw TP | raw FP | raw FN | raw P | raw R | raw F1 | scope TP | scope FP | scope FN | scope P | scope R | scope F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| card_number | 2,316 | 223 | 157 | 23 | 2,159 | 87.2% | 6.8% | 12.6% | 155 | 23 | 68 | 87.1% | 69.5% | 77.3% |
| email | 5,453 | 5,453 | 5,434 | 10 | 19 | 99.8% | 99.7% | 99.7% | 5,420 | 10 | 33 | 99.8% | 99.4% | 99.6% |
| phone | 4,057 | 3,283 | 3,324 | 326 | 733 | 91.1% | 81.9% | 86.3% | 3,187 | 326 | 96 | 90.7% | 97.1% | 93.8% |
| postcode | 3,031 | 20 | 20 | 19 | 3,011 | 51.3% | 0.7% | 1.3% | 20 | 19 | 0 | 51.3% | 100.0% | 67.8% |
| us_ssn | 0 | 0 | 0 | 41 | 0 | 0.0% | 0.0% | 0.0% | 0 | 41 | 0 | 0.0% | 0.0% | 0.0% |
| passport | 1,490 | 1,455 | 299 | 54 | 1,191 | 84.7% | 20.1% | 32.4% | 299 | 54 | 1,156 | 84.7% | 20.6% | 33.1% |

No gold us_ssn spans exist in this dataset. The 41 US SSN findings are false
positives on social and tax numbers.

### Per kind, Presidio, both views

Nemotron-PII.

| kind | gold raw | gold scope | raw TP | raw FP | raw FN | raw P | raw R | raw F1 | scope TP | scope FP | scope FN | scope P | scope R | scope F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| card_number | 1,342 | 155 | 154 | 41 | 1,188 | 79.0% | 11.5% | 20.0% | 154 | 41 | 1 | 79.0% | 99.4% | 88.0% |
| card_security_code | 489 | 489 | 0 | 0 | 489 | 0.0% | 0.0% | 0.0% | 0 | 0 | 489 | 0.0% | 0.0% | 0.0% |
| account_number | 1,729 | 1,729 | 885 | 3,754 | 844 | 19.1% | 51.2% | 27.8% | 885 | 3,703 | 844 | 19.3% | 51.2% | 28.0% |
| date_of_birth | 1,808 | 1,808 | 0 | 0 | 1,808 | 0.0% | 0.0% | 0.0% | 0 | 0 | 1,808 | 0.0% | 0.0% | 0.0% |
| email | 5,442 | 5,442 | 5,400 | 14 | 42 | 99.7% | 99.2% | 99.5% | 5,400 | 14 | 42 | 99.7% | 99.2% | 99.5% |
| phone | 3,023 | 2,762 | 2,850 | 2,983 | 173 | 48.9% | 94.3% | 64.4% | 2,687 | 2,687 | 75 | 50.0% | 97.3% | 66.1% |
| postcode | 651 | 15 | 0 | 0 | 651 | 0.0% | 0.0% | 0.0% | 0 | 0 | 15 | 0.0% | 0.0% | 0.0% |
| us_ssn | 581 | 580 | 578 | 1,346 | 3 | 30.0% | 99.5% | 46.1% | 578 | 1,333 | 2 | 30.3% | 99.7% | 46.4% |
| passport | 0 | 0 | 0 | 1,589 | 0 | 0.0% | 0.0% | 0.0% | 0 | 1,586 | 0 | 0.0% | 0.0% | 0.0% |
| generic_secret | 1,202 | 1,202 | 0 | 0 | 1,202 | 0.0% | 0.0% | 0.0% | 0 | 0 | 1,202 | 0.0% | 0.0% | 0.0% |

OpenPII.

| kind | gold raw | gold scope | raw TP | raw FP | raw FN | raw P | raw R | raw F1 | scope TP | scope FP | scope FN | scope P | scope R | scope F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| card_number | 2,316 | 223 | 154 | 7 | 2,162 | 95.7% | 6.6% | 12.4% | 154 | 7 | 69 | 95.7% | 69.1% | 80.2% |
| email | 5,453 | 5,453 | 5,354 | 9 | 99 | 99.8% | 98.2% | 99.0% | 5,354 | 9 | 99 | 99.8% | 98.2% | 99.0% |
| phone | 4,057 | 3,283 | 1,888 | 1,809 | 2,169 | 51.1% | 46.5% | 48.7% | 1,465 | 1,761 | 1,818 | 45.4% | 44.6% | 45.0% |
| postcode | 3,031 | 20 | 0 | 0 | 3,031 | 0.0% | 0.0% | 0.0% | 0 | 0 | 20 | 0.0% | 0.0% | 0.0% |
| us_ssn | 0 | 0 | 0 | 1,291 | 0 | 0.0% | 0.0% | 0.0% | 0 | 1,202 | 0 | 0.0% | 0.0% | 0.0% |
| passport | 1,490 | 1,455 | 257 | 990 | 1,233 | 20.6% | 17.2% | 18.8% | 257 | 941 | 1,198 | 21.5% | 17.7% | 19.4% |

### Names and addresses, Presidio only, raw view

llm-redact does not claim names or addresses, so it returns nothing for these
spans. The scope filter does not apply to them. The numbers show what a tool
with a language model adds to this evaluation.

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

### Presidio at threshold 0.5

| dataset | threshold | raw precision | raw recall | raw F1 | scope precision | scope recall | scope F1 |
|---|---|---:|---:|---:|---:|---:|---:|
| Nemotron-PII | 0 | 54.8% | 60.7% | 57.6% | 55.5% | 68.4% | 61.3% |
| Nemotron-PII | 0.5 | 85.4% | 49.3% | 62.5% | 86.2% | 55.7% | 67.7% |
| OpenPII | 0 | 73.1% | 46.8% | 57.1% | 72.7% | 69.3% | 70.9% |
| OpenPII | 0.5 | 97.7% | 34.8% | 51.4% | 97.7% | 54.2% | 69.7% |

The threshold removes low-confidence detections. On the kinds both tools claim
in scope, Presidio at 0.5 reaches 86.2% precision and 74.0% recall on Nemotron,
and 97.7% precision and 54.3% recall on OpenPII. The per-kind files for this run
end in `-t50.csv`.

### Runtime

| dataset | llm-redact p50 | llm-redact p95 | llm-redact throughput | Presidio throughput, 4 processes |
|---|---:|---:|---:|---:|
| Nemotron-PII | 0.06 ms | 0.29 ms | 69,000 records/s | 106 records/s |
| OpenPII | 0.02 ms | 0.11 ms | 171,000 records/s | 274 records/s |

Presidio spends about 9.5 ms of wall time per record on Nemotron and 3.6 ms on
OpenPII, with four worker processes and the large spaCy model. The Go package
is about two orders of magnitude faster because it uses rules and checksums.

## What the numbers show

Card number recall in the raw view is limited by the datasets, not by the
detector. Only 11.5% of Nemotron card numbers and 9.6% of OpenPII card numbers
pass Luhn. In the in-scope view, llm-redact finds 98.7% of the 155 valid
Nemotron cards and 69.5% of the 223 valid OpenPII cards. Presidio finds 99.4%
and 69.1%. The remaining misses are Luhn-valid numbers that do not match a known
brand prefix or an accepted length.

Phone numbers show the scope difference clearly. The package claims UK formats
and numbers with a plus sign. In scope it finds 39.0% of Nemotron phones, which
are mostly plain US numbers, and 97.1% of OpenPII phones. Presidio is the
opposite, 97.3% on Nemotron and 44.6% on OpenPII.

Postcode is the clearest example of why the second view matters. The in-scope
samples hold 15 and 20 UK postcodes. llm-redact finds all of them. Presidio
finds none. The raw recall of 2.3% and 0.7% only says that most gold postcodes
are not UK.

Account numbers are a shared weakness. Both tools find about half. The package
has the better precision, 83.2% against 19.3% on Nemotron. US SSNs are a shared
strength, with about 99% recall, again with better precision from the package.

Passport numbers stay near 20% recall for both tools, because a passport number
alone is not claimed without a nearby word such as "passport". Presidio does not
use the surrounding word either.

The generic secret rule finds 3.4% of the gold API keys and passwords. Keys with
a known prefix are caught. Arbitrary keys and passwords with no prefix are not.

Presidio's score threshold trades precision for recall. At 0.5 its precision
rises to 85% or more, and its recall falls. The in-scope F1 at 0.5 is 67.7% on
Nemotron and 69.7% on OpenPII, against 61.3% and 70.9% at zero. So a threshold
helps on the noisier dataset and is close to neutral on the other.

## Known false-positive patterns

These examples are invented. They show the shape of the mistake. No text comes
from a dataset.

- A phone detector reads a date range, as in "Coverage period 01.01.2024 - 31.12.2024".
- A phone detector reads an account number, as in "Account number 007-2417-635182".
- A US SSN detector takes the nine-digit prefix of a phone number when an SSN word is nearby, as in "SSN on file. Call 216-547-9007."
- An account number detector takes a date near an account label, as in "Account number 12345678. Deposit on 2024-01-15."
- A card detector takes a coordinate pair that passes Luhn by chance, as in "45.123456, -93.654321".
- A passport detector takes a nearby tax ID when a passport word appears later, as in "Tax ID F7871710Q. Passport on file."

## Limits

The data is synthetic. Gold labels are machine generated and some are wrong. In
Nemotron, the words "Temporary Password" are sometimes labelled as a password.

The sample is 10,000 records per dataset. A rate near 0% or 100% can move by a
few tenths of a point with another sample.

There is no secrets dataset. SecretBench needs a signed data protection
agreement and a Google Cloud account, so it cannot be downloaded here. The
gitleaks test fixtures are not a substitute, because this package copies
gitleaks rules.

OpenPII is multilingual and the sample keeps every language. Both tools are
English first, so the scores understate what each could do on English alone.

Presidio uses `en_core_web_lg`. The threshold zero run keeps every detection,
including ones with a score below 0.1, which inflates its false positives. The
0.5 run shows the precision gain and the recall cost, and both are reported.

The package scope is narrower than the datasets. It claims UK phone, postcode
and account number formats, plus numbers with a leading plus sign. It claims
specific country ID formats rather than a generic national ID.

The in-scope rules are a judgement. They are written down in `eval/runner/scope.go`
and tested, so a reader can disagree with a rule and change it. The card rule
uses Luhn alone, while the package also checks the brand prefix, so a few valid
cards stay in scope as misses.

The label mapping is a judgement. `postcode`, `account_number` and `passport`
are the choices most likely to be disputed, and each one is explained in the
mapping file.

## Files

- `eval/runner/` scans a dataset or scores a predictions file, and holds the
  metric code, the scope filters and their tests.
- `eval/mapping/` holds the dataset label mappings and the Presidio entity map.
- `eval/scripts/download.py` downloads, samples and converts the datasets.
- `eval/scripts/presidio_eval.py` runs Presidio and scores its predictions.
- `eval/results/` holds the committed CSV output for both views and both
  Presidio thresholds.
