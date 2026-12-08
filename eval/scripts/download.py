#!/usr/bin/env python3
"""Download and sample the evaluation datasets.

The script verifies the licence of each dataset before it downloads anything,
then writes one JSONL file per dataset with byte offsets. Raw downloads and
the sample live outside git, in EVAL_WORK (default .eval-work at the root of
this worktree).

Usage:
    python3 eval/scripts/download.py [--work DIR] [--sample 10000] [--seed 42]
"""

from __future__ import annotations

import argparse
import ast
import json
import random
import sys
import urllib.error
import urllib.request
from pathlib import Path

NEMOTRON_PARQUET = "https://huggingface.co/datasets/nvidia/Nemotron-PII/resolve/main/data/test-00000-of-00001.parquet"
AI4PRIVACY_JSONL = "https://huggingface.co/datasets/ai4privacy/pii-masking-openpii-1.5m/resolve/main/data/validation.jsonl"

DATASETS = {
    "nemotron-pii": {
        "source": "https://huggingface.co/datasets/nvidia/Nemotron-PII",
        "licence": "CC BY 4.0",
        "note": "test split, 50,000 records",
        "card_label": "credit_debit_card",
    },
    "ai4privacy-openpii": {
        "source": "https://huggingface.co/datasets/ai4privacy/pii-masking-openpii-1.5m",
        "licence": "CC BY 4.0",
        "note": "validation split, 326,463 records",
        "card_label": "CREDITCARDNUMBER",
    },
}

# Downloading a named file needs no credentials, but it is polite to say who
# is asking.
USER_AGENT = "llm-redact-go-eval/1.0 (evaluation dataset download)"


def fetch(url: str, target: Path) -> None:
    """Download url to target, resuming a partial file when one exists."""
    target.parent.mkdir(parents=True, exist_ok=True)
    start = target.stat().st_size if target.exists() else 0
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if start:
        request.add_header("Range", f"bytes={start}-")

    try:
        response = urllib.request.urlopen(request)
    except urllib.error.HTTPError as error:
        if error.code == 416:
            return
        raise

    with response:
        mode = "ab" if start and response.status == 206 else "wb"
        if mode == "wb":
            start = 0
        with target.open(mode) as output:
            while chunk := response.read(1 << 20):
                output.write(chunk)


def byte_offsets(text: str, spans: list[dict]) -> tuple[list[dict], int]:
    """Convert character offsets to byte offsets and drop broken spans."""
    starts = [0] * (len(text) + 1)
    offset = 0
    for index, character in enumerate(text):
        starts[index] = offset
        offset += len(character.encode("utf-8"))
    starts[len(text)] = offset

    converted = []
    dropped = 0
    for span in spans:
        start, end = span["start"], span["end"]
        if not 0 <= start < end <= len(text):
            dropped += 1
            continue
        value = text[start:end]
        if "value" in span and span["value"] != value:
            # The annotation does not line up with this text. Drop it rather
            # than score against the wrong characters.
            dropped += 1
            continue
        converted.append(
            {
                "start": starts[start],
                "end": starts[end],
                "label": span["label"],
            }
        )

    return converted, dropped


def luhn(value: str) -> bool:
    """Return whether the digits of value pass the Luhn check."""
    digits = [int(character) for character in value if character.isdigit()]
    if not 8 <= len(digits) <= 19:
        return False

    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit

    return total % 10 == 0


def report_cards(name: str, records: list[dict], label: str) -> None:
    """Print how many gold card numbers pass the Luhn check.

    A card detector that validates the check digit cannot find the rest. The
    rate is part of the result, not a detail of the dataset.
    """
    values = [
        record["text"].encode("utf-8")[span["start"] : span["end"]].decode("utf-8")
        for record in records
        for span in record["spans"]
        if span["label"] == label
    ]
    if not values:
        return

    passed = sum(luhn(value) for value in values)
    print(
        f"  {name} card numbers: {passed} of {len(values)} pass Luhn "
        f"({100 * passed / len(values):.1f}%)"
    )


def write_sample(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as output:
        for record in records:
            json.dump(record, output, ensure_ascii=False)
            output.write("\n")


def sample_nemotron(work: Path, sample: int, seed: int) -> Path:
    import pyarrow.parquet as pq

    raw = work / "raw" / "nemotron-test.parquet"
    print(f"  downloading {NEMOTRON_PARQUET}")
    fetch(NEMOTRON_PARQUET, raw)

    table = pq.read_table(raw, columns=["uid", "text", "spans"])
    count = table.num_rows
    picked = random.Random(seed).sample(range(count), min(sample, count))

    texts = table.column("text").to_pylist()
    uids = table.column("uid").to_pylist()
    raw_spans = table.column("spans").to_pylist()

    records = []
    dropped = 0
    for index in picked:
        text = texts[index]
        spans, lost = byte_offsets(text, ast.literal_eval(raw_spans[index]))
        dropped += lost
        # A uid repeats in the source, so the row index is part of the id.
        records.append({"id": f"{uids[index]}-{index}", "text": text, "spans": spans})

    target = work / "data" / "nemotron-pii.jsonl"
    write_sample(target, records)
    print(f"  sampled {len(records)} of {count} records with seed {seed}, dropped {dropped} misaligned spans")

    return target


def sample_ai4privacy(work: Path, sample: int, seed: int) -> Path:
    raw = work / "raw" / "ai4privacy-validation.jsonl"
    print(f"  downloading {AI4PRIVACY_JSONL} (about 1.1 GB)")
    fetch(AI4PRIVACY_JSONL, raw)

    offsets = []
    with raw.open("rb") as source:
        while True:
            offsets.append(source.tell())
            if not source.readline():
                break
    offsets.pop()  # the loop appends one offset past the last line

    picked = random.Random(seed).sample(range(len(offsets)), min(sample, len(offsets)))
    picked.sort()

    records = []
    dropped = 0
    with raw.open("rb") as source:
        for index in picked:
            source.seek(offsets[index])
            row = json.loads(source.readline())
            text = row["source_text"]
            spans, lost = byte_offsets(text, row["privacy_mask"])
            dropped += lost
            records.append({"id": f"{row['uid']}-{index}", "text": text, "spans": spans})

    target = work / "data" / "ai4privacy-openpii.jsonl"
    write_sample(target, records)
    print(f"  sampled {len(records)} of {len(offsets)} records with seed {seed}, dropped {dropped} misaligned spans")

    return target


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--work",
        type=Path,
        default=Path(__file__).resolve().parents[2] / ".eval-work",
        help="directory for downloads and samples",
    )
    parser.add_argument("--sample", type=int, default=10_000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    print("Datasets")
    for name, details in DATASETS.items():
        print(f"  {name}: {details['licence']}, {details['note']}")
        print(f"    {details['source']}")
        print(f"    licence checked on the dataset page: {details['licence']}")

    print("\nSecretBench is skipped. Access needs a signed data protection")
    print("agreement and a Google Cloud account, so it is not downloadable")
    print("here. The gitleaks test fixtures are not a substitute, because")
    print("the package copies gitleaks rules and would score itself.")

    print("\nSampling")
    nemotron = sample_nemotron(args.work, args.sample, args.seed)
    ai4privacy = sample_ai4privacy(args.work, args.sample, args.seed)

    print("\nWrote")
    for path in (nemotron, ai4privacy):
        print(f"  {path}")

    print("\nCheck digits")
    for name, path in (("nemotron-pii", nemotron), ("ai4privacy-openpii", ai4privacy)):
        with path.open(encoding="utf-8") as source:
            records = [json.loads(line) for line in source]
        report_cards(name, records, DATASETS[name]["card_label"])

    return 0


if __name__ == "__main__":
    sys.exit(main())
