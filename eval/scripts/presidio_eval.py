#!/usr/bin/env python3
"""Score Microsoft Presidio on the same samples as the Go package.

The script runs Presidio with its default recognisers and the English spaCy
model, maps its entity types to the package kinds, and writes predictions as
JSONL. The Go runner then scores those predictions, so both tools are measured
by one implementation of the metric.

Usage:
    python3 eval/scripts/presidio_eval.py --dataset nemotron-pii
    python3 eval/scripts/presidio_eval.py --dataset all
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

# The extra labels score entities that the package does not claim, so the
# report can show Presidio's numbers for names and addresses honestly. They
# are never part of the overall row.
DATASETS = {
    "nemotron-pii": {
        "gold": "data/nemotron-pii.jsonl",
        "mapping": "eval/mapping/nemotron-pii.json",
        "extra": {
            "person": ["first_name", "last_name"],
            "location": ["street_address", "city", "county"],
        },
    },
    "ai4privacy-openpii": {
        "gold": "data/ai4privacy-openpii.jsonl",
        "mapping": "eval/mapping/ai4privacy-openpii.json",
        "extra": {
            "person": ["GIVENNAME", "SURNAME"],
            "location": ["STREET", "CITY", "BUILDINGNUM"],
        },
    },
}

# The model is loaded in every worker process, so a large worker count costs
# a lot of memory for a model that spends most of its time on one core.
MAX_WORKERS = 4

analyzer = None
reverse = {}
extra_types = {}
threshold = 0.0


def engine_for(model: str):
    """Return an English analyzer, with the model named by the caller."""
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": model}],
        }
    )

    return AnalyzerEngine(
        nlp_engine=provider.create_engine(),
        supported_languages=["en"],
    )


def start_worker(
    model: str,
    entity_map: dict[str, str],
    extra: dict[str, str],
    minimum: float,
) -> None:
    """Create one analyzer in a worker process."""
    global analyzer, reverse, extra_types, threshold
    analyzer = engine_for(model)
    reverse = entity_map
    extra_types = extra
    threshold = minimum


def byte_index(text: str) -> list[int]:
    """Return the byte offset of every character boundary in text."""
    offsets = [0] * (len(text) + 1)
    total = 0
    for index, character in enumerate(text):
        offsets[index] = total
        total += len(character.encode("utf-8"))
    offsets[len(text)] = total

    return offsets


def analyse(record: dict) -> dict:
    """Analyse one record and return its predicted spans."""
    text = record["text"]
    offsets = byte_index(text)
    spans = []

    for result in analyzer.analyze(text=text, language="en"):
        if result.score < threshold:
            continue

        if result.start < 0 or result.end > len(text) or result.start >= result.end:
            continue

        label = reverse.get(result.entity_type) or extra_types.get(result.entity_type)
        if label is None:
            continue

        spans.append(
            {
                "start": offsets[result.start],
                "end": offsets[result.end],
                "label": label,
                "score": round(result.score, 4),
            }
        )

    spans.sort(key=lambda span: (span["start"], span["end"]))
    return {"id": record["id"], "spans": spans}


def read_gold(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as source:
        return [json.loads(line) for line in source]


def choose_model(requested: str) -> str:
    """Return the requested model, or the small one when it is absent."""
    import spacy.util

    if spacy.util.is_package(requested):
        return requested

    fallback = "en_core_web_sm"
    if requested == fallback:
        raise SystemExit(
            f"spaCy model {requested} is not installed. Run "
            '"python -m spacy download en_core_web_sm".'
        )

    if not spacy.util.is_package(fallback):
        raise SystemExit(
            f"spaCy model {requested} is not installed and {fallback} is not "
            "available either. Run \"python -m spacy download en_core_web_lg\"."
        )

    print(
        f"warning: {requested} is not installed, using {fallback}. "
        "The numbers are not comparable with a large-model run.",
        file=sys.stderr,
    )

    return fallback


def suffix(threshold_value: float) -> str:
    """Return the file suffix for a threshold, empty at zero."""
    if threshold_value == 0:
        return ""

    return f"-t{round(threshold_value * 100)}"


def write_predictions(
    path: Path,
    records: list[dict],
    model: str,
    workers: int,
    minimum: float,
) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    written = 0

    with path.open("w", encoding="utf-8") as output:
        with ProcessPoolExecutor(
            max_workers=workers,
            initializer=start_worker,
            initargs=(model, reverse, extra_types, minimum),
        ) as pool:
            for result in pool.map(analyse, records, chunksize=20):
                json.dump(result, output, ensure_ascii=False)
                output.write("\n")
                written += 1

                if written % 1000 == 0:
                    elapsed = time.monotonic() - started
                    print(
                        f"  {written}/{len(records)} records, "
                        f"{written / elapsed:.1f} records/s",
                        file=sys.stderr,
                    )

    return written


def load_entity_map(mapping_path: Path) -> tuple[dict[str, str], dict[str, str]]:
    mapping = json.loads(mapping_path.read_text(encoding="utf-8"))

    reverse = {}
    for kind, entity_types in mapping["entities"].items():
        for entity_type in entity_types:
            reverse[entity_type] = kind

    extra = {}
    for label, entity_types in mapping.get("extra", {}).items():
        for entity_type in entity_types:
            extra[entity_type] = label

    return reverse, extra


def score(
    dataset: str,
    details: dict,
    work: Path,
    repo: Path,
    workers: int,
    model: str,
    minimum: float,
) -> None:
    gold = work / details["gold"]
    if not gold.exists():
        raise SystemExit(f"{gold} is missing. Run eval/scripts/download.py first.")

    records = read_gold(gold)
    name = suffix(minimum)
    predictions = work / "predictions" / f"{dataset}-presidio{name}.jsonl"

    print(
        f"{dataset}: {len(records)} records, model {model}, threshold {minimum}",
        file=sys.stderr,
    )
    written = write_predictions(predictions, records, model, workers, minimum)

    results = repo / "eval" / "results"
    results.mkdir(parents=True, exist_ok=True)
    csv_path = results / f"{dataset}-presidio{name}.csv"

    command = [
        "go",
        "run",
        "./eval/runner",
        "-gold",
        str(gold),
        "-mapping",
        str(repo / details["mapping"]),
        "-predictions",
        str(predictions),
        "-tool",
        "presidio",
        "-out",
        str(csv_path),
    ]

    for kind, labels in details["extra"].items():
        command += ["-extra", f"{kind}={','.join(labels)}"]

    print(f"scoring {written} predictions with the Go runner", file=sys.stderr)
    subprocess.run(command, cwd=repo, check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset",
        choices=[*DATASETS, "all"],
        default="all",
        help="dataset to score",
    )
    parser.add_argument(
        "--work",
        type=Path,
        default=Path(__file__).resolve().parents[2] / ".eval-work",
        help="directory that holds the samples and predictions",
    )
    parser.add_argument(
        "--model",
        default="en_core_web_lg",
        help="spaCy model name",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=min(MAX_WORKERS, os.cpu_count() or 1),
        help="Presidio processes",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.0,
        help="minimum Presidio score, zero keeps every detection",
    )
    args = parser.parse_args()

    repo = Path(__file__).resolve().parents[2]
    model = choose_model(args.model)
    names = list(DATASETS) if args.dataset == "all" else [args.dataset]

    reverse, extra_types = load_entity_map(repo / "eval" / "mapping" / "presidio.json")
    globals()["reverse"] = reverse
    globals()["extra_types"] = extra_types

    for name in names:
        score(name, DATASETS[name], args.work, repo, args.workers, model, args.threshold)

    return 0


if __name__ == "__main__":
    sys.exit(main())
