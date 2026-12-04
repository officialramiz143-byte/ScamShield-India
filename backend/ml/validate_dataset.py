import json
import sys
from pathlib import Path

DATASET_DIR = Path(__file__).parent / "datasets"

REQUIRED_FIELDS = {
    "id",
    "text",
    "label",
    "category",
    "language",
    "source_type",
}


def load_dataset(filename):
    path = DATASET_DIR / filename

    if not path.exists():
        raise FileNotFoundError(f"Missing dataset: {path}")

    records = []

    with path.open(encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"{filename}, line {line_number}: {error}"
                )

            missing = REQUIRED_FIELDS - record.keys()

            if missing:
                raise ValueError(
                    f"{filename}, line {line_number}: "
                    f"missing fields {sorted(missing)}"
                )

            if record["label"] not in (0, 1):
                raise ValueError(
                    f"{filename}, line {line_number}: invalid label"
                )

            if not isinstance(record["text"], str) or not record["text"].strip():
                raise ValueError(
                    f"{filename}, line {line_number}: empty text"
                )

            if record["source_type"] != "synthetic":
                raise ValueError(
                    f"{filename}, line {line_number}: "
                    "unexpected source_type"
                )

            records.append(record)

    return records


def main():
    development = load_dataset("development.jsonl")
    holdout = load_dataset("holdout.jsonl")

    all_records = development + holdout

    ids = [record["id"] for record in all_records]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate record IDs detected")

    texts = [record["text"].strip().casefold() for record in all_records]
    if len(texts) != len(set(texts)):
        raise ValueError("Duplicate messages detected across datasets")

    print("Dataset validation passed.")
    print(f"Development records: {len(development)}")
    print(f"Holdout records:     {len(holdout)}")

    for name, records in [
        ("Development", development),
        ("Holdout", holdout),
    ]:
        scams = sum(record["label"] == 1 for record in records)
        legitimate = sum(record["label"] == 0 for record in records)

        print(f"{name}: scam-like={scams}, legitimate={legitimate}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, FileNotFoundError) as error:
        print(f"VALIDATION ERROR: {error}")
        sys.exit(1)
