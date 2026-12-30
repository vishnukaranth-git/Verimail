import csv
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class DatasetRecord:
    text: str
    label: int
    category: str | None = None
    source: str | None = None
    language: str | None = None


@dataclass(frozen=True)
class DatasetLoadResult:
    records: tuple[DatasetRecord, ...]
    skipped_rows: int
    issues: tuple[str, ...]


def load_dataset(path: str | Path) -> DatasetLoadResult:
    """Load supported CSV columns; skip invalid records without exposing their contents."""
    csv_path = Path(path)
    records: list[DatasetRecord] = []
    issues: list[str] = []
    skipped = 0
    with csv_path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        if not reader.fieldnames or not {"text", "label"}.issubset({name.strip() for name in reader.fieldnames if name}):
            raise ValueError("CSV must include text and label columns")
        reader.fieldnames = [name.strip() if name else "" for name in reader.fieldnames]
        for line_number, row in enumerate(reader, start=2):
            text = (row.get("text") or "").strip()
            raw_label = (row.get("label") or "").strip()
            if not text:
                skipped += 1
                issues.append(f"row {line_number}: missing text")
                continue
            if raw_label not in {"0", "1"}:
                skipped += 1
                issues.append(f"row {line_number}: label must be 0 or 1")
                continue
            records.append(DatasetRecord(
                text=text,
                label=int(raw_label),
                category=_optional(row.get("category")),
                source=_optional(row.get("source")),
                language=_optional(row.get("language")),
            ))
    return DatasetLoadResult(tuple(records), skipped, tuple(issues))


def _optional(value: str | None) -> str | None:
    return value.strip() or None if value else None
