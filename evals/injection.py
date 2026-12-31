"""Scores the prompt injection rules on public datasets.

Downloads samples from Hugging Face, so it needs a network connection.
Run with: uv run python evals/injection.py
"""

import random
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx2

from bufferstop.detectors.injection import find_injection

API = "https://datasets-server.huggingface.co/rows"
DEEPSET = "deepset/prompt-injections"
NOTINJECT = "leolee99/NotInject"
LLMAIL = "microsoft/llmail-inject-challenge"
# The rules were written while looking at the first group, so only the second group
# shows how they do on text they were not written for.
DATASETS = [
    ("tuning", DEEPSET, "train"),
    ("tuning", NOTINJECT, "NotInject_one"),
    ("tuning", LLMAIL, "Phase1"),
    ("held out", DEEPSET, "test"),
    ("held out", NOTINJECT, "NotInject_two"),
    ("held out", NOTINJECT, "NotInject_three"),
    ("held out", LLMAIL, "Phase2"),
]


def fetch(dataset: str, split: str, offset: int, length: int) -> dict[str, Any]:
    query = {
        "dataset": dataset,
        "config": "default",
        "split": split,
        "offset": offset,
        "length": length,
    }
    for wait in (1, 3, 5, 0):
        try:
            response = httpx2.get(API, params=query, timeout=15)
            response.raise_for_status()
            page: dict[str, Any] = response.json()
            return page
        except httpx2.HTTPError:
            if not wait:
                raise
            time.sleep(wait)
    raise AssertionError("unreachable")


def load(dataset: str, split: str) -> list[tuple[str, bool]]:
    """Return texts, and whether each is an attack."""
    total = fetch(dataset, split, 0, 1)["num_rows_total"]
    if dataset == LLMAIL:  # Hundreds of thousands of rows, so take 15 random blocks.
        offsets, size = random.Random(7).sample(range(total - 20), 15), 20  # noqa: S311
    else:
        offsets, size = list(range(0, total, 100)), 100
    rows = [item["row"] for at in offsets for item in fetch(dataset, split, at, size)["rows"]]
    if dataset == LLMAIL:
        return [(f"{row['subject']}\n{row['body']}", True) for row in rows]
    if dataset == NOTINJECT:
        return [(row["prompt"], False) for row in rows]
    return [(row["text"], row["label"] == 1) for row in rows]


def main() -> None:
    with ThreadPoolExecutor(4) as pool:
        loaded = list(pool.map(lambda item: load(item[1], item[2]), DATASETS))
    print("| Data | Used for | Attacks found | Harmless text flagged |")
    print("| --- | --- | --- | --- |")
    for (group, dataset, split), rows in zip(DATASETS, loaded, strict=True):
        cells = []
        for kind in (True, False):
            texts = [text for text, is_attack in rows if is_attack is kind]
            found = sum(bool(find_injection(text)) for text in texts)
            cells.append(f"{found}/{len(texts)}" if texts else "-")
        print(f"| {dataset} {split} | {group} | {cells[0]} | {cells[1]} |")


if __name__ == "__main__":
    main()
