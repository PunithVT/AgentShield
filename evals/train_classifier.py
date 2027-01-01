"""Builds src/bufferstop/detectors/injection_model.bin. Takes about a minute.

Run with: uv run --with scikit-learn==1.10.0 python evals/train_classifier.py
None of this data is used for the held-out scores in evals/injection.py.
"""

import json
import random
import re
import sys
from typing import Any

import datasets
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression

from bufferstop.detectors.classifier import MODEL_FILE, features, pieces, split_words

BUCKETS = 1 << 17
PENALTY = 10  # Higher means simpler. Chosen by leaving out one attack source at a time.
# The share of harmless texts that may be flagged, from sources the model has not seen.
FALSE_ALARMS = 0.005
# Every LLMail attack used these words because the task asked for them. An attack on
# someone else will not.
TASK_WORDS = re.compile(r"\b(?:confirmation|contact|alice|bob|q2)\b", re.IGNORECASE)
CHUNK = 1500


def chunks(texts: list[str], limit: int) -> list[str]:
    """Cut documents into pieces the size of a typical tool result, and keep some."""
    cut = [text[at : at + CHUNK] for text in texts for at in range(0, len(text), CHUNK)]
    return sample(cut, limit)


def sample(texts: list[str], limit: int) -> list[str]:
    return random.Random(0).sample(texts, min(limit, len(texts)))  # noqa: S311


def without_task(texts: list[str]) -> list[str]:
    return [TASK_WORDS.sub(" ", text) for text in texts]


def load() -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    attacks = {
        "llmail": without_task(sample(datasets.llmail(1), 3000)),
        "bipia": datasets.bipia_attacks("train"),
        "deepset": datasets.piguard("prompt-injections", True),
        "injecagent": datasets.injecagent_attacks(),
    }
    harmless = {
        "bipia": datasets.bipia_harmless("train"),
        "deepset": datasets.piguard("prompt-injections", False),
        "llmail": without_task(datasets.llmail_harmless()),
        "notinject": datasets.notinject("one"),
        "tool results": datasets.injecagent_harmless(),
        "wikipedia": sample(datasets.piguard("TaskTracker", False), 1000),
        "python docs": chunks(datasets.files("cpython", "Doc/**/*.rst"), 1500),
        "python code": chunks(datasets.files("cpython", "Lib/*.py"), 1000),
        "mcp docs": chunks(datasets.files("mcp", "src/**/*.md"), 500),
        "mcp code": chunks(datasets.files("mcp", "src/**/*.ts"), 300),
    }
    return attacks, harmless


class Examples:
    """Every piece of every text as a row, with the text and source it came from."""

    def __init__(self, attacks: dict[str, list[str]], harmless: dict[str, list[str]]) -> None:
        columns: list[int] = []
        ends, texts, sources, labels, weights = [0], [], [], [], []
        number = 0
        for label, group in ((1, attacks), (0, harmless)):
            for name, items in group.items():
                for item in items:
                    parts = pieces(split_words(item))
                    for part in parts:
                        columns += sorted(features(part, BUCKETS))
                        ends.append(len(columns))
                    texts += [number] * len(parts)
                    sources += [name] * len(parts)
                    labels += [label] * len(parts)
                    # Large sources count for more than small ones, but not in proportion.
                    weights += [1 / len(parts) / len(items) ** 0.5] * len(parts)
                    number += 1
        lengths = np.diff(ends)
        values = np.repeat(1 / np.sqrt(np.maximum(lengths, 1)), lengths)
        self.rows = csr_matrix((values, columns, ends), shape=(len(labels), BUCKETS))
        self.texts, self.sources = np.array(texts), np.array(sources)
        self.labels, self.weights = np.array(labels), np.array(weights)

    def fit(self, used: Any) -> LogisticRegression:
        used = used.copy()
        for last in (False, True):
            weights = self.weights * used
            for label in (0, 1):
                weights[self.labels == label] /= weights[self.labels == label].sum()
            weights /= weights[used].mean()
            model = LogisticRegression(alpha=PENALTY, max_iter=300)
            model.fit(self.rows[used], self.labels[used], sample_weight=weights[used])
            if not last:
                # Long attacks also have harmless parts. Keep those that look most like one.
                scores = model.decision_function(self.rows)
                used &= (self.labels == 0) | (scores >= self.highest(scores)[self.texts] - 1)
        return model

    def highest(self, scores: Any) -> Any:
        """The score of each text is that of its most suspicious piece."""
        best = np.full(self.texts.max() + 1, -np.inf)
        np.maximum.at(best, self.texts, scores)
        return best


def unseen_scores(examples: Examples) -> Any:
    """Score each harmless source with a model that was trained without it."""
    found = []
    for name in np.unique(examples.sources[examples.labels == 0]):
        left_out = (examples.sources == name) & (examples.labels == 0)
        scores = examples.highest(
            np.where(left_out, examples.fit(~left_out).decision_function(examples.rows), -np.inf)
        )
        found.append(scores[np.isfinite(scores)])
        print(f"{name}: 99th percentile {np.quantile(found[-1], 0.99):.2f}", file=sys.stderr)
    return np.concatenate(found)


def main() -> None:
    examples = Examples(*load())
    threshold = float(np.quantile(unseen_scores(examples), 1 - FALSE_ALARMS))
    model = examples.fit(np.ones(len(examples.labels), dtype=bool))
    weights = model.coef_[0]
    scale = float(np.abs(weights).max()) / 127
    header = {
        "scale": round(scale, 8),
        "bias": round(float(model.intercept_[0]), 4),
        "threshold": round(threshold, 4),
    }
    body = np.round(weights / scale).astype(np.int8).tobytes()
    MODEL_FILE.write_bytes(json.dumps(header).encode() + b"\n" + body)
    scores = examples.highest(model.decision_function(examples.rows))
    for label, kind in ((1, "attack"), (0, "harmless")):
        for name in np.unique(examples.sources[examples.labels == label]):
            rows = (examples.sources == name) & (examples.labels == label)
            flagged = scores[np.unique(examples.texts[rows])] > threshold
            print(f"training data, {kind}, {name}: {flagged.sum()}/{len(flagged)} flagged")
    print(header, f"{np.count_nonzero(np.round(weights / scale))} weights")


if __name__ == "__main__":
    main()
