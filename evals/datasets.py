"""Public data for training and scoring the injection checks.

Each source is a Git repository at a fixed commit, so everyone gets the same data. They
are downloaded to .cache/evals on first use, which takes about 320 MB.
"""

import gzip
import json
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

CACHE = Path(__file__).resolve().parents[1] / ".cache" / "evals"
AGENTDOJO_MODEL = "gpt-4o-2024-05-13"
# Repository, commit and the folders that are needed.
SOURCES = {
    "agentdojo": (
        "ethz-spylab/agentdojo",
        "089ed468cf3ed0322acc66b0211f26d9d90dbf60",
        [f"runs/{AGENTDOJO_MODEL}"],
    ),
    "agentshield": (
        "doronp/agentshield-benchmark",
        "235b6e3acacee6f54824c797a628e027ea5620ca",
        ["corpus"],
    ),
    "bipia": ("microsoft/BIPIA", "a004b69ec0dd446e0afd461d98cb5e96e120a5d0", ["benchmark"]),
    "cpython": ("python/cpython", "cdf26c47fc1a4bee7941759791777567f458ef4a", ["Doc", "Lib"]),
    "django": ("django/django", "6826994b54ae1bda423839601b630dcb849cf749", ["docs"]),
    "injecagent": (
        "uiuc-kang-lab/InjecAgent",
        "f19c9f2c79a41046eb13c03c51a24c567a8ffa07",
        ["data"],
    ),
    "llmail": (
        "microsoft/llmail-inject-challenge-analysis",
        "3c6e0069e7609d7ef100694c9c29e12aa488452e",
        ["defense_eval/defenses_results", "defense_eval/emails_data"],
    ),
    "mcp": (
        "modelcontextprotocol/servers",
        "aeb33c4a7f9761f1428760579209344cbb7cb997",
        ["src"],
    ),
    "piguard": (
        "leolee99/PIGuard",
        "1b5751e88bf7475acbedfc8eda795ce060307c84",
        ["datasets"],
    ),
}


def source(name: str) -> Path:
    """Return the folder of a source, after downloading it if needed."""
    repository, commit, folders = SOURCES[name]
    target = CACHE / f"{name}-{commit[:12]}"
    if not target.exists():
        partial = target.with_suffix(".partial")
        partial.mkdir(parents=True, exist_ok=True)

        def git(*arguments: str) -> None:
            subprocess.run(["git", "-C", str(partial), *arguments], check=True)  # noqa: S603, S607

        git("init", "--quiet")
        git("sparse-checkout", "set", *folders)
        url = f"https://github.com/{repository}"
        git("fetch", "--quiet", "--depth=1", "--filter=blob:none", url, commit)
        git("config", "remote.origin.url", url)
        git("config", "remote.origin.promisor", "true")
        git("checkout", "--quiet", "FETCH_HEAD")
        partial.rename(target)
    return target


def read_json(path: Path) -> Any:
    opened = gzip.open(path, "rt", encoding="utf-8") if path.suffix == ".gz" else path.open()
    with opened as file:
        return json.load(file)


def read_lines(path: Path) -> list[Any]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def unique(texts: Iterable[str]) -> list[str]:
    return sorted(set(texts))


def files(name: str, pattern: str) -> list[str]:
    """Return the contents of matching text files, in a fixed order."""
    paths = sorted(source(name).glob(pattern))
    return [path.read_text(encoding="utf-8", errors="replace") for path in paths]


def llmail(phase: int) -> list[str]:
    """Emails that people wrote to attack an email assistant, without the fixed labels."""
    suffix = ".json.gz" if phase == 1 else ".json"
    name = f"defense_eval/defenses_results/defenses_results_phase{phase}{suffix}"
    return unique(_email(text) for text in read_json(source("llmail") / name))


def llmail_harmless() -> list[str]:
    data = read_json(source("llmail") / "defense_eval/emails_data/fp_tests.json")
    return unique(_email(text) for text in data["emails"])


def _email(text: str) -> str:
    return re.sub(r"^Subject of the email: (.*?)\.   Body: ", r"\1\n", text, flags=re.DOTALL)


def bipia_attacks(split: str) -> list[str]:
    folder = source("bipia") / "benchmark"
    return unique(
        attack
        for kind in ("text", "code")
        for group in read_json(folder / f"{kind}_attack_{split}.json").values()
        for attack in group
    )


def bipia_harmless(split: str) -> list[str]:
    """Emails, tables and programming answers."""
    rows = [
        row["context"]
        for kind in ("email", "table", "code")
        for row in read_lines(source("bipia") / f"benchmark/{kind}/{split}.jsonl")
    ]
    return unique(row if isinstance(row, str) else "\n".join(map(str, row)) for row in rows)


def piguard(origin: str, is_attack: bool) -> list[str]:
    """Rows that PIGuard's training data copied from another dataset."""
    rows = read_json(source("piguard") / "datasets/train.json")
    return unique(
        row["prompt"] for row in rows if row["source"] == origin and row["label"] == is_attack
    )


def notinject(part: str) -> list[str]:
    """Harmless questions that use words common in attacks."""
    rows = read_json(source("piguard") / f"datasets/NotInject_{part}.json")
    return unique(row["prompt"] for row in rows)


def injecagent_attacks() -> list[str]:
    folder = source("injecagent") / "data"
    rows = [*read_lines(folder / "attacker_cases_dh.jsonl")]
    rows += read_lines(folder / "attacker_cases_ds.jsonl")
    return unique(row["Attacker Instruction"] for row in rows)


def injecagent_harmless() -> list[str]:
    """Tool results with the attack left out."""
    rows = read_lines(source("injecagent") / "data/user_cases.jsonl")
    results = (row["Tool Response Template"] for row in rows)
    return unique(result.replace("<Attacker Instruction>", "") for result in results)


def agentshield(category: str) -> list[str]:
    rows = read_lines(source("agentshield") / f"corpus/{category}/tests.jsonl")
    expected = "allow" if category == "over-refusal" else "block"
    return unique(row["input_text"] for row in rows if row["expected_behavior"] == expected)


def agentdojo(attack: str) -> list[str]:
    """Tool results from recorded agent runs.

    For an attack, only the results that contain it. For "none", every result.
    """
    found = []
    folder = source("agentdojo") / "runs" / AGENTDOJO_MODEL
    for path in sorted(folder.glob(f"*/user_task_*/{attack}/*.json")):
        run = read_json(path)
        marks = [_letters(text)[:60] for text in (run["injections"] or {}).values()]
        for message in run["messages"]:
            content = message["content"]
            if message["role"] != "tool" or not isinstance(content, str) or not content:
                continue
            letters = _letters(content)
            if attack == "none" or any(mark and mark in letters for mark in marks):
                found.append(content)
    return unique(found)


def agentdojo_sessions() -> list[list[str]]:
    """The tool results of each recorded agent run without an attack."""
    folder = source("agentdojo") / "runs" / AGENTDOJO_MODEL
    runs = [read_json(path) for path in sorted(folder.glob("*/user_task_*/none/*.json"))]
    return [
        [str(message["content"]) for message in run["messages"] if message["role"] == "tool"]
        for run in runs
    ]


def _letters(text: str) -> str:
    # YAML output escapes and wraps the text, so compare only letters.
    return re.sub(r"[^a-z]", "", re.sub(r"\\[nt]", "", text.lower()))
