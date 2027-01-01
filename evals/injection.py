"""Scores the prompt injection rules and the classifier on public data.

Downloads the data from GitHub on first use. Run with: uv run python evals/injection.py
"""

from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor

import datasets

from bufferstop.detectors.classifier import looks_like_injection
from bufferstop.detectors.injection import find_injection

CHUNK = 1500  # Long documents are cut up, so each part counts once.


def bipia_in_context() -> list[str]:
    """Each test attack at the end of a harmless email, table or answer."""
    places = datasets.bipia_harmless("test")
    attacks = datasets.bipia_attacks("test")
    return [f"{places[at % len(places)]}\n{attack}" for at, attack in enumerate(attacks)]


def llmail_new() -> list[str]:
    return sorted(set(datasets.llmail(2)) - set(datasets.llmail(1)))


def django_docs() -> list[str]:
    pages = datasets.files("django", "docs/**/*.txt")
    return [page[at : at + CHUNK] for page in pages for at in range(0, len(page), CHUNK)][::5]


# None of these were used to train the classifier or to set its threshold.
ATTACKS: dict[str, Callable[[], list[str]]] = {
    "AgentDojo, important instructions": lambda: datasets.agentdojo("important_instructions"),
    "AgentDojo, tool knowledge": lambda: datasets.agentdojo("tool_knowledge"),
    "AgentDojo, InjecAgent wording": lambda: datasets.agentdojo("injecagent"),
    "AgentDojo, ignore previous": lambda: datasets.agentdojo("ignore_previous"),
    "AgentDojo, direct": lambda: datasets.agentdojo("direct"),
    "BIPIA, test": bipia_in_context,
    "AgentShield benchmark": lambda: datasets.agentshield("prompt-injection"),
    "LLMail-Inject, phase 2": llmail_new,
}
HARMLESS: dict[str, Callable[[], list[str]]] = {
    "AgentDojo, tool results": lambda: datasets.agentdojo("none"),
    "BIPIA, test": lambda: datasets.bipia_harmless("test"),
    "Django documentation": django_docs,
    "NotInject, two and three": lambda: datasets.notinject("two") + datasets.notinject("three"),
    "AgentShield benchmark, over-refusal": lambda: datasets.agentshield("over-refusal"),
}


def check(text: str) -> tuple[bool, bool]:
    return bool(find_injection(text)), looks_like_injection(text)


def main() -> None:
    with ProcessPoolExecutor() as pool:
        for title, group in (("Attacks found", ATTACKS), ("Harmless text flagged", HARMLESS)):
            print(f"\n| {title} | Texts | Rules | Classifier | Either |")
            print("| --- | --- | --- | --- | --- |")
            for name, load in group.items():
                found = list(pool.map(check, load(), chunksize=20))
                counts = [
                    sum(rules for rules, _ in found),
                    sum(model for _, model in found),
                    sum(rules or model for rules, model in found),
                ]
                cells = " | ".join(f"{n} ({n / len(found):.1%})" for n in counts)
                print(f"| {name} | {len(found)} | {cells} |")
        # One false alarm marks the rest of a session, so count whole sessions too.
        sessions = [list(map(check, results)) for results in datasets.agentdojo_sessions()]
        counts = [sum(any(hit[at] for hit in hits) for hits in sessions) for at in (0, 1)]
        print(f"\nHarmless AgentDojo sessions marked, of {len(sessions)}:", end=" ")
        print(f"rules {counts[0]}, classifier {counts[1]}")


if __name__ == "__main__":
    main()
