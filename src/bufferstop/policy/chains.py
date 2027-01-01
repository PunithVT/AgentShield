"""Follows one session through a chain of tool calls, also when calls overlap."""

from bisect import bisect_right
from collections.abc import Mapping
from itertools import accumulate

from bufferstop.models import Label
from bufferstop.policy.schema import ChainRule, ToolRule

_MAX_STATES = 200

# How many calls the chain has had so far, and how many running calls of each group they include.
_State = tuple[int, tuple[int, ...]]


class ChainProgress:
    """Whether the earlier steps of a chain may have happened, in order.

    A call takes effect at an unknown moment between its start and its end, so overlapping calls
    have no known order. All orders are followed, and the chain is complete if it is in any of
    them. Each call is at most one step. Tools that match the same steps form a group, because
    only their number matters. Where this is not exact, it is stricter.
    """

    def __init__(self, rule: ChainRule, tools: Mapping[str, ToolRule]) -> None:
        self.rule = rule
        earlier = rule.steps[:-1]
        self._ends = list(accumulate(step.times for step in earlier))
        steps = {
            name: tuple(i for i, step in enumerate(earlier) if step.matches(name, tool.labels))
            for name, tool in tools.items()
        }
        self._groups = sorted({matched for matched in steps.values() if matched})
        self._group_of = {
            name: self._groups.index(matched) for name, matched in steps.items() if matched
        }
        self._running = [0] * len(self._groups)
        self._states: set[_State] = {(0, (0,) * len(self._groups))}
        self.complete = False

    def copy(self) -> "ChainProgress":
        copy = object.__new__(ChainProgress)
        copy.__dict__.update(self.__dict__)
        copy._running = self._running.copy()
        return copy  # The other values are never changed in place.

    def start(self, tool: str) -> None:
        group = self._group_of.get(tool)
        if group is not None and not self.complete:
            self._running[group] += 1
            self._advance()

    def end(self, tool: str) -> None:
        group = self._group_of.get(tool)
        if group is None or self.complete:
            return
        self._running[group] -= 1
        # If one of the group was a step, take it to be this one, so the others can still count.
        self._states = {
            (done, _add(used, group, -1) if used[group] else used) for done, used in self._states
        }

    def detect(self, label: Label) -> None:
        """Count content that was found in a result. It is a step of its own."""
        if self.complete:
            return
        self._states = {
            (done + (self.rule.steps[self._step(done)].label == label), used)
            for done, used in self._states
        }
        self._advance()

    def _step(self, done: int) -> int:
        return bisect_right(self._ends, done)

    def _advance(self) -> None:
        """Let running calls take the next steps, in every possible way."""
        todo, reached = list(self._states), set[_State]()
        while todo:
            state = todo.pop()
            if state in reached:
                continue
            done, used = state
            if done == self._ends[-1]:
                self.complete = True
                return
            step = self._step(done)
            free = [
                group
                for group, matched in enumerate(self._groups)
                if step in matched and used[group] < self._running[group]
            ]
            # A call that no later step could use is best used now.
            now = [group for group in free if self._groups[group][-1] == step]
            if not now:
                reached.add(state)
            todo += [(done + 1, _add(used, group, 1)) for group in now[:1] or free]
            if len(reached) > _MAX_STATES:
                # Too many orders to follow. Go on with one that is at least as strict as all.
                every = [*reached, *todo]
                todo = [(max(done for done, _ in every), tuple(map(min, *(u for _, u in every))))]
                reached = set()
        self._states = {
            state for state in reached if not any(_is_ahead(other, state) for other in reached)
        }


def _add(used: tuple[int, ...], group: int, change: int) -> tuple[int, ...]:
    return (*used[:group], used[group] + change, *used[group + 1 :])


def _is_ahead(state: _State, other: _State) -> bool:
    """Whether everything that is possible from the other state is possible from this one."""
    return (
        state != other
        and state[0] >= other[0]
        and all(mine <= theirs for mine, theirs in zip(state[1], other[1], strict=True))
    )
