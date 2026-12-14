"""A scripted backend for CPU testing -- no model weights required.

It emits tool calls from the expert policy, one per step, then finish. This lets
us exercise the agent-only loop and the decision-level eval end to end without a
GPU, so we know the Colab notebook's code paths work before running them there.

inject_bad=True prepends one call to a non-existent tool, so tests can confirm
the valid-tool-call-rate metric actually drops below 100%.
"""
from vulnhound.backends import AssistantStep, ToolCall
from training.policy import plan_actions


class ScriptedBackend:
    def __init__(self, endpoints, inject_bad: bool = False) -> None:
        self._actions = plan_actions(endpoints)  # deterministic expert policy
        self._i = 0
        self._counter = 0
        self._finished = False
        self._inject_bad = inject_bad
        self._bad_emitted = False

    def _next_id(self) -> str:
        self._counter += 1
        return "call_{0:04d}".format(self._counter)

    def step(self, messages, tools) -> AssistantStep:
        if self._inject_bad and not self._bad_emitted:
            self._bad_emitted = True
            return AssistantStep(
                text="warming up",
                tool_calls=[ToolCall(self._next_id(), "scan_all", {})],  # unknown tool
            )
        if self._i < len(self._actions):
            act = self._actions[self._i]
            self._i += 1
            return AssistantStep(
                text="",
                tool_calls=[ToolCall(self._next_id(), "run_detector", dict(act))],
            )
        self._finished = True
        return AssistantStep(
            text="done",
            tool_calls=[ToolCall(self._next_id(), "finish", {"summary": "scripted run complete"})],
        )
