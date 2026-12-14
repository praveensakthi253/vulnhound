"""LLM backends for the agent.

The agent loop is backend-agnostic: it keeps the conversation in one internal
format (OpenAI/HF-style messages: system / user / assistant(+tool_calls) / tool)
and a backend turns the latest state into the next AssistantStep.

Two backends:
  * AnthropicBackend -- calls Claude via the API (needs ANTHROPIC_API_KEY).
  * HFBackend        -- runs a local open-weights model (base + optional LoRA
                        adapter) via transformers (needs torch/transformers/peft;
                        intended for a GPU box / Colab).

The message/tool-call translation and tool-call parsing are module-level pure
functions so they can be tested without either SDK installed.
"""
import json
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: Dict


@dataclass
class AssistantStep:
    text: str = ""
    tool_calls: List[ToolCall] = field(default_factory=list)


class BackendUnavailable(Exception):
    """Raised when a backend's dependencies or credentials are missing."""


# --------------------------------------------------------------------------- #
# Pure helpers (no SDKs required) -- unit-testable.
# --------------------------------------------------------------------------- #

def to_anthropic_messages(messages: List[dict]) -> Tuple[Optional[str], List[dict]]:
    """Translate internal OpenAI-style messages to (system, anthropic_messages).

    Consecutive `tool` messages are grouped into a single user turn of
    tool_result blocks, as the Anthropic API requires.
    """
    system = None
    out = []  # type: List[dict]
    pending = []  # type: List[dict]

    def flush():
        if pending:
            out.append({"role": "user", "content": list(pending)})
            pending.clear()

    for m in messages:
        role = m["role"]
        if role == "system":
            system = m.get("content", "")
        elif role == "user":
            flush()
            out.append({"role": "user", "content": m.get("content", "")})
        elif role == "assistant":
            flush()
            content = []
            if m.get("content"):
                content.append({"type": "text", "text": m["content"]})
            for tc in m.get("tool_calls", []):
                fn = tc["function"]
                args = fn["arguments"]
                content.append({
                    "type": "tool_use",
                    "id": tc["id"],
                    "name": fn["name"],
                    "input": json.loads(args) if isinstance(args, str) else args,
                })
            out.append({"role": "assistant", "content": content or m.get("content", "")})
        elif role == "tool":
            pending.append({
                "type": "tool_result",
                "tool_use_id": m["tool_call_id"],
                "content": m.get("content", ""),
            })
    flush()
    return system, out


_TOOL_CALL_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.S)


def parse_tool_calls_from_text(text: str) -> Tuple[str, List[Tuple[str, dict]]]:
    """Parse Qwen/Hermes-style <tool_call>{...}</tool_call> blocks from model text.

    Returns (clean_text, [(name, arguments_dict), ...]).
    """
    calls = []  # type: List[Tuple[str, dict]]
    for m in _TOOL_CALL_RE.finditer(text or ""):
        try:
            obj = json.loads(m.group(1))
        except (ValueError, TypeError):
            continue
        name = obj.get("name")
        args = obj.get("arguments", obj.get("parameters", {}))
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                args = {}
        if name:
            calls.append((name, args if isinstance(args, dict) else {}))
    clean = _TOOL_CALL_RE.sub("", text or "").strip()
    return clean, calls


# --------------------------------------------------------------------------- #
# Backends
# --------------------------------------------------------------------------- #

class AnthropicBackend:
    def __init__(self, model: str, max_tokens: int = 1500) -> None:
        try:
            import anthropic
        except ImportError:
            raise BackendUnavailable("anthropic SDK not installed")
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise BackendUnavailable("ANTHROPIC_API_KEY is not set")
        self._client = anthropic.Anthropic()
        self.model = model
        self.max_tokens = max_tokens

    def step(self, messages: List[dict], tools: List[dict]) -> AssistantStep:
        from .tools import to_anthropic_tools
        system, amsgs = to_anthropic_messages(messages)
        resp = self._client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=system or "",
            tools=to_anthropic_tools(tools),
            messages=amsgs,
        )
        text = ""
        tcs = []  # type: List[ToolCall]
        for b in resp.content:
            if b.type == "text":
                text += b.text
            elif b.type == "tool_use":
                tcs.append(ToolCall(id=b.id, name=b.name, arguments=b.input or {}))
        return AssistantStep(text=text, tool_calls=tcs)


class HFBackend:
    """Local open-weights backend: base model + optional LoRA adapter."""

    def __init__(self, base_model: str, adapter: Optional[str] = None,
                 max_new_tokens: int = 512) -> None:
        try:
            import torch
            from transformers import AutoModelForCausalLM, AutoTokenizer
        except ImportError as e:
            raise BackendUnavailable(
                "transformers/torch not installed ({0}); "
                "pip install -r training/requirements-train.txt".format(e))
        self._torch = torch
        # bf16 only where supported (e.g. A100); fp16 on CUDA without bf16
        # (e.g. the free Colab T4); float32 on CPU.
        cuda = torch.cuda.is_available()
        if cuda and torch.cuda.is_bf16_supported():
            dtype = torch.bfloat16
        elif cuda:
            dtype = torch.float16
        else:
            dtype = torch.float32
        self.tok = AutoTokenizer.from_pretrained(base_model)
        self.model = AutoModelForCausalLM.from_pretrained(
            base_model,
            torch_dtype=dtype,
            device_map="auto" if cuda else None,
        )
        if adapter:
            try:
                from peft import PeftModel
            except ImportError as e:
                raise BackendUnavailable("peft not installed ({0})".format(e))
            self.model = PeftModel.from_pretrained(self.model, adapter)
        self.model.eval()
        self.max_new_tokens = max_new_tokens
        self._counter = 0

    def step(self, messages: List[dict], tools: List[dict]) -> AssistantStep:
        prompt = self.tok.apply_chat_template(
            messages, tools=tools, add_generation_prompt=True, tokenize=False)
        inputs = self.tok(prompt, return_tensors="pt").to(self.model.device)
        with self._torch.no_grad():
            out = self.model.generate(
                **inputs, max_new_tokens=self.max_new_tokens, do_sample=False)
        text = self.tok.decode(
            out[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True)
        clean, parsed = parse_tool_calls_from_text(text)
        tcs = []
        for name, args in parsed:
            self._counter += 1
            tcs.append(ToolCall(id="call_{0:04d}".format(self._counter),
                                name=name, arguments=args))
        return AssistantStep(text=clean, tool_calls=tcs)


def get_backend(name: str, model: Optional[str] = None,
                base_model: Optional[str] = None, adapter: Optional[str] = None,
                max_new_tokens: int = 512):
    name = (name or "anthropic").lower()
    if name == "anthropic":
        from .agent import DEFAULT_MODEL
        return AnthropicBackend(model=model or DEFAULT_MODEL)
    if name in ("hf", "local", "transformers"):
        if not base_model:
            raise BackendUnavailable("hf backend needs --base-model")
        return HFBackend(base_model=base_model, adapter=adapter,
                         max_new_tokens=max_new_tokens)
    raise BackendUnavailable("unknown backend {0!r}".format(name))
