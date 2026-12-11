"""Load the base model + trained LoRA adapter and generate one agent step.

A quick smoke test that the fine-tuned model produces a valid tool call given a
recon prompt. Needs torch/transformers (run where you trained). To actually
drive a full scan with the local model, wire it into the agent as an HF backend
(see training/README.md, "Integration").

    python training/infer.py --adapter training/adapters/vulnhound-qwen1.5b
"""
import argparse
import json
import sys


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Smoke-test the fine-tuned agent model.")
    p.add_argument("--base-model", default="Qwen/Qwen2.5-1.5B-Instruct")
    p.add_argument("--adapter", required=True, help="Path to the trained LoRA adapter")
    p.add_argument("--max-new-tokens", type=int, default=256)
    args = p.parse_args(argv)

    try:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer
        from peft import PeftModel
    except ImportError as e:
        print("Missing deps ({0}); pip install -r training/requirements-train.txt".format(e))
        return 2

    tok = AutoTokenizer.from_pretrained(args.base_model)
    base = AutoModelForCausalLM.from_pretrained(
        args.base_model, torch_dtype=torch.bfloat16,
        device_map="auto" if torch.cuda.is_available() else None)
    model = PeftModel.from_pretrained(base, args.adapter)
    model.eval()

    tools = [{
        "type": "function",
        "function": {
            "name": "run_detector",
            "description": "Run a built-in vulnerability detector against one parameter.",
            "parameters": {
                "type": "object",
                "properties": {
                    "detector": {"type": "string",
                                 "enum": ["reflected_xss", "sqli", "open_redirect", "idor"]},
                    "path": {"type": "string"},
                    "param": {"type": "string"},
                },
                "required": ["detector", "path", "param"],
            },
        },
    }]
    messages = [
        {"role": "system", "content": "You are vulnhound, a web pentest agent. "
                                      "Test parameters with the matching detector."},
        {"role": "user", "content": "Target: http://127.0.0.1:8000\n\nDiscovered endpoints:\n"
                                    "  GET /product   params: id\n  GET /search   params: q\n\n"
                                    "Begin testing."},
    ]
    prompt = tok.apply_chat_template(messages, tools=tools,
                                     add_generation_prompt=True, tokenize=False)
    inputs = tok(prompt, return_tensors="pt").to(model.device)
    out = model.generate(**inputs, max_new_tokens=args.max_new_tokens, do_sample=False)
    text = tok.decode(out[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True)
    print("=== model output ===")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
