"""LoRA supervised fine-tuning of a small open model on vulnhound trajectories.

This needs a CUDA GPU (Colab T4 is enough for a 1.5B base). It does NOT run on
a CPU-only / Apple-Silicon machine in any reasonable time -- generate the data
locally with `python -m training.generate`, then run this on Colab or a GPU box.

    pip install -r training/requirements-train.txt
    python training/finetune.py \
        --data training/data/trajectories.jsonl \
        --base-model Qwen/Qwen2.5-1.5B-Instruct \
        --out training/adapters/vulnhound-qwen1.5b

The result is a LoRA adapter you load on top of the base model (see infer.py),
then benchmark against the API agent with `python -m benchmark --mode agent`
once it's wired into the agent as an HF backend.
"""
import argparse
import json
import os
import sys


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="LoRA SFT for the vulnhound agent.")
    p.add_argument("--data", default="training/data/trajectories.train.jsonl")
    p.add_argument("--eval-data", default="training/data/trajectories.val.jsonl",
                   help="Validation split for eval loss; skipped if the file is absent.")
    p.add_argument("--base-model", default="Qwen/Qwen2.5-1.5B-Instruct")
    p.add_argument("--out", default="training/adapters/vulnhound-qwen1.5b")
    p.add_argument("--epochs", type=float, default=3.0)
    p.add_argument("--lr", type=float, default=2e-4)
    p.add_argument("--batch-size", type=int, default=1)
    p.add_argument("--grad-accum", type=int, default=8)
    p.add_argument("--max-seq-len", type=int, default=4096)
    p.add_argument("--lora-r", type=int, default=16)
    p.add_argument("--lora-alpha", type=int, default=32)
    p.add_argument("--load-4bit", action="store_true",
                   help="4-bit base (bitsandbytes); recommended for 7B+ bases.")
    args = p.parse_args(argv)

    try:
        import torch
        from datasets import load_dataset
        from transformers import AutoModelForCausalLM, AutoTokenizer
        from peft import LoraConfig
        from trl import SFTConfig, SFTTrainer
    except ImportError as e:
        print("Missing training deps ({0}).".format(e))
        print("Install them first:  pip install -r training/requirements-train.txt")
        print("And run this on a CUDA GPU (e.g. Colab) -- not CPU/Apple Silicon.")
        return 2

    if not torch.cuda.is_available():
        print("WARNING: no CUDA GPU detected. Fine-tuning will be unusably slow here.")
        print("Run this on Colab or a GPU box; generate data locally instead.")

    # Pick precision at runtime: bf16 only where supported (e.g. A100), else
    # fp16 on CUDA (e.g. the free Colab T4, which has no bf16), float32 on CPU.
    cuda = torch.cuda.is_available()
    use_bf16 = cuda and torch.cuda.is_bf16_supported()
    use_fp16 = cuda and not use_bf16
    compute_dtype = (torch.bfloat16 if use_bf16
                     else torch.float16 if use_fp16 else torch.float32)
    print("precision: {0}".format(
        "bf16" if use_bf16 else "fp16" if use_fp16 else "float32"))

    tokenizer = AutoTokenizer.from_pretrained(args.base_model)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    dataset = load_dataset("json", data_files=args.data, split="train")

    def render(example):
        # Render the full tool-use conversation with the model's chat template.
        # Tools are passed so the template emits the tool schema the agent uses.
        text = tokenizer.apply_chat_template(
            example["messages"],
            tools=example.get("tools"),
            tokenize=False,
        )
        return {"text": text}

    dataset = dataset.map(render, remove_columns=dataset.column_names)

    eval_dataset = None
    if args.eval_data and os.path.exists(args.eval_data):
        eval_dataset = load_dataset("json", data_files=args.eval_data, split="train")
        eval_dataset = eval_dataset.map(render, remove_columns=eval_dataset.column_names)
        print("Loaded {0} validation example(s) from {1}".format(
            len(eval_dataset), args.eval_data))

    model_kwargs = {"torch_dtype": compute_dtype}
    if args.load_4bit:
        from transformers import BitsAndBytesConfig
        model_kwargs["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=compute_dtype)
    model = AutoModelForCausalLM.from_pretrained(args.base_model, **model_kwargs)

    peft_config = LoraConfig(
        r=args.lora_r, lora_alpha=args.lora_alpha, lora_dropout=0.05,
        bias="none", task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                        "gate_proj", "up_proj", "down_proj"],
    )

    sft_config = SFTConfig(
        output_dir=args.out,
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.batch_size,
        gradient_accumulation_steps=args.grad_accum,
        learning_rate=args.lr,
        max_seq_length=args.max_seq_len,
        logging_steps=5,
        save_strategy="epoch",
        eval_strategy="epoch" if eval_dataset is not None else "no",
        bf16=use_bf16,
        fp16=use_fp16,
        dataset_text_field="text",
        packing=False,
        report_to="none",
    )

    trainer = SFTTrainer(
        model=model,
        args=sft_config,
        train_dataset=dataset,
        eval_dataset=eval_dataset,
        peft_config=peft_config,
        processing_class=tokenizer,
    )
    trainer.train()
    trainer.save_model(args.out)
    tokenizer.save_pretrained(args.out)

    # Persist the train/validation loss history for the notebook / write-up.
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "log_history.json"), "w") as f:
        json.dump(trainer.state.log_history, f, indent=2)
    print("Saved LoRA adapter + log_history.json to {0}".format(args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
