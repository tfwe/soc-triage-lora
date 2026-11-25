"""Train the bf16 LoRA adapter on Qwen3.5-4B for SOC triage decisions.

Runs on the WSL host's RTX 5070 Ti (16 GB) with the proven Unsloth stack
(unsloth 2026.10.x, torch cu130, trl SFTTrainer), the same recipe already
validated in the qwen3.5-9b-training project. bf16 LoRA (no 4-bit QLoRA),
rank 16, all attention + MLP projections, messages-format chat data.

    python train_lora.py --train data/train.jsonl --out outputs/lora-r16

Deterministic: fixed seed for shuffling; the data file is committed and its
sha256 printed with the final result.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys


RESPONSE_INSTRUCTION_PART = "<|im_start|>user\n"
RESPONSE_PART = "<|im_start|>assistant\n<think>\n\n</think>\n\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", default="data/train.jsonl")
    parser.add_argument("--out", default="outputs/lora-r16")
    parser.add_argument("--model", default="unsloth/Qwen3.5-4B")
    # Must equal eval_lora.py's max_seq_length: a shorter training window
    # silently truncates long records mid-assistant-target.
    parser.add_argument("--max-seq", type=int, default=4096)
    parser.add_argument("--r", type=int, default=16)
    parser.add_argument("--alpha", type=int, default=32)
    parser.add_argument("--epochs", type=float, default=3.0)
    parser.add_argument("--batch", type=int, default=2)
    parser.add_argument("--accum", type=int, default=4)
    parser.add_argument("--lr", type=float, default=2e-4)
    parser.add_argument("--seed", type=int, default=20261125)
    args = parser.parse_args(argv)

    from unsloth import FastLanguageModel
    from datasets import Dataset
    from trl import SFTTrainer, SFTConfig
    # unsloth.chat_templates (unsloth 2026.10.x). There is no unsloth.chat module.
    from unsloth.chat_templates import train_on_responses_only

    digest = hashlib.sha256(open(args.train, "rb").read()).hexdigest()
    records = [json.loads(line) for line in open(args.train) if line.strip()]
    print(f"[data] {len(records)} records, sha256 {digest[:16]}")
    decisions: dict[str, int] = {}
    for rec in records:
        decisions[rec["expected_decision"]] = decisions.get(rec["expected_decision"], 0) + 1
    print(f"[data] decisions: {decisions}")
    print(f"[data] max_seq {args.max_seq}, completion-only loss on assistant turn")

    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=args.model,
        max_seq_length=args.max_seq,
        load_in_4bit=False,
        load_in_16bit=True,
        full_finetuning=False,
    )
    model = FastLanguageModel.get_peft_model(
        model,
        r=args.r,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                        "gate_proj", "up_proj", "down_proj"],
        lora_alpha=args.alpha,
        lora_dropout=0,
        bias="none",
        use_gradient_checkpointing="unsloth",
        random_state=args.seed,
    )

    dataset = Dataset.from_list([{"messages": rec["messages"]} for rec in records])
    config = SFTConfig(
        output_dir=args.out,
        per_device_train_batch_size=args.batch,
        gradient_accumulation_steps=args.accum,
        num_train_epochs=args.epochs,
        learning_rate=args.lr,
        lr_scheduler_type="cosine",
        warmup_ratio=0.05,
        logging_steps=5,
        seed=args.seed,
        bf16=True,
        max_length=args.max_seq,
        packing=False,
        save_strategy="no",
        report_to=[],
    )
    trainer = SFTTrainer(model=model, tokenizer=tokenizer, train_dataset=dataset, args=config)
    # Completion-only loss: gradients flow only through the assistant JSON,
    # not the system prompt or the summary (which is input, not target).
    trainer = train_on_responses_only(
        trainer,
        instruction_part=RESPONSE_INSTRUCTION_PART,
        response_part=RESPONSE_PART,
    )
    trainer.train()

    os.makedirs(args.out, exist_ok=True)
    model.save_pretrained(args.out)
    tokenizer.save_pretrained(args.out)
    meta = {
        "train_file": args.train,
        "train_sha256": digest,
        "records": len(records),
        "decisions": decisions,
        "model": args.model,
        "lora_r": args.r,
        "lora_alpha": args.alpha,
        "epochs": args.epochs,
        "lr": args.lr,
        "seed": args.seed,
    }
    with open(os.path.join(args.out, "train_meta.json"), "w") as fh:
        json.dump(meta, fh, indent=2)
    print(f"[done] adapter in {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
