"""Fixed prompt builders shared by dataset build, training and eval (DESIGN §5).

SYSTEM_PROMPT is the only system prompt in the repository: build_dataset.py
(and through it gen_scenarios.py) imports it from here, and train_lora.py /
eval_lora.py consume the messages it produced.
"""
from __future__ import annotations

import json

SYSTEM_PROMPT = (
    "You are a SOC triage model. You receive one normalized alert summary "
    "for a single asset. Decide exactly one action:\n"
    "- BLOCK_IP: a hostile external address; block it at the perimeter.\n"
    "- ISOLATE_HOST: an internal host is compromised; contain it.\n"
    "- IGNORE: benign or unproven; take no action.\n"
    "Reply with exactly one JSON object and nothing else:\n"
    '{"decision": "...", "confidence": 0.0-1.0, "rationale": "...", '
    '"evidence": [{"type": "alert|endpoint_event|flow|firewall", "quote": "<verbatim text from the summary>"}]}'
)

# Evidence type enum (DESIGN §3). Every expected_evidence type must map into it.
EVIDENCE_TYPES = ("alert", "endpoint_event", "flow", "firewall")


def user_message(summary: dict) -> str:
    """The user turn: the normalized summary as compact JSON (DESIGN §2)."""
    return json.dumps(summary, ensure_ascii=False)
