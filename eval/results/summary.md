| system | n | accuracy | JSON validity | evidence recall | false-positive rate | missed detections | p50 latency |
|---|---|---|---|---|---|---|---|
| LoRA (Qwen3.5-4B + adapter) | 45 | 77.8% | 100.0% | 87.8% | 29.4% | 17.9% | 4.0 s |
| Base Qwen3.5-4B | 45 | 57.8% | 73.3% | 43.7% | 17.6% | 28.6% | 7.3 s |
| Deterministic rules | 45 | 88.9% | n/a | n/a | 29.4% | 0.0% | 3.6 ms |
| 35B baseline (ornith-1.5-35b, agentic, golden) | 31 | 90.3% | n/a | 88.5% | 16.7% | 0.0% | 28.7 s |
| 35B baseline (ornith-1.5-35b, agentic, holdout) | 14 | 78.6% | n/a | 100.0% | 60.0% | 0.0% | 47.3 s |
