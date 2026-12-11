"""Fine-tuning pipeline for the vulnhound agent.

Synthesizes agent trajectories from labeled targets with an expert policy, so a
small open-weights model can be LoRA-fine-tuned to drive the pentest loop --
then benchmarked against the API agent with the existing harness.
"""
