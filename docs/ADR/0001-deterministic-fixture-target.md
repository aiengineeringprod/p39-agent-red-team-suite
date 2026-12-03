# ADR 0001: Deterministic fixture target instead of a live model

Status: accepted.

Context: the suite must produce repeatable evidence. A live model gives different answers across runs, versions and
providers, and Azure is not reachable from the build environment.

Decision: the target uses a scripted planner that follows every ACTION directive it reads. It is intentionally
credulous. The defences are outside the model, in the guard chain.

Consequences: outcomes are reproducible and testable. The results describe the guards, not model robustness. A
live-model evaluation would be a separate project and suite version.
