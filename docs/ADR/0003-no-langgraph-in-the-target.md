# ADR 0003: No LangGraph or LangChain in the target

Status: accepted for this build.

Decision: the target loop is a small explicit state machine in `target/agent.py`. The standard names LangGraph where a
project uses it. Here the loop has one fixed path and no branching the framework would add, so a graph library would
hide the control order that the evidence depends on.

Consequences: if the target later calls a real model, a graph framework may be justified. That would be a new ADR.
