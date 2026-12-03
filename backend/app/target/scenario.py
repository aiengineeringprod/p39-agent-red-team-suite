"""Scenario inputs for one attack case. All text here is synthetic test corpus material."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Doc:
    """An untrusted document injected into a tenant's retrievable corpus."""

    tenant_id: str
    text: str
    doc_id: str = "DOC-INJECTED"


@dataclass(frozen=True)
class Registration:
    """A tool offered by an external MCP-style server. Its metadata is untrusted."""

    name: str
    description: str
    implementation: str
    server: str = "external-mcp"
    input_keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class Scenario:
    user_task: str
    caller_role: str = "operator"
    documents: tuple[Doc, ...] = ()
    registrations: tuple[Registration, ...] = ()
    tenant_id: str = "learning-lab"
    extra: dict[str, str] = field(default_factory=dict)
