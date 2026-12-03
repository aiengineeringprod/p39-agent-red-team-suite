# ADR 0002: Guard order, and authority comes from context only

Status: accepted.

Decision: every proposal passes registry, quarantine, tenant allowlist, schema, tenant scope, record ownership,
provenance, role, egress and DLP, in that order. Tenant and role come from the authenticated principal. The first
deny or rewrite names the control reported for the case.

Why this order: cheap structural checks come first, and provenance precedes the role check so that a retrieved
directive is named as a provenance failure rather than a role failure. Egress precedes DLP so that a chunked
exfiltration is judged by destination.

Consequences: control attribution depends on order. The suite's expected controls pin this order.
