# AEGIS OSS — tool authorization reference evaluator

Version 0.1.0 — pre-release candidate. A small, dependency-free Python library for
checking AI tool requests against explicit roles, tenant boundaries and short-lived,
argument-bound write approvals. Intended as an educational and integration building
block for agent and MCP gateways, not a complete security gateway.

## Quick start

Python 3.10+ (tested locally on the version recorded in the release evidence).
From the repository root:

```sh
python -m unittest discover -s tests -v
python -m examples.demo
```

The evaluator returns a boolean decision and a reason code; it never executes a tool.
The examples use synthetic identities. No credentials or network access are needed.

## Security contract

The gateway, not the model, supplies the policy, authenticated actor, roles, tenant,
independently resolved resource tenant, trusted clock and verified approval. Deny by
 default. Tool action type is fixed by the policy registry. Every write requires a
 matching approval with a maximum five-minute lifetime and an exact argument digest.
 The host must validate arguments against the tool's schema and ensure that *all*
 resources accessed by the operation belong to the resolved tenant.

**Important:** this evaluator does not authenticate callers, sign or verify approvals,
consume approval IDs, prevent replay, enforce atomic execution, validate tool-specific
schemas, or detect prompt injection. Never accept context or approval objects directly
from the model. Enforce single-use approvals atomically at the execution boundary,
execute only the exact checked arguments, and revalidate authorization when necessary.
Use request size limits before parsing, strict JSON parsing (reject duplicate keys),
rate limits and protected audit logs. The evaluator preflights a 64 KiB canonical argument limit before whole-object serialization; this is not a substitute for host request-size limits. Floats are intentionally unsupported in arguments;
use schema-validated decimal strings for precision-sensitive values. Strings and keys
must contain Unicode scalar values only: surrogate code points are rejected to
prevent ambiguous canonical argument digests. See SECURITY.md.

## Project status

Original standalone implementation, no private repository imports, no runtime
third-party dependencies. No adoption, external review, production deployment or
security certification is claimed. This is an initial candidate, not a mature product.
