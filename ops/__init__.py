"""Independent read-only operational visibility, acceptance ledger, and dashboard layer.

Strictly separate from frozen runtime snapshots under versions/:
- Never modifies running MCP code, active policies, or public MCP HTTP endpoints.
- Uses zero external dependencies (Python 3.12 standard library only).
"""

ACCEPTANCE_CONTRACT_VERSION = "v2"
COMPATIBLE_ACCEPTANCE_CONTRACTS = frozenset({"v1", "v2"})
SCHEMA_VERSION = 1
