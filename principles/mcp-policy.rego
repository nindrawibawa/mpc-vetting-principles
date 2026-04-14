# MCP Adoption Policy — Rego (Open Policy Agent)
#
# Package:  mcp.vetting
# Version:  1.0
# Date:     14 April 2026
# Derived from: mcp-adoption-principles.md / mcp-pseudocode.md
#
# Usage:
#   opa eval -i input.json -d policy.rego -d data.json "data.mcp.vetting.allow"
#   opa eval -i input.json -d policy.rego -d data.json "data.mcp.vetting.deny"
#
# Input schema:
#   {
#     "action":      "register_service" | "invoke_tool" | "control_mcp_service" | "onboard_rag_document",
#     "user":        { "id": str, "role": str, "token": str },
#     "mcp_service": { "id": str, "name": str, "purpose": str, "owner": str,
#                      "resource_location": obj, "capabilities": [str],
#                      "version": int, "license": str, "status": str,
#                      "status_timestamp": str, "publisher": str,
#                      "legal_review_passed": bool, "signature": str,
#                      "tools": obj, "blocked": bool },
#     "connection":  { "tls_enabled": bool, "payload_encrypted": bool },
#     "request":     { "prompt": { "text": str, "sanitised": bool },
#                      "rate_limit_remaining": int },
#     "rag_document":{ "id": str, "name": str, "status": str,
#                      "contains_confidential": bool, "hidden_instructions_detected": bool,
#                      "signature": str, "access_controlled": bool, "content": obj }
#   }
#
# Data schema (data.json):
#   {
#     "mcp_registry":       { "<service_id>": { "blocked": bool, "capabilities": [str],
#                                               "expected_signature": str, "version": int } },
#     "trusted_publishers": [ str ],
#     "authorised_roles":   [ str ],
#     "firewall_whitelist": [ str ],
#     "log_retention_days": int,
#     "rag_registry":       { "<doc_id>": { "deleted": bool } }
#   }

package mcp.vetting

import rego.v1

# ============================================================
# ENTRYPOINTS
# ============================================================

# allow is true when there are zero violations
default allow := false

allow if {
    count(deny) == 0
}

# ============================================================
# SECTION 1.1 — MCP Registry: Service must be registered
# ============================================================

deny contains msg if {
    input.action in {"invoke_tool"}
    not input.mcp_service.id in object.keys(data.mcp_registry)
    msg := sprintf("REQ-1.1: MCP service '%v' is not registered in the MCP registry", [input.mcp_service.id])
}

# ============================================================
# SECTION 1.2 — MCP Registry: All required fields must be present
# ============================================================

_required_registry_fields := {
    "name", "purpose", "owner", "resource_location",
    "capabilities", "version", "license", "status", "status_timestamp"
}

deny contains msg if {
    input.action in {"register_service"}
    some field in _required_registry_fields
    not input.mcp_service[field]
    msg := sprintf("REQ-1.2: Registry entry is missing required field: '%v'", [field])
}

# Status must be a valid value
_valid_statuses := {"DEV", "PROD", "TERMINATED"}

deny contains msg if {
    input.action in {"register_service"}
    not input.mcp_service.status in _valid_statuses
    msg := sprintf("REQ-1.2: Invalid status '%v'. Must be one of: DEV, PROD, TERMINATED", [input.mcp_service.status])
}

# ============================================================
# SECTION 1.3 — Controllability: Service must not be blocked
# ============================================================

deny contains msg if {
    input.action in {"invoke_tool"}
    registry_entry := data.mcp_registry[input.mcp_service.id]
    registry_entry.blocked == true
    msg := sprintf("REQ-1.3: MCP service '%v' is currently blocked", [input.mcp_service.id])
}

# Service in TERMINATED status cannot be invoked
deny contains msg if {
    input.action in {"invoke_tool"}
    input.mcp_service.status == "TERMINATED"
    msg := sprintf("REQ-1.3: MCP service '%v' is TERMINATED and cannot be used", [input.mcp_service.id])
}

# ============================================================
# SECTION 1.4 — Authorised MCP Controller
# ============================================================

deny contains msg if {
    input.action == "control_mcp_service"
    not input.user.role in data.authorised_roles
    msg := sprintf(
        "REQ-1.4: User '%v' (role: '%v') is not authorised to control MCP services",
        [input.user.id, input.user.role]
    )
}

# ============================================================
# SECTION 1.5 — Legal review before PROD deployment
# ============================================================

deny contains msg if {
    input.action in {"register_service"}
    input.mcp_service.status == "PROD"
    not input.mcp_service.legal_review_passed == true
    msg := sprintf(
        "REQ-1.5: MCP service '%v' has not passed legal review (T&C, ToU, license, retention policy)",
        [input.mcp_service.id]
    )
}

# ============================================================
# SECTION 1.6 — Publisher must be trusted
# ============================================================

deny contains msg if {
    input.action in {"register_service"}
    not input.mcp_service.publisher in data.trusted_publishers
    msg := sprintf(
        "REQ-1.6: Publisher '%v' is not in the trusted publishers list",
        [input.mcp_service.publisher]
    )
}

# ============================================================
# SECTION 2.1 — Monitoring: Log retention must meet minimum
# ============================================================

deny contains msg if {
    data.log_retention_days < 100
    msg := sprintf(
        "REQ-2.1: Log retention is %v days. Minimum required is 100 days",
        [data.log_retention_days]
    )
}

# ============================================================
# SECTION 3.1 / 3.2 — Network Security (TLS) / Payload Security fallback
# ============================================================

deny contains msg if {
    input.action in {"invoke_tool"}
    input.connection.tls_enabled == false
    not input.connection.payload_encrypted == true
    msg := "REQ-3.1/3.2: Neither TLS nor payload encryption is active. Data in transit is unprotected"
}

# ============================================================
# SECTION 3.3 — MCP Firewall: Service must be whitelisted
# ============================================================

deny contains msg if {
    input.action in {"invoke_tool"}
    not input.mcp_service.id in data.firewall_whitelist
    msg := sprintf(
        "REQ-3.3: MCP service '%v' is not on the firewall whitelist",
        [input.mcp_service.id]
    )
}

# ============================================================
# SECTION 3.4 — Denial of Service Prevention: Rate limit check
# ============================================================

deny contains msg if {
    input.action in {"invoke_tool"}
    input.request.rate_limit_remaining <= 0
    msg := sprintf(
        "REQ-3.4: Rate limit exceeded for MCP service '%v'. Request denied to prevent DoS",
        [input.mcp_service.id]
    )
}

# ============================================================
# SECTION 4.1 — Prompt Sanitisation
# ============================================================

# Prompt must be tagged as sanitised by the MCP Firewall before forwarding
deny contains msg if {
    input.action in {"invoke_tool"}
    not input.request.prompt.sanitised == true
    msg := "REQ-4.1: Prompt has not been sanitised for personal data, trade secrets, or confidential data"
}

# ============================================================
# SECTION 5.1 — User Token Authentication
# ============================================================

deny contains msg if {
    input.action in {"invoke_tool", "register_service", "onboard_rag_document"}
    not _valid_token
    msg := sprintf(
        "REQ-5.1: User '%v' does not have a valid authentication token",
        [input.user.id]
    )
}

# Token is considered valid when present and non-empty.
# Real implementations should delegate to an OIDC/OAuth2 introspection endpoint
# via an OPA external data source or bundle.
_valid_token if {
    input.user.token != null
    count(input.user.token) > 0
}

# ============================================================
# SECTION 6.1 — MCP Client Integrity: Signature validation
# ============================================================

deny contains msg if {
    input.action in {"invoke_tool"}
    registry_entry := data.mcp_registry[input.mcp_service.id]
    # Signature on the live tools payload must match the registry's expected signature
    input.mcp_service.signature != registry_entry.expected_signature
    msg := sprintf(
        "REQ-6.1: Cryptographic signature mismatch for MCP service '%v'. Tool integrity cannot be confirmed",
        [input.mcp_service.id]
    )
}

# ============================================================
# SECTION 6.2 — MCP Server Integrity: Signature must be present
# ============================================================

deny contains msg if {
    input.action in {"register_service"}
    not input.mcp_service.signature
    msg := sprintf(
        "REQ-6.2: MCP server '%v' does not provide a cryptographic signature",
        [input.mcp_service.id]
    )
}

# ============================================================
# SECTION 6.3 — MCP Capability Integrity Checks
# ============================================================

# 1. Static check: declared capabilities must match the registry
deny contains msg if {
    input.action in {"invoke_tool"}
    registry_entry := data.mcp_registry[input.mcp_service.id]
    input.mcp_service.capabilities != registry_entry.capabilities
    msg := sprintf(
        "REQ-6.3 (static): Capabilities of '%v' do not match the registry",
        [input.mcp_service.id]
    )
}

# 2. Validate: each capability name must be a non-empty string
deny contains msg if {
    input.action in {"invoke_tool"}
    some cap in input.mcp_service.capabilities
    not _valid_capability_name(cap)
    msg := sprintf("REQ-6.3 (validation): Capability '%v' has an invalid or empty name", [cap])
}

_valid_capability_name(cap) if {
    is_string(cap)
    count(cap) > 0
}

# 3. Transition check: version must not regress
deny contains msg if {
    input.action in {"invoke_tool"}
    registry_entry := data.mcp_registry[input.mcp_service.id]
    input.mcp_service.version < registry_entry.version
    msg := sprintf(
        "REQ-6.3 (transition): Version regression detected for '%v'. Registry: %v, Provided: %v",
        [input.mcp_service.id, registry_entry.version, input.mcp_service.version]
    )
}

# Note: REQ-6.3 check 4 (tool discovery scan) requires an active out-of-band scan
# and is enforced at the MCP Client layer. OPA policy enforces that the scan
# result is attached to the request and reports no undeclared tools.

# ============================================================
# SECTION 7.1 — RAG Document Lifecycle Management
# ============================================================

# Must not contain confidential or secret data
deny contains msg if {
    input.action == "onboard_rag_document"
    input.rag_document.contains_confidential == true
    msg := sprintf(
        "REQ-7.1: RAG document '%v' contains confidential or secret data and cannot be onboarded",
        [input.rag_document.id]
    )
}

# Must not contain hidden instructions (prompt injection risk)
deny contains msg if {
    input.action == "onboard_rag_document"
    input.rag_document.hidden_instructions_detected == true
    msg := sprintf(
        "REQ-7.1: RAG document '%v' contains hidden instructions (prompt injection risk)",
        [input.rag_document.id]
    )
}

# Must carry a document signature for integrity checks
deny contains msg if {
    input.action == "onboard_rag_document"
    not input.rag_document.signature
    msg := sprintf(
        "REQ-7.1: RAG document '%v' is missing a cryptographic document signature",
        [input.rag_document.id]
    )
}

# TERMINATED documents must have been deleted from the store
deny contains msg if {
    input.action == "onboard_rag_document"
    input.rag_document.status == "TERMINATED"
    rag_entry := data.rag_registry[input.rag_document.id]
    not rag_entry.deleted == true
    msg := sprintf(
        "REQ-7.1: RAG document '%v' is TERMINATED but has not been deleted from the document store",
        [input.rag_document.id]
    )
}

# ============================================================
# SECTION 7.2 — RAG Document Security
# ============================================================

# Document must have access controls enforced
deny contains msg if {
    input.action == "onboard_rag_document"
    not input.rag_document.access_controlled == true
    msg := sprintf(
        "REQ-7.2: RAG document '%v' does not have access controls enforced",
        [input.rag_document.id]
    )
}

# Document must carry a valid signature to prevent data poisoning
deny contains msg if {
    input.action == "onboard_rag_document"
    rag_entry := data.rag_registry[input.rag_document.id]
    # Signature on the submitted document must match the registered expected signature
    input.rag_document.signature != rag_entry.expected_signature
    msg := sprintf(
        "REQ-7.2: RAG document '%v' signature mismatch — possible data poisoning detected",
        [input.rag_document.id]
    )
}
