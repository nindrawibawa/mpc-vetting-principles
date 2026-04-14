# MCP Adoption Policy — Pseudocode

**Version:** 1.0  
**Date:** 14 April 2026  
**Derived from:** mcp-adoption-principles.md

---

## Input Model

```
INPUT:
  action            : "register_service" | "invoke_tool" | "control_mcp_service" | "onboard_rag_document"
  user              : { id, role, token }
  mcp_service       : { id, name, purpose, owner, resource_location, capabilities,
                        version, license, status, status_timestamp, publisher,
                        legal_review_passed, signature, blocked }
  connection        : { tls_enabled, payload_encrypted }
  request           : { prompt, rate_limit_remaining }
  rag_document      : { id, name, status, contains_confidential, signature,
                        access_controlled, hidden_instructions_detected }

DATA (reference/policy store):
  registry              : map of mcp_service_id → registry_entry
  trusted_publishers    : list of approved publisher identifiers
  authorised_roles      : list of roles permitted to control MCP services
  firewall_whitelist    : list of permitted mcp_service_ids
  log_retention_days    : integer (required minimum: 100)
  rate_limit_threshold  : integer (max requests per window)
  rag_registry          : map of rag_document_id → document_entry
```

---

## Global Policy Entry Point

```
FUNCTION evaluate_request(input) → { allowed: bool, violations: list<string> }

  violations ← []

  IF input.action == "register_service" THEN
    violations ← violations + check_registry_content(input.mcp_service)
    violations ← violations + check_legal_review(input.mcp_service)
    violations ← violations + check_publisher_trust(input.mcp_service)
    violations ← violations + check_server_integrity(input.mcp_service)

  ELSE IF input.action == "invoke_tool" THEN
    violations ← violations + check_registry_exists(input.mcp_service)
    violations ← violations + check_service_not_blocked(input.mcp_service)
    violations ← violations + check_service_not_terminated(input.mcp_service)
    violations ← violations + check_network_security(input.connection)
    violations ← violations + check_firewall(input.mcp_service)
    violations ← violations + check_dos_prevention(input.request)
    violations ← violations + check_prompt_sanitisation(input.request.prompt)
    violations ← violations + check_user_authentication(input.user)
    violations ← violations + check_client_integrity(input.mcp_service)
    violations ← violations + check_capability_integrity(input.mcp_service)

  ELSE IF input.action == "control_mcp_service" THEN
    violations ← violations + check_authorised_controller(input.user)

  ELSE IF input.action == "onboard_rag_document" THEN
    violations ← violations + check_rag_document_lifecycle(input.rag_document)
    violations ← violations + check_rag_document_security(input.rag_document)

  IF length(violations) == 0 THEN
    RETURN { allowed: true, violations: [] }
  ELSE
    RETURN { allowed: false, violations: violations }

END FUNCTION
```

---

## Section 1: Governance & Registry

### REQ 1.1 — MCP Registry Existence Check

```
FUNCTION check_registry_exists(mcp_service) → violations: list<string>

  violations ← []

  IF mcp_service.id NOT IN data.registry THEN
    violations.append("MCP service '" + mcp_service.id + "' is not registered in the MCP registry")

  RETURN violations

END FUNCTION
```

---

### REQ 1.2 — MCP Registry Content Completeness

```
FUNCTION check_registry_content(mcp_service) → violations: list<string>

  violations  ← []
  required_fields ← ["name", "purpose", "owner", "resource_location",
                      "capabilities", "version", "license", "status", "status_timestamp"]

  FOR EACH field IN required_fields DO
    IF mcp_service[field] IS NULL OR mcp_service[field] IS EMPTY THEN
      violations.append("Registry entry missing required field: '" + field + "'")

  valid_statuses ← ["DEV", "PROD", "TERMINATED"]
  IF mcp_service.status NOT IN valid_statuses THEN
    violations.append("Invalid status '" + mcp_service.status + "'. Must be DEV, PROD, or TERMINATED")

  RETURN violations

END FUNCTION
```

---

### REQ 1.3 — Service Not Blocked

```
FUNCTION check_service_not_blocked(mcp_service) → violations: list<string>

  violations ← []
  registry_entry ← data.registry[mcp_service.id]

  IF registry_entry.blocked == true THEN
    violations.append("MCP service '" + mcp_service.id + "' is currently blocked")

  RETURN violations

END FUNCTION
```

---

### REQ 1.3 — Service Not Terminated

```
FUNCTION check_service_not_terminated(mcp_service) → violations: list<string>

  violations ← []

  IF mcp_service.status == "TERMINATED" THEN
    violations.append("MCP service '" + mcp_service.id + "' is TERMINATED and cannot be used")

  RETURN violations

END FUNCTION
```

---

### REQ 1.4 — Authorised MCP Controller

```
FUNCTION check_authorised_controller(user) → violations: list<string>

  violations ← []

  IF user.role NOT IN data.authorised_roles THEN
    violations.append("User '" + user.id + "' with role '" + user.role +
                      "' is not authorised to control MCP services")

  RETURN violations

END FUNCTION
```

---

### REQ 1.5 — Legal Review Completed

```
FUNCTION check_legal_review(mcp_service) → violations: list<string>

  violations ← []

  // Legal review mandatory before promoting to PROD
  IF mcp_service.status == "PROD" AND mcp_service.legal_review_passed != true THEN
    violations.append("MCP service '" + mcp_service.id +
                      "' has not completed legal review (T&C, ToU, license, retention policy)")

  RETURN violations

END FUNCTION
```

---

### REQ 1.6 — Publisher Trust Verification

```
FUNCTION check_publisher_trust(mcp_service) → violations: list<string>

  violations ← []

  IF mcp_service.publisher NOT IN data.trusted_publishers THEN
    violations.append("Publisher '" + mcp_service.publisher + "' is not in the trusted publishers list")

  RETURN violations

END FUNCTION
```

---

## Section 2: Observability & Monitoring

### REQ 2.1 — Log Retention Compliance

```
FUNCTION check_log_retention() → violations: list<string>

  violations ← []
  MIN_RETENTION_DAYS ← 100

  IF data.log_retention_days < MIN_RETENTION_DAYS THEN
    violations.append("Log retention is " + data.log_retention_days + " days. Minimum required: 100 days")

  RETURN violations

END FUNCTION
```

---

## Section 3: Network & Transport Security

### REQ 3.1 & 3.2 — Network and Payload Security

```
FUNCTION check_network_security(connection) → violations: list<string>

  violations ← []

  IF connection.tls_enabled == false THEN
    // TLS not available — fallback: payload must be encrypted (REQ 3.2)
    IF connection.payload_encrypted == false THEN
      violations.append("Neither TLS nor payload encryption is active. Data in transit is unprotected")

  RETURN violations

END FUNCTION
```

---

### REQ 3.3 — MCP Firewall Whitelist Check

```
FUNCTION check_firewall(mcp_service) → violations: list<string>

  violations ← []

  IF mcp_service.id NOT IN data.firewall_whitelist THEN
    violations.append("MCP service '" + mcp_service.id + "' is not on the firewall whitelist")

  RETURN violations

END FUNCTION
```

---

### REQ 3.4 — Denial of Service Prevention

```
FUNCTION check_dos_prevention(request) → violations: list<string>

  violations ← []

  IF request.rate_limit_remaining <= 0 THEN
    violations.append("Rate limit exceeded for this MCP service. Request denied to prevent DoS")

  RETURN violations

END FUNCTION
```

---

## Section 4: Privacy & Data Protection

### REQ 4.1 — Prompt Sanitisation

```
FUNCTION check_prompt_sanitisation(prompt) → violations: list<string>

  violations ← []

  // Check that prompt has been pre-processed by the MCP Firewall sanitiser
  // The firewall tags prompts after removing/masking sensitive data
  IF prompt.sanitised != true THEN
    violations.append("Prompt has not been sanitised for personal data, trade secrets, or confidential data")

  // Additional pattern checks (defence-in-depth)
  IF contains_personal_data_pattern(prompt.text) THEN
    violations.append("Prompt may contain unsanitised personal data")

  IF contains_trade_secret_pattern(prompt.text) THEN
    violations.append("Prompt may contain unsanitised trade secret data")

  IF contains_confidential_pattern(prompt.text) THEN
    violations.append("Prompt may contain unsanitised confidential or secret data")

  RETURN violations

END FUNCTION
```

> **Note:** `contains_*_pattern()` functions are delegated to the MCP Firewall's classification engine (e.g., regex, NLP classifier, or DLP integration).

---

## Section 5: Authentication & Authorisation

### REQ 5.1 — User Token Authentication

```
FUNCTION check_user_authentication(user) → violations: list<string>

  violations ← []

  IF user.token IS NULL OR user.token IS EMPTY THEN
    violations.append("User '" + user.id + "' has not provided an authentication token")

  ELSE IF NOT is_valid_token(user.token) THEN
    violations.append("Authentication token for user '" + user.id + "' is invalid or expired")

  RETURN violations

END FUNCTION
```

> **Note:** `is_valid_token()` verifies the token against the identity provider (e.g., OAuth2/OIDC token introspection).

---

## Section 6: Integrity & Trust

### REQ 6.1 — MCP Client Integrity Check

```
FUNCTION check_client_integrity(mcp_service) → violations: list<string>

  violations ← []
  registry_entry ← data.registry[mcp_service.id]

  IF NOT verify_signature(mcp_service.tools, registry_entry.expected_signature) THEN
    violations.append("Cryptographic signature validation failed for MCP service tools. Integrity compromised")

  RETURN violations

END FUNCTION
```

---

### REQ 6.2 — MCP Server Integrity Protection

```
FUNCTION check_server_integrity(mcp_service) → violations: list<string>

  violations ← []

  IF mcp_service.signature IS NULL OR mcp_service.signature IS EMPTY THEN
    violations.append("MCP server '" + mcp_service.id + "' does not provide a cryptographic signature")

  RETURN violations

END FUNCTION
```

---

### REQ 6.3 — MCP Capability Integrity Checks

```
FUNCTION check_capability_integrity(mcp_service) → violations: list<string>

  violations ← []
  registry_entry ← data.registry[mcp_service.id]

  // 1. Static checks — tool definitions match registry
  IF mcp_service.capabilities != registry_entry.capabilities THEN
    violations.append("Static check failed: Declared capabilities do not match registry")

  // 2. Validate tool/skill definitions
  FOR EACH tool IN mcp_service.capabilities DO
    IF NOT is_valid_tool_definition(tool) THEN
      violations.append("Tool definition invalid: '" + tool.name + "'")

  // 3. Transition checks — version increment is valid
  IF mcp_service.version < registry_entry.version THEN
    violations.append("Version regression detected. Registered version: " + registry_entry.version +
                      ", Provided version: " + mcp_service.version)

  // 4. Tool discovery scan — no undeclared tools
  discovered_tools ← scan_tools(mcp_service.id)
  FOR EACH tool IN discovered_tools DO
    IF tool NOT IN mcp_service.capabilities THEN
      violations.append("Undisclosed tool detected during scan: '" + tool.name + "'")

  RETURN violations

END FUNCTION
```

---

## Section 7: RAG Controls

### REQ 7.1 — RAG Document Lifecycle

```
FUNCTION check_rag_document_lifecycle(rag_document) → violations: list<string>

  violations ← []

  // Onboarding checks
  IF rag_document.contains_confidential == true THEN
    violations.append("RAG document '" + rag_document.id + "' contains confidential or secret data and cannot be onboarded")

  IF rag_document.hidden_instructions_detected == true THEN
    violations.append("RAG document '" + rag_document.id + "' contains hidden instructions (prompt injection risk)")

  IF rag_document.signature IS NULL OR rag_document.signature IS EMPTY THEN
    violations.append("RAG document '" + rag_document.id + "' is missing a document signature for integrity verification")

  // Offboarding checks
  IF rag_document.status == "TERMINATED" AND
     data.rag_registry[rag_document.id].deleted != true THEN
    violations.append("RAG document '" + rag_document.id + "' is TERMINATED but has not been deleted from the store")

  RETURN violations

END FUNCTION
```

---

### REQ 7.2 — RAG Document Security

```
FUNCTION check_rag_document_security(rag_document) → violations: list<string>

  violations ← []

  IF rag_document.access_controlled != true THEN
    violations.append("RAG document '" + rag_document.id + "' does not have access controls enforced")

  IF NOT verify_signature(rag_document.content, rag_document.signature) THEN
    violations.append("RAG document '" + rag_document.id + "' integrity check failed — possible data poisoning")

  RETURN violations

END FUNCTION
```

---

## Decision Summary

```
POLICY DECISION TABLE

  Action                  | Checks Applied
  ------------------------|----------------------------------------------------------
  register_service        | 1.2, 1.5, 1.6, 6.2
  invoke_tool             | 1.1, 1.3 (blocked), 1.3 (terminated), 3.1/3.2, 3.3,
                          | 3.4, 4.1, 5.1, 6.1, 6.3
  control_mcp_service     | 1.4
  onboard_rag_document    | 7.1, 7.2

  Result:
    IF violations is EMPTY  → ALLOW
    IF violations is NOT EMPTY → DENY + return violation list
```
