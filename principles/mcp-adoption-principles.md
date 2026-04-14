# MCP Server Adoption Principles & Requirements

**Version:** 1.0  
**Date:** 14 April 2026  
**Source:** requirements-26w16d2.xlsx

---

## Overview

This document defines the principles and requirements that must be satisfied to enable the safe and governed adoption of Model Context Protocol (MCP) servers within the organisation. Requirements are grouped by domain to guide implementation and accountability.

---

## 1. Governance & Registry

### 1.1 MCP Registry
> *Allocation: GitHub, Azure, or VCC Proprietary MCP Registry*

There shall be a registry of all MCP services that are used.

### 1.2 MCP Registry Content
> *Allocation: MCP Registry*

The registry shall contain the following mandatory fields for each MCP service:

| # | Field | Description |
|---|-------|-------------|
| 1 | Name | Name of the MCP service |
| 2 | Purpose | Description of the MCP and its intended use |
| 3 | Owner | Responsible owner of the MCP |
| 4 | Resource Location | Local or remote, including geographic location |
| 5 | Capabilities / Tools / Skills | List of exposed capabilities |
| 6 | Version | Incremented when new capabilities, tools, or skills are added |
| 7 | License | Applicable software or service license |
| 8 | Status & Timestamp | Current lifecycle state: `DEV` / `PROD` / `TERMINATED` with timestamp |

### 1.3 Controllability of MCP
> *Allocation: MCP Registry*

There shall be a control mechanism to allow and block MCP services.

### 1.4 Authorised MCP Controller
> *Allocation: MCP Registry*

Only an authorised entity is permitted to access the control mechanism to allow and block MCP services.

### 1.5 MCP Legal Review
> *Allocation: RAG Registry & Governance*

There shall be a review process of MCP services covering legal, ethical, and technical aspects prior to deployment. This includes, but is not limited to:

- Terms & Conditions (T&C)
- Terms of Use (ToU)
- License types
- Data retention policy

### 1.6 MCP Publisher Review
> *Allocation: MCP Registry*

Trusted publishers shall be verified prior to onboarding MCP tools and skills.

---

## 2. Observability & Monitoring

### 2.1 MCP Monitoring
> *Allocation: MCP Registry*

There shall be a monitoring service (dashboard) that provides full observability over all activities and logs of MCP services.

- Logs shall be retained for a minimum of **100 days**.

---

## 3. Network & Transport Security

### 3.1 Network Security
> *Allocation: Network Infrastructure*

Data in transit between the client, MCP Host, and MCP Service shall be protected by means of **TLS (Transport Layer Security)**.

### 3.2 Payload Security
> *Allocation: MCP Firewall*

Data payloads shall be protected **only if** Network Security (3.1) cannot be satisfied.

### 3.3 MCP Firewall
> *Allocation: Network Infrastructure*

There shall be a firewall with whitelisted MCP services and payload (prompt and inferenced data) to prevent unauthorised data transfers.

### 3.4 Denial of Service Prevention
> *Allocation: MCP Firewall*

There shall be request or action limits on MCP services to prevent Denial of Service (DoS) attacks.

---

## 4. Privacy & Data Protection

### 4.1 Prompt Sanitisation
> *Allocation: MCP Firewall*

Prompts shall be sanitised — by means of **anonymisation, removal, or masking** — of the following data categories prior to forwarding to MCP Host and MCP Service:

- Personal Data
- Trade Secrets
- Confidential & Secret Data

### 4.2 User Manual
> *Allocation: User Manual*

There shall be clear instructions for users on what is acceptable and what must be avoided when writing prompts. The manual shall explicitly address:

1. Personal Data
2. Trade Secrets
3. Confidential & Secret Data

---

## 5. Authentication & Authorisation

### 5.1 MCP Service User Token Authentication
> *Allocation: MCP Service & Client (VS Code .env)*

Users shall use tokens to authenticate and authorise actions on their resources via MCP Services.

---

## 6. Integrity & Trust

### 6.1 MCP Client Integrity Checks
> *Allocation: MCP Client*

The MCP client shall ensure the integrity of tools and skills capabilities from MCP servers by means of **cryptographic signature validation**.

### 6.2 MCP Server Integrity Protection
> *Allocation: MCP Server*

The MCP server shall ensure the integrity protection of its tools by means of a **cryptographic signature**.

### 6.3 MCP Capability Integrity Checks
> *Allocation: MCP Registry*

Protocol verification shall be performed using the following checks:

1. Static checks
2. Validate tools, skill steps, and definitions
3. Transition checks
4. Tool discovery scan

---

## 7. RAG (Retrieval-Augmented Generation) Controls

### 7.1 RAG Document Lifecycle Management
> *Allocation: RAG Registry & Governance*

There shall be lifecycle management of documents used for RAG, covering the full lifecycle:

- **Onboarding:** Review process including checks for confidential or secret data, integrity checks (hidden instructions, document signature)
- **Active Use:** Updating, allow/blocking access
- **Offboarding:** Deletion of documents upon termination

### 7.2 RAG Document Security
> *Allocation: RAG Registry*

Documents used for RAG shall be secured from unauthorised access and modification to prevent **data poisoning**.

---

## Summary Table

| ID | Requirement | Allocation |
|----|-------------|------------|
| 1.1 | MCP Registry | GitHub, Azure, or VCC Proprietary MCP Registry |
| 1.2 | MCP Registry Content | MCP Registry |
| 1.3 | Controllability of MCP | MCP Registry |
| 1.4 | Authorised MCP Controller | MCP Registry |
| 1.5 | MCP Legal Review | RAG Registry & Governance |
| 1.6 | MCP Publisher Review | MCP Registry |
| 2.1 | MCP Monitoring | MCP Registry |
| 3.1 | Network Security (TLS) | Network Infrastructure |
| 3.2 | Payload Security | MCP Firewall |
| 3.3 | MCP Firewall | Network Infrastructure |
| 3.4 | Denial of Service Prevention | MCP Firewall |
| 4.1 | Prompt Sanitisation | MCP Firewall |
| 4.2 | User Manual | User Manual |
| 5.1 | MCP Service User Token Authentication | MCP Service & Client (VS Code .env) |
| 6.1 | MCP Client Integrity Checks | MCP Client |
| 6.2 | MCP Server Integrity Protection | MCP Server |
| 6.3 | MCP Capability Integrity Checks | MCP Registry |
| 7.1 | RAG Document Lifecycle Management | RAG Registry & Governance |
| 7.2 | RAG Document Security | RAG Registry |
