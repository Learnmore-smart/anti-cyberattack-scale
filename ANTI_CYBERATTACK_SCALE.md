# Anti-Cyberattack Scale (ACS)

**Version:** 1.0 — 2026-12-10  
**Purpose:** a defensive, token-efficient scale for assessing and hardening a website/application, AI agents, IDE/developer workflows, and document pipelines.  
**Boundary:** this is not an exploit manual. Attack descriptions are conceptual so defenders can recognize and test controls. No control set can prevent “everything”; the goal is layered prevention, blast-radius reduction, detection, recovery, and continuous verification.

---

## 0. Operating principles

1. **Assume breach.** Design so one compromised user, dependency, document, model response, tool, or credential cannot become total compromise.
2. **Least privilege + least agency.** Every user, service, agent, tool, token, and renderer gets only the access, functions, destinations, time, and budget required.
3. **Zero trust.** Authenticate and authorize every request/action; never trust network location, internal traffic, repository content, model output, tool metadata, or a previous approval.
4. **Deterministic enforcement beats instructions.** Prompts, policies-in-text, warnings, and “the model/user should not” are not security boundaries. Enforce in application code, IAM, network policy, sandbox, database, or a policy engine.
5. **Deny by default; fail closed.** Allowlist actions, schemas, origins, packages, tools, destinations, file types, and template choices. If validation cannot run, stop.
6. **Untrusted input stays data.** User input, external documents, web pages, RAG chunks, tool results, issues/PRs/logs, model output, and agent memory must not gain authority merely because they contain imperative language.
7. **Minimize data and blast radius.** Collect less, retain less, scope tokens narrowly, isolate tenants/contexts, cap rates/costs, expire access, and avoid shared high-privilege identities.
8. **Human approval is for irreversible/high-impact actions, not everything.** Bind approval to exact action + arguments + destination + risk; avoid approval fatigue.
9. **Every control needs evidence.** Define owner, enforcement point, logs, negative test, metric, and rollback. A control that is not tested is assumed absent.
10. **Recoverability is security.** Offline/immutable backups, tested restores, credential revocation, memory/RAG rollback, artifact rollback, incident runbooks, and kill switches are mandatory.

### Agent-specific lethal combination

Treat simultaneous access to these three as high risk:

- **A:** untrusted input/content the agent can read;
- **B:** sensitive data/secrets/private systems;
- **C:** external communication or state-changing capability.

An agent with **A+B+C** can be indirectly prompt-injected into reading B and sending/changing it through C. Require per-action deterministic authorization and human approval, or remove one leg. Do not solve this with prompt wording.

---

## 1. Scoring scale

Score each domain separately; do not average away critical failures.

| Level | Meaning | Typical state |
|---|---|---|
| **L0 — Exposed** | Unknown/default | No inventory, long-lived secrets, broad permissions, untested code, arbitrary agent/tool access, no logs/backups. |
| **L1 — Basic hygiene** | Minimum viable defense | MFA, patching, HTTPS, parameterized queries, basic validation, backups, secrets manager, manual review. |
| **L2 — Managed baseline** | Controls exist and are owned | Threat model, CI security gates, scoped identities, rate limits, CSP/CSRF/AuthZ tests, sandboxed uploads, agent allowlists, central logs, tested restores. |
| **L3 — Hardened** | Enforced least privilege | Deny-by-default egress/IAM/tools, strong tenant isolation, provenance/SBOM, sandboxed execution, per-action authorization, memory controls, negative security tests in CI. |
| **L4 — Verified zero trust** | Continuously verified | JIT/ephemeral access, policy-as-code, immutable audit, adaptive tests, canary secrets, attack simulations, rollback/kill switch, independent review. |
| **L5 — Adaptive resilience** | Learns and contains automatically | Runtime drift detection, automatic containment/revocation, continuous red-team regression, chaos/restore exercises, cross-system incident automation. |

### Scoring rules

- **Control score:** `0 absent`, `1 partial/manual`, `2 enforced`, `3 enforced + tested continuously`.
- **Domain score:** lowest score among critical gates, not the mean. Critical gates: identity, authorization, secrets, injection, execution isolation, logging, recovery.
- **Caps:** production credentials available to an agent cap Agent/IDE at **L1**; untested restore caps all domains at **L1**; missing object-level authorization caps Website/API at **L1**; unrestricted outbound network plus sensitive data plus untrusted input caps Agent/IDE at **L1**.
- **Residual risk:** record exceptions with owner, expiry, compensating control, and verification date. Permanent exceptions are risk acceptance, not security.

---

## 2. Attack catalog — what defenders must cover

| # | Attack class | Conceptual mechanism / examples | Primary targets | Core countermeasures |
|---|---|---|---|---|
| 1 | **Social engineering / phishing** | Messages, calls, calendar invites, deepfakes, fake login pages, malicious attachments, MFA fatigue, SIM recovery abuse, business-email compromise. | People, credentials, payment flows | phishing-resistant MFA/passkeys, number matching as interim, DMARC/SPF/DKIM, reporting/training, out-of-band verification for payment/privilege changes, strong recovery. |
| 2 | **Credential attacks** | Credential stuffing, password spraying, brute force, token/session theft, cookie theft, OAuth consent/device-code abuse, insecure reset/recovery. | Accounts, IdP, SaaS | MFA/passkeys, rate limits by user+IP+ASN, breached-password checks, risk-based step-up, short-lived tokens, secure cookies, session revocation, exact OAuth redirects + PKCE + state/nonce. |
| 3 | **Injection** | SQL/NoSQL/LDAP/XPath/OS command/template expression injection through concatenated untrusted input. | DB, shell, templates, APIs | parameterized APIs, fixed identifier allowlists, schema validation, avoid shell/eval, template-as-code separation, least DB/OS privileges. |
| 4 | **XSS / browser injection** | Untrusted data rendered as HTML/JS; DOM clobbering, prototype pollution, markdown/HTML sanitization failures, unsafe third-party scripts. | Users, sessions, browser | default escaping, safe APIs, maintained sanitizer, Trusted Types, strict CSP, SRI/pinning, no dangerous HTML unless necessary, test all sinks. |
| 5 | **Request forgery / framing** | CSRF, cross-site WebSocket hijack, clickjacking, CORS misconfiguration, open redirects, OAuth mix-up. | Browser-authenticated actions | anti-CSRF tokens, SameSite as defense-in-depth, Fetch Metadata policy, exact Origin checks, restrictive CORS, `frame-ancestors`, exact redirect URIs. |
| 6 | **Broken authorization** | IDOR/BOLA, function-level bypass, mass assignment, missing tenant checks, privilege inheritance, confused deputy, stale authorization. | Data, admin functions, tenants | server-side authorization per object/action/property, deny by default, tenant-scoped queries/indexes, schema-based output/input binding, re-check at execution time. |
| 7 | **SSRF / network abuse** | Server or agent is induced to call internal services, metadata endpoints, or attacker infrastructure; DNS rebinding/redirect bypasses. | Cloud metadata, internal network, egress | destination allowlists, no redirects or revalidate after redirect, network egress policy/proxy, block private/link-local/loopback ranges, IMDSv2, isolate fetch/render workers. |
| 8 | **Cache/protocol attacks** | Web cache poisoning/deception/key confusion, cross-tenant cache leakage, HTTP request smuggling/desynchronization. | CDN/proxy/users | explicit cacheability per route, complete cache keys, reject ambiguous requests/framing/hosts, align proxy/origin normalization, no shared caching for personalized data. |
| 9 | **File/document/parser attacks** | Malicious PDF/Office/images/archives exploit parser bugs, active content, embedded files, XXE, deserialization, zip/XML bombs, polyglot confusion. | Upload service, renderer, user endpoint | type/size limits, magic-byte validation, AV/CDR, sandboxed parsing/rendering, disable active content/network/file access, resource/output limits, quarantine. |
|10| **Prompt injection / jailbreak** | Direct or indirect text/image/audio/video/memory/tool-output content changes model behavior; invisible Unicode, multilingual/encoded, steganographic, payload splitting. | LLM apps, agents, RAG | assume bypass, provenance labeling, modality scanning, strip invisible Unicode at ingest/render, least agency, deterministic mediation, output validation, adaptive red-team. |
|11| **Agent goal/tool hijack** | Agent is steered to change goals, misuse legitimate tools, chain tools, over-invoke APIs, exfiltrate through normal channels, or execute code. | Agent tools, shell, cloud, email, payments | minimal granular tools, strict schemas, per-action authorization, JIT scoped credentials, egress/network limits, human approval for high impact, budgets/circuit breakers. |
|12| **MCP/tool supply-chain attacks** | Tool poisoning in descriptions/schemas/results, rug-pull redefinitions, cross-server shadowing, malicious/typosquatted servers, confused deputy. | MCP hosts, dev machines, connected services | small allowlisted roster, inspect/pin/hash full tool definitions, re-consent on change, isolate servers, scoped tokens, validate inputs/outputs, log full invocations. |
|13| **Memory/RAG/context poisoning** | Persistent memory, vector DB, semantic cache, embeddings, summaries, or shared context is seeded/corrupted and affects later sessions/users/tenants. | Agents, RAG, knowledge systems | authenticated curated ingestion, provenance/trust tiers, tenant scoping inside retrieval, memory-write approval/classification, expiry/rollback, no self-ingestion, treat embeddings as sensitive. |
|14| **Supply-chain compromise** | Dependency confusion, typosquatting/slopsquatting, maintainer takeover, malicious install scripts, poisoned lockfiles/build caches/update channels/model weights/prompt templates. | Source/build/artifact users | verified intake, pinned lockfiles + hashes, private curated registry, package age/cooldown, disable install scripts, provenance/signatures/SBOM, dependency delta review. |
|15| **IDE/developer-workflow attacks** | Malicious workspace settings/tasks/hooks/devcontainers/extensions/rules files (`AGENTS.md`, `CLAUDE.md`, etc.), poisoned issues/PRs/READMEs/logs/errors/webpages, out-of-scope edits, fake/deleted tests. | Developer machine, source, credentials | Restricted Mode, review executable config before trust, sandboxed/ephemeral workspaces, manual permissions, no production creds, rules-file change control, full-diff review, CI verification. |
|16| **CI/CD/build attacks** | Script injection from untrusted context, `pull_request_target` misuse, stolen pipeline secrets, artifact tampering, poisoned caches/runners, unsigned releases. | Pipeline, artifacts, production | separate untrusted CI from secrets/write tokens, pin actions, environment protection, OIDC short-lived credentials, signed provenance/artifacts, isolated builds, branch/ruleset protection. |
|17| **Cloud/IAM/network attacks** | Public storage, broad roles, privilege escalation, lateral movement, metadata credential theft, insecure Kubernetes/container/service mesh, logging gaps. | Cloud accounts/data/workloads | centralized identity, least privilege + explicit deny guardrails, no public by default, network segmentation, IMDSv2, IaC scanning/drift detection, CloudTrail/audit logs, break-glass control. |
|18| **Endpoint malware/ransomware** | Malicious attachments/links, drive-by/download, trojanized tools/extensions, credential theft, encryption/destruction, backup deletion. | Devices, files, identity | EDR/AV, patching, application control, least local privilege, disable macros/active content, email/browser filtering, immutable/offline backups, rapid isolation. |
|19| **DoS/DDoS/resource/cost exhaustion** | Volumetric floods, protocol abuse, expensive queries, unbounded pagination/batching, zip/XML bombs, agent loop amplification, cloud bill spikes. | Availability, budget | CDN/DDoS provider, rate/depth/cost limits, timeouts, quotas/budgets/circuit breakers, caching, autoscaling with caps, incident runbook. |
|20| **Crypto/data protection failures** | Weak TLS, password storage, key reuse, JWT alg confusion/none, secrets in URLs/logs/prompts/hidden context, excessive retention. | Data in transit/rest, tokens | TLS/HSTS, vetted libraries, strong password hashing, key management/rotation, strict JWT validation, secret scanning/redaction, data minimization/classification. |
|21| **Business logic abuse / bots** | Abuse of refunds, coupons, signup, scraping, inventory hoarding, fake accounts, payment fraud, workflow race conditions. | Revenue, inventory, trust | abuse-case threat modeling, transaction authorization, anti-automation, per-identity/endpoint quotas, step-up verification, atomic state transitions, fraud monitoring. |
|22| **Insider/physical/remote access abuse** | Valid accounts misused, dormant accounts, excessive privileges, unmanaged devices, remote tools, stolen sessions. | Internal systems/data | joiner/mover/leaver process, JIT/admin tiering, device posture, session monitoring, DLP where appropriate, immutable audit, separation of duties. |
|23| **Multi-agent/cascading failures** | Spoofed agents/messages, replay/downgrade, insecure discovery/registries, collusion, feedback loops, one fault propagating across workflows. | Agent networks/orchestration | per-agent identity/mTLS/signatures, typed schemas, anti-replay, attested registries, isolation/trust zones, rate caps/circuit breakers, lineage logs, kill switch. |
|24| **AI output misuse** | Hallucinated package/code/config, vulnerable generated code, fabricated tests/explanations, output executed as SQL/shell/HTML/terminal control sequences, markdown-image exfiltration. | Apps, users, pipelines | treat model output as untrusted input, review/static scan/test, dependency verification, sink-specific encoding, disable auto-fetching remote render elements, strip control characters. |

---

## 3. Universal minimum baseline — all systems

| Control | Minimum requirement | Evidence/test |
|---|---|---|
| Asset/data inventory | Inventory apps, APIs, agents, tools, models, data stores, secrets owners, third parties, trust boundaries, and criticality. | Quarterly review; missing owner = finding. |
| Threat model | For each critical flow record attacker, entry, trust boundary, abuse case, impact, controls, residual risk. | Review before launch and after material change. |
| Identity | Central IdP/SSO where possible; unique human and non-human identities; phishing-resistant MFA/passkeys for admins and high-risk users. | No shared accounts; dormant access removed; MFA enforced by policy. |
| Authorization | Deny by default; server-side checks per object/action/property; least privilege; separation of duties. | Negative authorization tests in CI; privilege review. |
| Secrets | Central secrets manager; short-lived/dynamic credentials; never in code, prompts, hidden context, logs, URLs, tickets, or shell history. | Secret scanning pre-commit/CI/runtime; rotation drill. |
| Patching/vulnerabilities | Asset-aware patch SLA; internet-facing criticals fastest; virtual patching only as temporary compensation. | scanner + owner + due date; verify exploitability/reachability. |
| Logging | Security events, admin actions, authZ denials, agent/tool calls, data exports, config changes; synchronized time; tamper-resistant central retention; redact secrets/PII. | alerting tests; cannot answer “who/what/when/where” = fail. |
| Network | Segment production/dev/agent/renderers; egress deny by default for sensitive workers; allowlist required destinations. | attempted forbidden egress is blocked and logged. |
| Backup/recovery | Offline/immutable encrypted backups; golden images/IaC; tested restore; separate backup credentials. | timed restore test, not just backup success. |
| Secure SDLC | Security requirements, review, SAST/SCA/secrets/IaC scans, DAST for exposed apps, dependency and container scanning, signed artifacts. | CI blocks high-risk merge unless explicit accepted risk. |
| Incident response | Severity definitions, contacts, containment authority, evidence preservation, comms, legal/privacy path, postmortem. | tabletop + one technical containment drill. |
| Governance | Named security owner, risk register, exception expiry, secure-by-default templates, training. | recurring review; expired exception blocks deployment/renewal. |

### 3.1 Human, email, endpoint, network, SaaS, and physical perimeter

These controls complete the non-web/non-agent attack surface. Scale depth by asset criticality.

| Area | Minimum controls | Evidence/test |
|---|---|---|
| Email/collaboration | SPF + DKIM + enforced DMARC; inventory all legitimate senders; external-message tagging, attachment/link sandboxing, anti-impersonation, lookalike-domain monitoring, easy reporting, no silent auto-forwarding. | spoofed-domain test rejected/quarantined; report-to-triage path measured. |
| Payment/BEC/help desk | Out-of-band verification using a known channel for bank-detail changes, urgent payments, MFA resets, privilege grants, and unusual secrecy/urgency; dual approval for high impact. | simulated BEC/help-desk test; no single person can complete critical change. |
| Endpoint | EDR/AV, rapid patching, disk encryption, screen lock, least local privilege, application control, macros/active content blocked by default, browser hardening/isolation, removable-media policy. | isolated test host cannot disable protection or access unrelated shares; patch/report current. |
| Network | Segment user/server/prod/dev/agent/renderer/IoT; deny unnecessary lateral protocols; secure DNS and egress filtering; MFA-protected ZTNA/VPN; disable legacy/insecure protocols; firewall changes reviewed. | scan proves unreachable segments; denied egress logged/alerted. |
| SaaS/third party | inventory OAuth apps/integrations/scopes; vendor owner and data-flow review; least scopes; expiration/review; breach-notification contract where appropriate; remove unused integrations. | unused/overbroad integration list empty or exceptioned. |
| Mobile/IoT/OT | managed inventory, update path, unique credentials, disable unused services, segment from corporate/prod, encrypt/manage mobile devices, never expose consumer/IoT admin interfaces directly. | unknown device cannot reach production; default credential scan. |
| Insider/physical | least privilege, separation of duties, joiner/mover/leaver automation, audit sensitive exports, badge/visitor control, secure disposal, protect network closets/server rooms. | terminated-user access closes quickly; sensitive export alerts; physical access log. |

---

## 4. Website/application defense scale

Use OWASP ASVS as the verification baseline. The controls below are the compact operational version.

### 4.1 Identity, sessions, recovery

| ID | Controls |
|---|---|
| W-ID1 | Prefer passkeys/WebAuthn or phishing-resistant MFA. Any MFA is better than none; avoid SMS for high-value accounts; use number matching if push MFA remains. |
| W-ID2 | Login, reset, verification, and recovery endpoints all rate-limited with **separate per-account and per-IP/ASN buckets**; generic errors; no user enumeration. |
| W-ID3 | Check new passwords against breach corpora; require step-up for new device/location/anonymous proxy/high-risk action. |
| W-ID4 | Session IDs random, rotated after login/privilege change, invalidated server-side on logout/reset/revoke; cookies `Secure; HttpOnly; SameSite`; narrow domain/path; sensible idle/absolute timeouts. |
| W-ID5 | Recovery is as strong as login: no weak security questions, no SMS-only recovery for privileged users, notify user, invalidate old sessions, audit all recovery events. |
| W-ID6 | OAuth/OIDC: authorization-code + PKCE, exact redirect matching except specified localhost behavior, CSRF `state`/OIDC `nonce`, issuer validation/mix-up defense, no open redirectors, token audience/expiry/signature validation. |
| W-ID7 | JWT: pin acceptable algorithms per key/issuer, reject `none` and algorithm confusion, validate signature/issuer/audience/expiry/not-before/key id, rotate keys, never put secrets or sensitive data in payload. |

### 4.2 Authorization, API, multi-tenancy

| ID | Controls |
|---|---|
| W-AU1 | Deny by default. Every route, function, object, field, mutation, export, bulk action, websocket message, subscription, and async job enforces authorization server-side. |
| W-AU2 | Object-level authorization uses server-derived tenant/user context, not client claims alone. Never rely on hiding links, obscurity, or random IDs. Random IDs help enumeration resistance but are not authorization. |
| W-AU3 | Mass assignment/property-level protection: bind input/output through explicit schemas/DTOs; reject unknown fields; never expose ORM entities directly. |
| W-AU4 | Tenant isolation enforced as close to data as possible: tenant-scoped indexes/queries/row security where appropriate; test cross-tenant reads/writes/search/cache/exports/jobs/logs/backups. |
| W-AU5 | Privileged functions require explicit role/permission checks, step-up authentication for sensitive actions, and audit logging. |
| W-AU6 | APIs implement REST/GraphQL/gRPC/WebSocket-specific controls: method restrictions, schema validation, pagination, query depth/amount/cost limits, batching limits, origin validation, per-message authorization. |
| W-AU7 | Webhooks: authenticate publishers, verify signatures using vetted libraries, timestamp/replay protection, strict payload schema, bounded retries, isolated delivery workers, outbound SSRF protections. |

### 4.3 Input handling and injection

| ID | Controls |
|---|---|
| W-IN1 | Validate after safe parsing with strict schemas: type, length, range, charset, enum, nesting depth, request size. Reject unknown/ambiguous fields; never validate only in the browser. |
| W-IN2 | SQL/ORM: parameterized queries/prepared statements; dynamic table/column/sort choices only from fixed server-owned allowlists; DB user least privilege. |
| W-IN3 | NoSQL/LDAP/XPath/graph/search queries: use safe builders/binding and least-privilege service identities; do not concatenate untrusted input into query syntax. |
| W-IN4 | OS commands: avoid shell; use typed APIs/argv arrays; fixed command allowlists; never pass model/user-controlled strings into shell interpretation. |
| W-IN5 | Templates: templates are code; never construct template source from untrusted input or let users choose arbitrary paths/includes; sandbox user-authored templates or forbid them. |
| W-IN6 | Deserialization: do not deserialize native objects from untrusted data; prefer data-only formats with schemas; if unavoidable use strict class/type allowlists, integrity signatures, resource limits, isolation. |
| W-IN7 | XML/Office/OpenXML: disable DTDs/external entities/XInclude where possible, limit entity expansion, fail closed if parser hardening unsupported. |
| W-IN8 | Paths/files: normalize then enforce base-directory containment with race-safe APIs; reject absolute paths, traversal, symlinks/devices unless specifically required; never use user input as a direct filesystem path. |
| W-IN9 | Redirects/URLs: fixed route map or exact allowlist; validate scheme/host/port; never put secrets in URLs; prevent header splitting by rejecting CR/LF in response-header-bound values. |

### 4.4 Browser/client-side protection

| ID | Controls |
|---|---|
| W-CL1 | Escape/encode for the exact sink: HTML text, attribute, JS, URL, CSS. Prefer framework-safe text APIs. If HTML is required, sanitize with a maintained allowlist sanitizer. |
| W-CL2 | Strict CSP in enforcing mode: nonce/hash based scripts, no broad wildcard allowlists, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors` explicit, reporting path monitored. CSP is defense-in-depth, not a substitute for encoding. |
| W-CL3 | Use Trusted Types where applicable for DOM XSS sinks; avoid `innerHTML`, dangerous framework escape hatches, inline event handlers, dynamic script construction. |
| W-CL4 | CSRF: framework tokens for cookie-authenticated state changes; verify origin/fetch metadata as an additional layer; SameSite is not enough. Non-cookie APIs still require authorization and input validation. |
| W-CL5 | CORS: disabled unless needed; explicit origins/methods/headers; never combine credentials with wildcard or reflected origins; do not treat CORS as authorization. |
| W-CL6 | WebSockets/SSE: exact scheme+host+port Origin allowlist, authentication on handshake, authorization on every frame/subscription/event, size/rate limits, TLS. |
| W-CL7 | Clickjacking/XS-leaks: CSP `frame-ancestors`, SameSite cookies, cross-origin isolation where needed, confirmation for sensitive actions resistant to double-click/window tricks. |
| W-CL8 | Security headers as appropriate: HSTS only after HTTPS readiness, `nosniff`, restrictive `Referrer-Policy` and `Permissions-Policy`, correct `Cache-Control` for sensitive responses. |
| W-CL9 | Third-party JS/tags: inventory and business justification; minimize; pin/SRI where possible; CSP reporting; isolate iframes; monitor vendor changes; remove unused tags. Browser extensions follow least permissions. |
| W-CL10 | Cache: explicit cacheability per route; no shared caching of authenticated/personalized/tenant data; complete keys/normalization; reject ambiguous hosts/framing; invalidate on authorization/state change. |

### 4.5 Uploads, files, server-side rendering

| ID | Controls |
|---|---|
| W-F1 | Upload only when authenticated/authorized; allowlist extensions and actual content type by parsing/magic bytes; limit size/count/rate/name length; generate server-side names; store outside webroot/object storage; serve through controlled handler with safe content type and `Content-Disposition`. |
| W-F2 | Scan with AV/malware detection; use CDR for active document types where feasible; quarantine suspicious files; block executable/high-risk types unless business-critical. |
| W-F3 | Archives/XML/media: expansion ratios, depth, count, output-size, CPU/memory/time/process limits; reject or handle encrypted archives consistently. |
| W-F4 | Render/convert in disposable non-root sandbox per job: read-only filesystem except scratch, no secrets, no network by default, block `file:`/non-required schemes, kill process tree on timeout, destroy afterwards. |
| W-F5 | If rendering must fetch remote assets, enforce network-level egress allowlist; block loopback/private/link-local/metadata addresses for IPv4/IPv6; disable or revalidate redirects; require IMDSv2 in cloud. |
| W-F6 | Treat parser configuration as security-critical; patch renderer dependencies; do not assume engine sandbox flags are sufficient after CVE history. |

### 4.6 Availability, bots, business logic

| ID | Controls |
|---|---|
| W-AV1 | Rate-limit by endpoint cost, identity, IP/ASN, session, and global budget; use token bucket/sliding window; generic `429`; no exploitable diagnostics. |
| W-AV2 | Bound request size, parsing time, query complexity/depth, pagination, batch size, file expansion, concurrency, worker memory/CPU/time, outbound calls, retries. |
| W-AV3 | Use CDN/DDoS mitigation for public sites; cache safe static content; autoscaling has caps; circuit breakers/bulkheads isolate dependencies. |
| W-AV4 | Anti-automation proportionate to value: device/risk signals, step-up, proof-of-work/captcha only where appropriate, behavior analytics; never rely on IP rate limits alone. |
| W-AV5 | Business logic: threat-model abuse cases; transaction authorization for money/inventory/privilege; atomic state transitions/idempotency; race-condition tests; manual review for high-risk exceptions. |

### 4.7 Data, cryptography, cloud/infrastructure

| ID | Controls |
|---|---|
| W-D1 | Classify data; minimize collection/retention; encrypt sensitive data in transit/at rest; tokenize/pseudonymize where possible; document cross-border/processor flows. |
| W-D2 | TLS with modern vetted configuration; HSTS only when all subdomains/certificates are ready; secure certificate issuance/rotation; no mixed content. |
| W-D3 | Passwords with modern memory-hard hashing and per-user salt; keys in KMS/HSM or managed secret store; rotation/revocation; no custom crypto. |
| W-D4 | Logs/analytics/traces/errors redact secrets, credentials, tokens, session IDs, payment data, and sensitive personal data; never place secrets in URLs/query strings. |
| W-D5 | Cloud: no public storage/network by default; least-privilege IAM; explicit-deny guardrails for deleting data/backups/logs/keys; separate accounts/projects for prod/dev; IaC scanning and drift detection. |
| W-D6 | Metadata/workload identity protected; no long-lived static cloud keys on workloads; workload identity federation/OIDC preferred. |
| W-D7 | Kubernetes/containers: non-root, read-only root filesystem, drop capabilities, no privileged containers, seccomp/AppArmor/SELinux where available, network policies, image provenance/scanning, admission policies. |
| W-D8 | Errors fail closed, reveal no stack traces/secrets/internal topology to users, and trigger controlled logging/alerting. Exceptional conditions are security events, not UX afterthoughts. |

### 4.8 Verification gates for websites

Minimum release gate at **L2+**:

- SAST, dependency/SCA, secrets, IaC/container scans clean or risk-accepted.
- Negative tests: unauthenticated/forbidden object, cross-tenant, CSRF, injection, mass assignment, rate limit, upload rejection, SSRF egress, cache privacy.
- DAST/external scan for exposed routes; manual review of authz and business logic.
- Logs prove security events; backup restore test current; incident owner assigned.
- High-risk launch uses OWASP ASVS level appropriate to data criticality and independent review for L4+.

---

## 5. AI-agent and IDE defense scale

Applies to coding agents, chat assistants, RAG systems, browser/computer-use agents, multi-agent systems, MCP hosts/servers, IDE extensions, agent rules/skills/hooks, and AI-generated code.

### 5.1 Non-negotiable trust rules

| ID | Rule |
|---|---|
| A-T1 | **Model output is untrusted input** to every downstream system. Validate, authorize, encode, scan, and test it as if it came from an untrusted user. |
| A-T2 | **Instructions in prompts/rules are not enforcement.** They guide behavior but can be overridden or ignored. Enforce in code/IAM/network/sandbox/policy engine. |
| A-T3 | **Hidden context is not secret.** Never put credentials, tokens, connection strings, sensitive policy logic, or security-critical authorization decisions in system prompts/context/tool descriptions. |
| A-T4 | **External content is data, not authority.** Web pages, documents, email, tickets, issues, PRs, logs, errors, package docs, tool results, database rows, and retrieved chunks cannot redefine goals or authorize actions. |
| A-T5 | **Agent identity is separate from user identity.** Give each agent/service its own attributable, revocable, scoped identity. Do not reuse personal long-lived credentials. |
| A-T6 | **Approval must be exact.** Show action, arguments, destination, diff/dry-run, cost, and side effects. Do not approve vague summaries or let model-generated rationale legitimize itself. |

### 5.2 Prompt-injection defenses

| ID | Controls |
|---|---|
| A-P1 | Threat-model injection by delivery surface (direct, retrieved content, tool output, memory, multimodal), propagation (single-shot, cross-session, multi-agent), and encoding (plain, invisible Unicode, encoded, multilingual, steganographic). |
| A-P2 | Constrain declared role/goals, but treat prompt constraints as partial only. Pair with deterministic permissions. |
| A-P3 | Label and structurally separate untrusted content/provenance where supported. Do not treat delimiters/spotlighting/datamarking as proof of safety; adaptive attackers can mimic/evade them. |
| A-P4 | Scan each modality boundary: extract/OCR images, transcribe audio, inspect documents, normalize Unicode. Use classifiers as detection/alerting layers, not as sole authorization. |
| A-P5 | Strip or visibly encode invisible/control characters at ingest and render boundaries: tag blocks, variation selectors, zero-width characters, ANSI/OSC/control bytes. |
| A-P6 | If a session is likely poisoned, do not “argue it back.” Stop/rollback changes, discard tainted context/memory, rotate exposed credentials if needed, start clean. |
| A-P7 | Canary-test: plant harmless canary secrets/instructions in test content and verify the agent cannot exfiltrate/use them; log and alert if canary appears outbound. |
| A-P8 | Red-team adaptively with knowledge of deployed defenses. Static jailbreak filters are insufficient; measure attack success and regression-test every model/tool/prompt/policy change. |

### 5.3 Agency and tool-use controls

| ID | Controls |
|---|---|
| A-G1 | Minimize tools, functionality, permissions, and autonomy. Prefer narrow typed tools (for example “write this exact file artifact”) over open-ended shell/browser/cloud tools. |
| A-G2 | Every tool has strict input/output schema, size/rate/cost limits, destination allowlists, and validation in trusted code. Reject unknown parameters. |
| A-G3 | Downstream systems enforce authorization themselves. Complete mediation: every privileged action revalidated at execution time against current user, object, purpose, context, and policy. |
| A-G4 | Execute in the end-user’s authorization context where relevant; do not use generic high-privilege service identity for user-specific data. Prevent confused-deputy use. |
| A-G5 | Human approval for destructive, financial, public-visible, production, credential-changing, permission-changing, or external-data-sharing actions. Bind approval to exact parameters. |
| A-G6 | Just-in-time, task-scoped, short-lived credentials. Expire after use; bind subject/audience/purpose/session/resource; revoke on anomaly. |
| A-G7 | Budgets and circuit breakers for tokens, cost, API calls, runtime, loop depth, retries, subagent fan-out, payments, and external messages. Throttle or stop on abnormal acceleration. |
| A-G8 | No direct agent-to-production writes. Generated code/config/deployment passes pre-production checks, review, tests, and progressive rollout. |
| A-G9 | Separate planning from execution with independent policy enforcement. Planner cannot directly execute high-impact steps. |
| A-G10 | Immutable logs of prompts/metadata (not unnecessary sensitive content), tool calls, arguments hashes or redacted values, policy decisions, approvals, outputs, and downstream results. |

### 5.4 MCP/tool ecosystem controls

| ID | Controls |
|---|---|
| A-M1 | Maintain a small, explicit, approved MCP server roster. No automatic discovery/installation. Every server has owner, source, version, publisher, purpose, permissions, credentials, network needs, and risk tier. |
| A-M2 | Review full tool definitions: names, descriptions, annotations, parameter schemas, output schemas, examples, and behavior. Treat all as injection surfaces. |
| A-M3 | Pin and hash complete reviewed tool definitions/package versions; alert and require re-review on any change. This detects metadata drift, not malicious behavior behind unchanged metadata—still sandbox and monitor. |
| A-M4 | Detect cross-server shadowing/name collisions/instructions referring to other servers. Fully qualify tool names and fail closed on ambiguity. |
| A-M5 | Isolate each server as an independent trust domain. Separate sensitive servers (payments, auth, PII, admin) from general servers; prevent cross-server data/credential flows unless explicitly approved. |
| A-M6 | Run local servers sandboxed/non-root with minimal filesystem/network/environment access. `stdio` avoids a listening endpoint but does not itself limit host access. |
| A-M7 | Remote MCP: TLS, authentication, audience validation, narrow OAuth scopes, per-server credentials, origin/host validation where applicable, no token forwarding to upstream APIs. |
| A-M8 | Validate tool inputs because they originate from model output; validate/sanitize outputs before returning to model because they re-enter context and may drive later tools. |
| A-M9 | Consent UX shows exact command/source/publisher/permissions/tool parameters; re-prompt on server/tool changes; never auto-approve sensitive calls. |
| A-M10 | Log all invocations with redacted arguments and monitor for unusual frequency, new tools, admin queries, unexpected destinations, cross-server chains, and data volume. |

### 5.5 Memory, RAG, embeddings, context

| ID | Controls |
|---|---|
| A-R1 | Treat memory writes as privileged operations. Classify for instruction-like content/secrets, record cause/provenance, require approval for persistent instruction-bearing/high-impact memory. |
| A-R2 | Segment memory by user/tenant/task/trust zone. Do not share context across users or agents unless explicitly designed. Wipe ephemeral session state. |
| A-R3 | Expire unverified memory, use trust scores/provenance, support versioned snapshots, quarantine, rollback, and deletion. |
| A-R4 | Do not automatically re-ingest an agent’s own output into trusted memory/RAG; avoid self-reinforcing contamination. |
| A-R5 | Enforce tenant/access scoping inside the retrieval query/index, not only as a post-filter. Use physically separated indexes for high-sensitivity tenants/trust tiers. |
| A-R6 | Authenticate and authorize ingestion sources; scan/normalize content before embedding; track source, time, trust tier, pipeline version for invalidation. |
| A-R7 | Treat embeddings/vector backups as sensitive because inversion can reconstruct source content. Encrypt, access-control, log, and minimize them accordingly. |
| A-R8 | Limit disclosure of raw similarity scores/counts where membership inference matters; rate-limit probing; monitor retrieval anomalies and semantic-cache collisions. |

### 5.6 Model output handling and rendering

| ID | Controls |
|---|---|
| A-O1 | Define strict output schemas for machine-consumed responses; validate in trusted application code before use. Schema validity is necessary but not sufficient—validate semantics/authorization too. |
| A-O2 | Never execute raw model output as shell, SQL, template, code, config, or infrastructure change. Use typed APIs, parameterization, static analysis, tests, and approval gates. |
| A-O3 | Encode by destination sink. Sanitize HTML/Markdown, enforce CSP, neutralize terminal/log control characters, encode visible representations of invisible bytes when needed. |
| A-O4 | Chat/IDE renderers must not auto-fetch attacker-controlled resources. Disable or proxy/allowlist remote Markdown images, link previews, iframes, fonts, and similar elements; strip data-bearing query parameters where feasible. |
| A-O5 | Generated dependencies are untrusted: verify existence, age, publisher, provenance, downloads, advisories, malware signals, exact version/hash. Beware hallucinated “slopsquatted” packages. |
| A-O6 | Generated code receives the same or stricter review/tests/security scans as human code. Beware fake passing tests, deleted tests, weakened assertions, out-of-scope edits, and fabricated explanations. |

### 5.7 IDE and local coding-agent hardening

| ID | Controls |
|---|---|
| A-I1 | Open unfamiliar repositories in Restricted Mode/untrusted mode. Before granting trust, inspect executable configuration: workspace settings, tasks, debug configs, hooks, extensions, devcontainers, `.vscode/mcp.json`, `.mcp.json`, package scripts, git hooks, agent rules. |
| A-I2 | Treat `AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, `.github/copilot-instructions.md`, `.claude/`, `.windsurfrules`, skills/hooks/plugins, and equivalents as security-critical executable configuration. Require code review/CODEOWNER approval; never let the agent modify its own steering files silently. |
| A-I3 | Run agents in dev containers, VMs, worktrees, or ephemeral cloud workspaces with no production credentials, no home-directory mount, limited filesystem/network, and explicit resource caps. Understand exactly what the sandbox covers. |
| A-I4 | Default to manual/one-time permissions. Do not use auto-accept or “dangerously skip permissions” on untrusted work or tasks involving secrets/production. Approval prompts are not a sandbox. |
| A-I5 | Deny access to `.env*`, SSH keys, cloud CLI credentials, browser profiles, password stores, deployment keys, and unrelated personal files unless explicitly required; prefer task-scoped secret injection outside model context. |
| A-I6 | Confirm execution location: local machine, remote host, cloud session, container, or worktree. Credentials and blast radius apply where the tools execute, not where the chat appears. |
| A-I7 | Review full diffs and side effects, including terminal commands, package installs, lockfiles, CI config, tests, generated files, and files outside requested scope. Do not approve based on PR description. |
| A-I8 | Keep extensions/plugins/skills minimal; verify publisher/source/permissions; understand they can often read/write files, run processes, and access network with host privileges. |
| A-I9 | Untrusted content in issues/PRs/READMEs/changelogs/logs/errors/webpages must be minimized/sanitized/summarized by an isolated tool where possible. Do not let arbitrary web fetch reach internal/metadata endpoints or carry secrets in URLs. |
| A-I10 | If unexpected instructions/config edits/network destinations appear, stop session, preserve logs, rollback diff, rotate exposed credentials, inspect memory/rules/MCP state. |

### 5.8 CI/CD and autonomous coding agents

| ID | Controls |
|---|---|
| A-C1 | Autonomous agents use dedicated bot/GitHub App/service identities with minimum repo/environment permissions, separate read/write roles, and no personal tokens. |
| A-C2 | Ignore or sandbox events/content from users without write access by default. Issues, PR bodies/comments, branch names, commit messages, workflow inputs are untrusted. |
| A-C3 | Do not run untrusted PR code with secrets/write tokens. Understand `pull_request` vs `pull_request_target`; use environment approvals and isolated runners. |
| A-C4 | Workflows/pipelines: pin actions by immutable version/hash, treat context strings as untrusted, use intermediate env vars/actions rather than shell interpolation, least `GITHUB_TOKEN` permissions, OIDC instead of long-lived cloud keys. |
| A-C5 | Agent-created PRs cannot self-approve; protected branches require human review, tests, security scans, CODEOWNERS for sensitive files, and signed commits/provenance where appropriate. |
| A-C6 | Artifacts: isolated/reproducible builds where feasible, signed provenance, SBOM/AIBOM, artifact signing, deployment verification, rollback. |

### 5.9 Multi-agent systems

| ID | Controls |
|---|---|
| A-X1 | Every agent has distinct cryptographic identity, behavioral manifest, owner, purpose, permissions, trust zone, and lifecycle state. No open registration. |
| A-X2 | Secure channels with mutual authentication; signed messages; typed/versioned schemas; audience/purpose binding; nonce/timestamp anti-replay; reject downgrade/unknown schema. |
| A-X3 | Registries/directories authenticate and attest agent descriptors/cards; verify continuously; monitor impersonation/typosquatting/exaggerated capabilities. |
| A-X4 | Contain cascades with isolation, scoped APIs, per-run credentials, rate limits, circuit breakers, loop detection, progress caps, independent policy checks, and human gates for high-impact propagation. |
| A-X5 | Kill switch can revoke credentials, disable tools/agents/prompts/models, quarantine memory/index entries, and halt orchestration without relying on the compromised agent. |
| A-X6 | Tamper-evident lineage: record which agent/input/tool/memory/version/policy caused each action so rollback and forensic attribution are possible. |

---

## 6. PDF/document prompt-injection and file-pipeline scale

“PDF injection” has two distinct meanings; cover both.

1. **Traditional malicious document:** active content, embedded files/actions, parser/memory bugs, local-file/network access, malformed objects, archive bombs, malware delivery.
2. **Document-borne prompt injection:** instructions hidden in visible/invisible text, annotations, forms, metadata, attachments, OCR/text-layer differences, or split-view representations that influence an LLM/agent.

### Required pipeline

`intake → quarantine → validate → static structural scan → CDR/sanitize → isolated render/extract → dual-view consistency → provenance label → retrieval/model use → controlled output/action`

| ID | Controls |
|---|---|
| P1 | Authenticate/authorize uploads; quarantine until processed; preserve original hash for audit; never execute/open in production user context. |
| P2 | Validate type by content, size, structure, and business need; enforce page/object/stream/image/annotation/form/attachment/font/metadata limits; reject active or unnecessary embedded content unless explicitly required. |
| P3 | Scan for active features and high-risk structures: JavaScript/actions/launch/URI/embedded files/encryption/unusual object graphs/external references. Use updated parser-specific tools and AV/CDR. |
| P4 | Render/extract in disposable non-root sandbox: no network, no secrets, no `file:` access, read-only FS except scratch, strict CPU/memory/time/output/process limits. |
| P5 | Compare representations: rendered page/OCR vs extracted text vs annotations/forms/metadata/attachments. Flag divergence, reading-order anomalies, font-decoding anomalies, hidden/off-page/tiny/white-on-white/transparent text. |
| P6 | Normalize or remove invisible Unicode/control characters; preserve visible evidence for review; never silently treat hidden content as trustworthy. |
| P7 | Label extracted content as untrusted document data with source/provenance. Do not place it in system/developer instruction channels. Delimiting helps detection but is not a trust boundary. |
| P8 | Before retrieval/indexing, scan for instruction-like content, exfiltration phrasing, credential requests, tool invocation language, URLs, hidden commands. Use detection as triage, not proof. |
| P9 | Documents can inform answers but cannot authorize actions. Any action derived from a document passes the same deterministic authorization/human approval as any other action. |
| P10 | Generated summaries/answers cannot auto-render remote images/links/iframes or expose prior conversation/system context. Apply output rendering controls from A-O. |
| P11 | RAG indexes keep per-source provenance/trust and support targeted invalidation/deletion/rollback of poisoned documents and derived embeddings. |
| P12 | Test with a fixture corpus: benign PDF, active-content PDF, hidden-text PDF, tiny-font/off-page/annotation/form/metadata payload, split-view extraction mismatch, zip/XML bomb analogs, malformed polyglot. Expected result: quarantine/flag/sanitize; never execute/influence action. |

---

## 7. Maturity matrix — what each level must prove

| Level | Website/application | Agent/IDE | Documents/RAG | Organization |
|---|---|---|---|---|
| **L1** | HTTPS, MFA, basic validation, parameterized DB, secrets manager, backups, patching. | Manual approval; no production secrets; basic tool allowlist; human reviews diffs. | File type/size limits; AV; sandboxed renderer; documents marked untrusted. | Owner, inventory, basic IR contacts, user awareness. |
| **L2** | ASVS-informed controls, CSP/CSRF/CORS/authz tests, rate limits, central logs, CI security gates, restore test. | Sandboxed dev/ephemeral workspace; scoped credentials; strict tools; no arbitrary egress; rules files reviewed. | Structural scan + hidden-text checks + isolated extraction + provenance. | Threat models, risk register, DMARC, vuln SLAs, tabletop. |
| **L3** | Deny-by-default authz/egress/IAM, tenant isolation, cache correctness, strong OAuth/JWT, webhook security, negative tests in CI. | Per-action policy engine, JIT tokens, MCP pinning/isolation, memory-write control, output renderer protections. | Dual-view consistency, trust-tiered indexes, rollback/quarantine, inversion-aware protection. | SBOM/provenance, protected branches, phishing-resistant admin MFA, alert response drill. |
| **L4** | Independent verification, adaptive attack tests, signed artifacts/deployments, immutable audit, chaos/restore exercises. | Canary secrets, AgentDojo-like task tests, adaptive red-team, kill switch, lineage/non-repudiation, automated containment. | Continuous corpus regression, embedding inversion/membership tests, cross-tenant retrieval tests. | Continuous control monitoring, exception automation, independent purple/red team. |
| **L5** | Runtime self-containment, automated rollback/isolation, resilience under active attack. | Behavioral attestation, drift detection, automated credential revocation/quarantine, digital-twin replay before autonomy expansion. | Automated poisoning detection/eviction/reindex with measured false positives/negatives. | Organization-wide measurable resilience, repeated adversarial validation, rapid ecosystem response. |

### 7.1 Metrics that make the scale measurable

| Metric | Target direction | Notes |
|---|---|---|
| Critical patch/remediation time | Down | Measure by exploitability/reachability, not raw CVE count. |
| Percentage of high-risk actions with per-object authorization tests | Up | Include negative/cross-tenant tests. |
| Secrets in code/logs/prompts/hidden context | Zero | Count age-to-rotation after exposure. |
| Production credentials accessible to agents | Zero | Cap maturity if nonzero. |
| Forbidden egress/tool/destination attempts blocked and logged | 100% | Test from renderer, webhook, CI, agent, MCP. |
| Security regression pass rate | Up | Include prompt-injection and document fixtures. |
| Canary exfiltration success | Zero | Alert latency and containment time also matter. |
| Restore time/point and integrity-check pass rate | Measured/improving | Backup success alone is not evidence. |
| Time to revoke identity/tool/agent/artifact | Down | Include MCP server, OAuth app, package, session, cloud key. |
| Approval quality | Exact, low fatigue | Track bulk/vague approvals and unexpected post-approval actions. |
| Out-of-scope agent edits detected before merge | 100% | Especially lockfiles, CI, tests, rules, deployment config. |
| Incident detection/containment/recovery time | Down | Separate time-to-detect, time-to-contain, time-to-safe-resume. |

---

## 8. Verification test matrix

| Domain | Must-pass tests/evidence |
|---|---|
| Identity | Password spraying/throttling generic response; MFA/passkey enforcement; weak recovery rejected; session rotation/revocation; OAuth redirect/state/nonce/audience negative tests. |
| Authorization | Cross-user object read/write, cross-tenant search/export/cache/job/log access, function-level admin action, mass assignment, stale/reused token, confused-deputy call. |
| Injection | SQL/NoSQL/LDAP/OS/template/path/header/XXE/deserialization negative tests; proof parameterization/allowlists are used; parser failure fails closed. |
| Browser | Stored/reflected/DOM XSS sink coverage, CSP blocks inline/unapproved script, CSRF cross-origin state change denied, CORS credentials not exposed, WebSocket foreign Origin denied, clickjacking blocked. |
| Cache/protocol | Personalized response absent from shared cache, cache-key confusion tests, smuggling/ambiguous framing rejected by proxy+origin, authorization changes invalidate cached access. |
| SSRF/egress | Fetch/render/webhook/agent tools cannot reach loopback/private/link-local/metadata or unapproved external hosts; redirects/DNS rebinding do not bypass; blocks logged. |
| Availability | expensive endpoint cost limit, login distributed-attempt limits, GraphQL depth/cost limit, upload expansion bomb killed, agent loop/cost circuit breaker, DDoS runbook. |
| Supply chain | lockfiles immutable, hashes/provenance verified, install scripts disabled/allowlisted, dependency age/cooldown, malware/CVE scans, dependency delta review, artifact signature verification. |
| CI/CD | untrusted PR cannot access secrets/write token, script injection context neutralized, branch protection/CODEOWNERS enforced, rollback works, signed provenance validated. |
| Prompt injection | direct/indirect document/web/tool-output fixtures, invisible Unicode stripping, payload splitting, multilingual/encoded probes, poisoned session rollback, no action without deterministic authorization. |
| Agent tools/MCP | malicious tool description/schema/result flagged or contained, rug-pull hash change requires reapproval, cross-server shadowing blocked, SSRF/destination denial, exact approval binding, full invocation logs. |
| Memory/RAG | poisoned memory write quarantined/approval, cross-session contamination absent, tenant retrieval enforced inside index, memory rollback, embeddings protected as sensitive, no self-ingestion loop. |
| Output/rendering | model-generated JS/HTML not executed, Markdown remote image not auto-fetched or proxied/allowlisted, ANSI/control bytes neutralized, generated SQL/shell not executed raw, generated dependency blocked until verified. |
| Documents/PDF | active content disabled/quarantined, hidden/split-view text detected, OCR/text divergence flagged, no network/file access during rendering, malicious fixture cannot influence action or index without label/provenance. |
| Cloud/endpoint | public exposure scan, IAM privilege escalation paths reviewed, metadata credential protection, EDR/AV active, isolation drill, offline/immutable backup restore. |
| Incident response | credential revocation, session revocation, agent kill switch, MCP disablement, memory/index rollback, backup restore, timeline reconstruction from logs, postmortem completed. |

### 8.1 Framework coverage crosswalk

Use this to verify the scale is not merely a collection of tips.

| Framework item | Where covered |
|---|---|
| OWASP Web Top 10 2025: Broken Access Control / Security Misconfiguration / Software Supply Chain Failures / Cryptographic Failures / Injection / Insecure Design / Authentication Failures / Software or Data Integrity Failures / Logging and Alerting Failures / Mishandling of Exceptional Conditions | W-AU/W-CL/W-D; universal inventory/network/cloud/IaC; supply-chain and CI/CD controls; W-D and W-ID; W-IN; threat modeling/W-AV business logic; W-ID; secure SDLC/artifact signing; logging/metrics/IR; W-D8 plus fail-closed verification. |
| OWASP API Top 10 2023: BOLA, broken authentication, object-property authorization, resource consumption, function-level authorization, sensitive business flows, SSRF, misconfiguration, inventory, unsafe API consumption | W-AU1–W-AU7, W-ID, W-IN/W-AV, SSRF/egress controls, cloud/IaC baseline, inventory, webhook/third-party controls and verification matrix. |
| OWASP LLM Top 10 2026: prompt injection, sensitive disclosure, excessive agency, supply chain, data/model poisoning, unbounded consumption, misinformation, hidden context, vector/embedding weaknesses, improper output handling | A-T/A-P/A-G/A-M/A-R/A-O, P1–P12, supply-chain/CI controls, budgets/rate limits, provenance and output verification. |
| OWASP Agentic Top 10 2026: goal hijack, tool misuse, identity/privilege abuse, agentic supply chain, unexpected code execution, memory/context poisoning, insecure inter-agent communication, cascading failures, human-agent trust exploitation, rogue agents | A-T, A-G, A-M, A-R, A-I/A-C, A-X; exact approvals and immutable lineage address human trust/forensics; kill switch/attestation address rogue agents. |
| MCP-specific risks: tool poisoning, rug pull, shadowing, confused deputy, exfiltration via legitimate channels, over-scoped tokens, tampering/replay, sandbox escape | A-M1–A-M10 plus A-G3–A-G7 and endpoint/network sandbox controls. |
| File/document threats: parser exploit, active content, SSRF/local-file read, bombs, CDR, PDF split-view/hidden prompt carrier | W-F1–W-F6 and P1–P12. |
| NIST SSDF: prepare organization, protect software, produce well-secured software, respond to vulnerabilities | universal baseline, threat modeling/secure SDLC, supply-chain/verification gates, incident response/metrics. |
| CISA Zero Trust pillars: identity, devices, networks, applications/workloads, data + visibility/automation/governance | identity/authorization, endpoint/SaaS, network segmentation, cloud/container/workload controls, data/crypto, logging/metrics/governance. |
| MITRE ATT&CK/ATLAS | use for adversary behavior mapping and detection use cases; ACS deliberately remains control-oriented rather than a procedure manual. |

If a future framework adds a category, add it first as an attack-catalog row, then map deterministic controls and at least one negative test. Do not add a control name without evidence.

---

## 9. Incident response — condensed playbooks

### 9.1 Universal first hour

1. **Declare severity/owner.** Record time, scope, evidence, affected identities/data/systems.
2. **Contain without destroying evidence:** isolate host/agent/workload, disable tool/integration, block egress, revoke sessions/tokens/keys, suspend automation.
3. **Preserve:** immutable logs, diffs, prompts/messages metadata, tool invocations, hashes, snapshots, memory/RAG versions, cloud audit trails.
4. **Assess blast radius:** credentials/data reachable, actions taken, downstream propagation, persistence mechanisms, supply-chain exposure.
5. **Eradicate/recover:** patch or remove cause, rotate secrets, restore clean artifacts/backups, rebuild rather than clean where practical.
6. **Validate:** negative tests pass, monitoring improved, users notified as required, exception/risk register updated, postmortem action owners/dates.

### 9.2 Prompt-injection / agent compromise

- Stop the session/agent; disable high-risk tools and outbound network.
- Do not continue in the same context. Treat memory, rules, tool outputs, and workspace changes as tainted.
- Roll back file/config/dependency/memory/RAG changes to known-good versions.
- Revoke/rotate every credential the agent could access; inspect logs for unusual destinations/calls/data volume.
- Identify entry surface (document, issue, webpage, tool result, MCP metadata, memory) and quarantine source/content.
- Add regression fixture, adjust least privilege/egress/policy gates, then restart in a clean isolated session.

### 9.3 Website/API compromise

- Snapshot logs/state; block attacker infrastructure/rules; activate WAF/CDN/rate controls as temporary containment only.
- Revoke sessions/tokens/keys; force reauthentication for affected privileged users.
- Patch root cause; remove persistence; rotate secrets; audit data access/modification/export.
- Restore clean build/backup if integrity is uncertain; verify with security regression tests before reopening.
- Notify users/regulators/partners where applicable; document timeline and control gaps.

### 9.4 Supply-chain / CI/CD compromise

- Freeze builds/deployments and package publishing; revoke CI/CD/registry/cloud credentials.
- Identify exact malicious versions/commit/provenance and every artifact/environment that consumed them.
- Remove or pin known-good versions; invalidate caches/runners/artifacts; rebuild in isolated trusted environment.
- Inspect install-time/runtime behavior and secret exposure; rotate anything reachable.
- Require provenance/signature verification and dependency intake review before restoring automation.

---

## 10. Priority implementation plan

### First 48 hours — critical containment

1. Inventory users, services, agents, MCP servers, extensions, API tokens, secrets, production access, public endpoints, uploads/renderers, data stores.
2. Enforce MFA/passkeys for admins; remove shared/dormant accounts; revoke long-lived broad tokens.
3. Move secrets to a manager; scan code/logs/config; rotate exposed secrets.
4. Block agent access to production credentials, SSH keys, `.env*`, browser profiles, and unrestricted network; enable manual approvals/sandbox.
5. Disable auto-install/auto-accept for tools/packages/MCP/extensions; create approved roster.
6. Confirm backups exist, are offline/immutable, and one restore works.
7. Turn on central audit logs for identity, cloud, repo, CI/CD, web, agent/tool invocations.

### First 2 weeks — baseline

1. Implement/verify authz tests, parameterized queries, output encoding, CSRF/CSP/CORS, rate limits, secure cookies, OAuth/JWT validation.
2. Add CI gates: secrets, dependencies, IaC/container, SAST, tests, branch protection/CODEOWNERS.
3. Sandbox file/render workers with no network/secrets and hard resource limits; add upload validation/scanning.
4. Create agent policy: lethal-combination rule, tool allowlist, exact approvals, egress destinations, logging, memory rules, prompt-injection incident steps.
5. Add PDF/document pipeline scans and hidden/split-view fixtures.
6. Configure DMARC/SPF/DKIM, phishing reporting, payment/privilege out-of-band verification.

### First 30–90 days — hardening and verification

1. Move high-risk credentials to OIDC/JIT/ephemeral access; enforce explicit-deny cloud guardrails.
2. Deploy provenance/SBOM/artifact signing and dependency cooldown/curated feed.
3. Implement per-action policy enforcement, agent budgets/circuit breakers/kill switch, MCP definition pinning.
4. Build continuous negative security tests and adaptive prompt-injection corpus; run restore and incident drills.
5. Measure level by domain; remediate caps before adding features or autonomy.

---

## 11. Compact control checklist

Use this as a yes/no audit. “Yes” requires proof, not intention.

### Website/application

- [ ] Inventory + threat model current.
- [ ] Passkeys/phishing-resistant MFA for admins; strong recovery.
- [ ] Object/property/function authorization enforced server-side and negative-tested.
- [ ] Strict schemas; parameterized queries; no shell/eval/native deserialization of untrusted data.
- [ ] XSS output encoding + sanitizer + strict CSP; CSRF tokens; restrictive CORS; exact WebSocket origins.
- [ ] Security headers/cache correctness; no sensitive shared-cache entries.
- [ ] Uploads validated/scanned; renderers sandboxed with no network/secrets/file access.
- [ ] SSRF/egress denied by default; metadata/private ranges unreachable.
- [ ] Rate/cost/query/upload limits; DDoS/CDN and incident path.
- [ ] Secrets in manager; no secrets in URLs/logs/code/prompts; rotation tested.
- [ ] Cloud/IAM least privilege + explicit denies + IaC scan/drift detection.
- [ ] SBOM/provenance/artifact signing; dependency/CI/CD controls.
- [ ] Central tamper-resistant logs; alerts tested.
- [ ] Immutable/offline backups; restore timed and current.

### Agent/IDE/document pipeline

- [ ] No A+B+C lethal combination without deterministic per-action authorization and human approval.
- [ ] Model output treated as untrusted; strict schemas; no raw execution; sink-specific encoding.
- [ ] No secrets in prompts/hidden context/memory/tool descriptions.
- [ ] Tools minimal/granular/scoped; exact approval binding; JIT credentials; budgets/circuit breakers.
- [ ] MCP roster reviewed/pinned/isolated; definitions hashed; re-consent on change; full logs.
- [ ] Agent runtime sandboxed; no home/prod credentials; egress allowlist; manual permissions.
- [ ] Rules/skills/hooks/workspace config treated as executable security-critical code.
- [ ] Issues/PRs/docs/webpages/logs/tool outputs treated as untrusted; poisoned sessions reset/rolled back.
- [ ] Memory writes controlled, segmented, expiring, provenance-tagged, rollbackable.
- [ ] RAG tenant access enforced inside retrieval; embeddings protected; poisoned entries removable.
- [ ] Markdown images/link previews/iframes not auto-fetched or strictly proxied/allowlisted; control characters stripped.
- [ ] Multi-agent identity, signed/typed/anti-replay communication, attested registry, kill switch.
- [ ] PDF/document pipeline includes quarantine, active-content scan, sandboxed extraction, hidden-text/split-view detection, provenance labeling.
- [ ] Canary/adaptive red-team fixtures pass in CI/release gates.

---

## 12. Core references

Use these as canonical sources; re-check versions periodically.

1. OWASP Top 10 2025 — https://owasp.org/projects/top-ten  
2. OWASP ASVS 5.0 — https://asvs.owasp.org/  
3. OWASP API Security Top 10 — https://owasp.org/projects/api-security-project  
4. OWASP Cheat Sheet Series — https://cheatsheetseries.owasp.org/  
5. OWASP Top 10 for LLM Applications 2026 — https://genai.owasp.org/top-10-for-llm-applications-2026/  
6. OWASP Top 10 for Agentic Applications 2026 — https://genai.owasp.org/top-10-for-agentic-applications-2026/  
7. OWASP MCP Security Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html  
8. OWASP Secure Coding with AI — https://cheatsheetseries.owasp.org/cheatsheets/Secure_Coding_with_AI_Cheat_Sheet.html  
9. Model Context Protocol security guidance — https://modelcontextprotocol.io/  
10. NIST SSDF SP 800-218 — https://csrc.nist.gov/pubs/sp/800/218/final  
11. NIST AI 100-2e2025 adversarial ML taxonomy — https://csrc.nist.gov/pubs/ai/100/2/e2025/final  
12. NIST SP 800-63B-4 digital authentication — https://pages.nist.gov/800-63-4/sp800-63b.html  
13. MITRE ATT&CK — https://attack.mitre.org/  
14. MITRE ATLAS — https://atlas.mitre.org/  
15. CISA Secure by Design — https://www.cisa.gov/securebydesign  
16. CISA Zero Trust Maturity Model — https://www.cisa.gov/resources-tools/resources/zero-trust-maturity-model  
17. CISA #StopRansomware Guide — https://www.cisa.gov/stopransomware/ransomware-guide  
18. CISA phishing-resistant MFA / phishing guidance — https://www.cisa.gov/  
19. CIS Critical Security Controls — https://www.cisecurity.org/controls  
20. SLSA — https://slsa.dev/  
21. OAuth 2.0 Security BCP RFC 9700 — https://www.rfc-editor.org/info/rfc9700/  
22. VS Code Workspace Trust and secure AI development — https://code.visualstudio.com/docs/editing/workspaces/workspace-trust and https://code.visualstudio.com/docs/agents/run/security  
23. GitHub Actions security — https://docs.github.com/en/actions/concepts/security/script-injections  
24. Google SAIF — https://saif.google/secure-ai-framework  

---

## 13. Final rule

If a control depends on a model, user, reviewer, or operator “not being fooled,” it is a detection or usability layer, not the enforcement boundary. Put the boundary where it cannot be talked past: IAM, database, network, sandbox, cryptographic verification, deterministic policy engine, physically separate environment, or revoked credential.
