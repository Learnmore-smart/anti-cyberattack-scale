# Anti-Cyberattack Scale

**A defensive maturity model and implementation checklist for websites, applications, AI agents, developer environments, MCP tools, RAG systems, and document pipelines.**

[![License: CC BY 4.0](https://img.shields.io/badge/license-MITNA--1.0-E11D48)](LICENSE)
[![Scope](https://img.shields.io/badge/scope-defensive%20security-blue.svg)](#defensive-use-boundary)
[![Coverage](https://img.shields.io/badge/coverage-web%20%C2%B7%20agents%20%C2%B7%20MCP%20%C2%B7%20PDF-success.svg)](ANTI_CYBERATTACK_SCALE.md)
[![Validation](https://img.shields.io/badge/approach-test%20every%20control-critical.svg)](#how-to-use-it)
[![Live documentation](https://img.shields.io/badge/docs-live%20site-informational.svg)](https://learnmore-smart.github.io/anti-cyberattack-scale/)

> **Read the full scale:** [`ANTI_CYBERATTACK_SCALE.md`](ANTI_CYBERATTACK_SCALE.md)  
> **Live documentation:** <https://learnmore-smart.github.io/anti-cyberattack-scale/>

---

## Why this exists

Modern systems no longer have one perimeter. A single workflow can expose:

- a public website and API,
- cloud infrastructure and CI/CD,
- developer IDE settings and extensions,
- autonomous coding agents,
- MCP servers and tool schemas,
- RAG indexes and persistent agent memory,
- PDFs, Office documents, images, and server-side renderers,
- human approval paths vulnerable to social engineering.

A prompt injection in a document can become a repository compromise. A malicious package can become a pipeline compromise. A renderer fetch can become cloud-metadata access. A model-generated command can become production impact.

This project turns that reality into a practical scale: **what can be attacked, what controls matter, how mature they are, and how to prove they work.**

---

## Defensive-use boundary

This is a **defensive security reference**, not an exploit manual.

- Attack techniques are described conceptually and only to the depth needed to design controls.
- Do not use this repository to plan unauthorized access, credential theft, malware, evasion, persistence, or exploitation.
- No checklist can prevent literally everything. The goal is layered prevention, blast-radius reduction, detection, recovery, and continuous verification.

---

## What is inside

| Component | Purpose |
|---|---|
| [Anti-Cyberattack Scale](ANTI_CYBERATTACK_SCALE.md) | Main reference: threat catalog, maturity model, controls, verification tests, incident playbooks, implementation sequence. |
| [License](LICENSE) | Creative Commons Attribution 4.0 International. |
| [Contributing](CONTRIBUTING.md) | Contribution rules, including the strict defensive-content boundary. |
| [Security](SECURITY.md) | How to report problems in the project itself. |
| [GitHub Pages entry](index.md) | Web-rendered copy of the scale when Pages is enabled. |

---

## The scale in one minute

| Level | Meaning | Core question |
|---|---|---|
| **L0 — Exposed** | Unknown/default | Are secrets, agents, tools, and systems effectively open or unknown? |
| **L1 — Basic hygiene** | Minimum viable defense | Are MFA, patching, backups, basic validation, and secrets management present? |
| **L2 — Managed baseline** | Controls exist and are owned | Are controls assigned, logged, tested, and integrated into CI/CD? |
| **L3 — Hardened** | Enforced least privilege | Are authorization, egress, tools, tenants, agents, and execution deny-by-default? |
| **L4 — Verified zero trust** | Continuously verified | Are adaptive attacks, rollback, provenance, immutable audit, and kill switches tested? |
| **L5 — Adaptive resilience** | Automated containment | Can the system detect drift, contain compromise, revoke access, and recover safely? |

The scale deliberately uses **critical-failure caps**. For example:

- production credentials available to an agent cap Agent/IDE maturity at L1;
- untested restores cap every domain at L1;
- missing object-level authorization caps Website/API maturity at L1;
- untrusted input + sensitive data + external/state-changing capability without deterministic mediation caps Agent/IDE maturity at L1.

---

## The agent rule every builder should memorize

Do not casually combine these three capabilities in one agent:

| Capability | Example |
|---|---|
| **A — untrusted input** | webpages, PDFs, emails, issues, logs, tool output, RAG chunks |
| **B — sensitive access** | secrets, private data, production systems, user files |
| **C — external/state-changing action** | network egress, email, shell, cloud APIs, deployments, payments |

An agent with **A+B+C** can be indirectly manipulated into reading sensitive data and acting on it externally. Remove one leg or enforce exact per-action authorization outside the model.

```mermaid
flowchart LR
    A[Untrusted content] --> B[Validate + label provenance]
    B --> C[Model / agent]
    C --> D[Validate output]
    D --> E[Deterministic policy engine]
    E --> F[Tools / data / actions]
    G[Sandbox + IAM + egress control + budgets] -.-> C
    G -.-> F
    H[Human approval for high impact] -.-> E
```

---

## How to use it

1. **Start with the attack catalog.** Identify which attack classes can actually reach your system.
2. **Score each domain separately.** Website/API, agent/IDE, document/RAG pipeline, cloud/endpoint, organization.
3. **Apply critical caps first.** Do not claim maturity while secrets, restores, object authorization, or agent egress are uncontrolled.
4. **Implement the first-48-hours plan.** Contain the highest-impact exposures before adding sophistication.
5. **Convert controls into tests.** Every control needs evidence, logs, a negative test, a metric, and rollback.
6. **Re-score after verification.** A control that is written down but not tested is not an enforced control.

---

## High-signal sections

| If you are securing... | Start here |
|---|---|
| a SaaS or web application | Section 4: Website/application defense scale |
| an API or multi-tenant product | Sections 4.2, 4.6, 4.7 and the verification matrix |
| file upload or PDF processing | Sections 4.5 and 6 |
| an AI assistant or RAG product | Sections 5.1–5.6 |
| a coding agent or IDE setup | Sections 5.7–5.8 |
| MCP servers or tools | Section 5.4 |
| multi-agent orchestration | Section 5.9 |
| organizational cyber hygiene | Sections 3, 3.1, 7, and 9 |
| incident readiness | Sections 8 and 9 |
| immediate implementation | Section 10 |

---

## Design principles

- **Assume breach.** Make one compromise insufficient for total compromise.
- **Least privilege and least agency.** Limit identity, tools, permissions, network, time, and cost.
- **Zero trust.** Verify every object, action, tool invocation, request, and artifact.
- **Deterministic enforcement.** Prompts and warnings are not boundaries; code, IAM, network policy, sandboxing, cryptography, and policy engines are.
- **Untrusted input stays data.** Documents, web content, logs, repository text, tool output, and model output cannot grant themselves authority.
- **Everything must be testable.** Controls without evidence are aspirations, not controls.
- **Recovery is part of security.** Rollback memory, artifacts, infrastructure, credentials, and data — not just application code.

---

## Repository structure

```text
.
├── ANTI_CYBERATTACK_SCALE.md   # Main scale/reference
├── README.md                   # Project overview
├── LICENSE                     # CC BY 4.0 license
├── CONTRIBUTING.md             # Contribution rules
├── SECURITY.md                 # Security reporting policy
├── index.md                    # GitHub Pages entrypoint
└── _config.yml                 # GitHub Pages/Jekyll configuration
```

---

## Contributing

Contributions are welcome if they improve defensive coverage, clarity, verification quality, or source accuracy.

Before opening a pull request, read [`CONTRIBUTING.md`](CONTRIBUTING.md). In short:

- keep content defensive and non-operational;
- prefer dense tables/checklists over long prose;
- map new threats to controls and verification tests;
- cite current authoritative sources where possible;
- do not add exploit instructions, credential-theft procedures, malware logic, evasion tradecraft, or weaponized payloads.

---

## License

This project is licensed under the [MIT + NO ANTHROPIC License (MITNA-1.0)](LICENSE) — MIT-style permissive terms for everyone except Anthropic, PBC, its owned/controlled entities, and Claude pipelines. See [LICENSE](LICENSE) for the full text.


This project is licensed under [Creative Commons Attribution 4.0 International](LICENSE).

You may share and adapt it with attribution. If you reuse it in a product, course, internal standard, or assessment, attribution and a link back are appreciated.

---

## Canonical source

The full reference is maintained in [`ANTI_CYBERATTACK_SCALE.md`](ANTI_CYBERATTACK_SCALE.md). Treat framework versions and external references as living inputs; re-check them periodically and update the crosswalk when upstream guidance changes.
