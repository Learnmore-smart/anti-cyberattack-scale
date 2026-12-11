# Contributing

Thank you for helping improve the Anti-Cyberattack Scale.

## Defensive-content boundary

This repository is strictly defensive. Contributions must not include:

- step-by-step intrusion or exploitation instructions;
- credential theft, phishing kit, malware, persistence, or evasion guidance;
- weaponized payloads or copy-paste exploit chains;
- instructions for unauthorized access, destruction, or bypassing controls;
- real secrets, credentials, personal data, or non-public vulnerability details.

Attack concepts may be described only at the level needed to design, implement, and verify defenses.

## What makes a good contribution

High-value changes usually do one or more of the following:

- close a missing defensive coverage gap;
- correct outdated framework/version references;
- make a control more deterministic or testable;
- add a negative test or measurable evidence requirement;
- improve the maturity model, crosswalk, or incident playbooks;
- clarify an ambiguous control without adding operational attack detail;
- improve accessibility, readability, or token efficiency.

## Editorial style

- Prefer concise tables, checklists, and control IDs.
- Avoid marketing language and fear-based claims.
- Do not claim absolute prevention. State residual risk and verification expectations.
- Separate prevention, detection, containment, and recovery.
- Cite authoritative sources when adding framework-specific requirements.

## Pull request checklist

- [ ] The change is defensive and non-operational.
- [ ] New threats are mapped to controls and at least one verification test.
- [ ] Framework/version references are accurate and current.
- [ ] Tables render correctly in Markdown.
- [ ] No secrets, personal data, or real target details are included.
- [ ] The change remains consistent with the maturity scale and critical-failure caps.

## Scope notes

The project prioritizes practical controls for:

- websites, APIs, applications, and cloud infrastructure;
- AI agents, MCP tools, IDEs, coding workflows, and CI/CD;
- document/PDF pipelines, RAG, memory, and output rendering;
- organizational identity, endpoint, email, network, incident, and recovery controls.

Broader domain additions are welcome when they remain actionable and verifiable.
