# Target architecture

**Accepted direction, 30 December 2026.** [Current implementation](../../ARCHITECTURE.md) and [milestones](../../ROADMAP.md) distinguish shipped behaviour from proposed interfaces. The following names describe responsibilities. They do not prescribe a crate per box.

## Dependency direction

```mermaid
flowchart TD
    Clients["CLI, desktop and hooks"] --> API["Public contracts"]
    API --> Mapping["Contract mapping"]
    Mapping --> Use["Application workflows"]
    Use --> Domain["Pure domain model"]
    Use --> Ports["Owned interfaces"]
    Ports --> Domain
    Adapters["Git, storage, clock and providers"] --> Ports
    Analysis["Compiled analysers"] --> Domain
    Domain --> Decide["Evidence and policy decisions"]
```

Arrows show dependency direction. The application owns the interfaces it needs. At startup a composition function provides concrete adapters. Keep public DTOs at the boundary, with explicit mappings between DTOs and internal types. The existing engine can host these modules. Extract a crate when it would enforce a useful boundary or improve build isolation.

## The domain contract

| Input or result | Responsibility |
| --- | --- |
| Selection | Distinct requested identities, resolved items and an explicit outcome for each missing identity. Discovery may legitimately be empty. |
| Subject | Stable item ID, source identity, resolved revision, file digest and effective settings. File evidence and configuration-sensitive approval can have different scopes. |
| Observation | Typed fact with source location, confidence, analyser version and provenance. Distinguish declared, inferred and guest-observed capabilities. |
| Evidence set | Original severities, unresolved facts, typed gaps, trial results, dependency freshness and provider completion records. |
| Review status | Distinguish unrequested, confirmed, partial, unavailable and refused. Cache use and model changes are independent attributes. |
| Effective policy | Trusted inputs in precedence order, mandatory checks, protected restrictions, grant scope, fingerprint and applied exceptions. |
| Decision context | Operation, mode, explicitly supplied time and available authority. Pass a clock value into evaluation. |
| Decision result | Original evidence, effective findings, completeness, reasons, eligibility and required confirmations. Preserve all reasons even when a stronger outcome determines display. |

`decide(evidence, policy, context)` is deterministic. The workflow gathers inputs, runs checks and commits permitted actions. A decision function cannot open files, read the system clock, contact a provider or display a prompt.

## Planning and applying an installation

```mermaid
flowchart TD
    Select["Resolve requested items"] --> Complete{"All required items present?"}
    Complete -->|No| Stop["Report gaps and stop"]
    Complete -->|Yes| Analyse["Capture bytes and collect evidence"]
    Analyse --> Need{"Fresh external data required?"}
    Need -->|Yes| Consent{"Matching authorisation?"}
    Consent -->|Yes| Check["Run requested check"]
    Consent -->|No| Gap["Record missing evidence"]
    Need -->|No| Decide["Evaluate evidence and policy"]
    Check --> Decide
    Gap --> Decide
    Decide --> Eligible{"Eligible in this mode?"}
    Eligible -->|No| Refuse["Report refusal"]
    Eligible -->|Yes| Plan["Show plan and obtain required consent"]
    Plan --> Verify{"Plan still valid?"}
    Verify -->|No| Replan["Stop and replan"]
    Verify -->|Yes| Apply["Consume once and record outcome"]
```

1. **Resolve.** Pin the source, retain the exact bytes selected for analysis and account for missing IDs. Reconcile results against the request generation in the UI.
2. **Collect.** Reuse compatible observations. For a fresh send, check the operation, recipient, content and allowed payload before dispatch. A paid comparison never grants permission to review source files later.
3. **Decide.** Evaluate mandatory coverage separately from severity. An exception affects only its covered finding. Use the [action matrix](../reference/contracts.md) for user-visible behaviour.
4. **Apply.** Bind the plan to the subject, effective policy and relevant evidence. Check expiry, input changes and new restrictions at the transaction boundary. Consume once. A changed input triggers a new plan and any newly required consent.
5. **Recover.** Record whether work occurred. On an ambiguous response, direct the user to the job or history where possible. Do not retry side effects automatically. Retain the recovery copy until its lifecycle permits deletion.

### Example

A user reviews version A of a skill online. Later the same directory contains version B. The item ID still identifies the row, while its content digest has changed. A refresh marks the previous assessment stale. Planning installation of B can perform offline analysis. Sending B requires authorisation for that provider and operation. If mandatory evidence is missing, unattended installation stops. Earlier observations remain attributable to A.

## Extension and storage boundaries

| Boundary | M8 | Later scope |
| --- | --- | --- |
| Agent | Exhaustive, compiled capability and location mapping | Additional adapters with contract tests |
| Analysis | Reuse parsed data across registered rules | M9 shared semantic facts and versioned capability catalogue |
| AI | Existing provider behind separate transport, security review and usefulness interfaces | M10 explicitly selected local provider and independent evaluation |
| Storage | Versioned interfaces, migration fixtures and recovery tests | M9 SQLite for new metadata and indexes. Recovery files and guest images stay on disk. |
| Audit | Define decision evidence and redaction | M9 local append-only security history, M11 optional export |
| Platform | Keep the core buildable on macOS and Linux | M11 close agent and platform coverage gaps |

Recovery history answers how to reverse an action. Audit history answers why it was allowed. Record scanner, rule, policy and schema versions, subject identity, coverage, model and prompt versions, lookup time, exception scope and decision reasons. Prefer digests, counts and references. Keep credentials, raw prompts and source contents out of the default record. Define retention before enabling collection. External answers may change, so historical explanation must survive without repeating a provider call.

See [decisions](../decisions/README.md) for alternatives and [threat model](../../THREAT_MODEL.md) for residual risks.
