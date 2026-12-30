# Threat model

Skillscanner helps a user decide whether an agent extension should be available on their machine. Scanning is local by default. Optional checks and trials cross additional trust boundaries. This document distinguishes controls at [fbbde2a](ARCHITECTURE.md) from [planned hardening](docs/architecture/target.md).

## Assets and assumptions

Protect user files, credentials, agent settings, private repositories, review content, paid provider access, decisions and recovery copies. Assume extension authors control names, text, archives, metadata, scripts and declarations. A previously reviewed source can change. A trusted publisher offers provenance, never proof of safe behaviour.

The operating system, trusted scanner build, explicitly chosen Git helper, host configuration and user account are part of the trusted computing base. Same-user socket checks do not isolate mutually hostile programs sharing an account. A local history can be changed by an actor with full account access. The product cannot guarantee protection after host compromise.

## Boundaries and verification

| Boundary | Current control and residual risk | Required verification or improvement |
| --- | --- | --- |
| Folder, archive or Git host → reader | Static reading, bounded trees and Git object access without checkout. Unread content, unsupported code and changing inputs can reduce confidence. | Retain typed coverage gaps, report unresolved selections and test cancellation. |
| Saved Git login → remote | Explicit HTTPS host permission, anonymous default and refusal of authenticated redirects. The configured helper is trusted. | Test redirects, host and port scope, anonymous follow-ups and separation from provider permission. |
| Agent settings → inventory | Discovery reflects agent-specific locations. Extra folders and moved settings can affect coverage. | Report scope changes. Treat project policy as untrusted until explicitly accepted. |
| Report → user or automation | Escaping and masking reduce exposure. Reports can include paths, commands and unrecognised secrets. | Check rendering and redaction with harmless markers. Preserve uncertainty in summaries, JSON and SARIF. |
| App or CLI → service | Private Unix socket, same-user checks and version negotiation. A response can go missing after work starts. | Test dispatch followed by lost response. Classify requests by replay safety. |
| Local evidence → OSV or model | User-requested checks can share package metadata or text. Redaction has limits. Planning may repeat previous lookups. | Bind new transmission to the actual recipient, operation and content. Test with recording fakes. |
| Host → disposable guest → report | VM trials use synthetic material and isolated Linux execution. Guest output is untrusted. Guest behaviour may differ from host behaviour. | Bound and validate observations, test failure handling and preserve unavailable evidence. See [trials](docs/trials.md). |
| Plan → filesystem | Prepared actions are single-use. Settings, eligibility and evidence can change before application. Purge is permanent. | Revalidate at application, test interruption and preserve recoverable state. Require explicit purge confirmation. |
| Build → release | Checksums and provenance connect distributed artifacts to a revision. Trust still depends on the expected source and signing identities. | Follow [release verification](docs/releases.md) and independently review trust-critical changes. |

## Limits and escalation

A pass is conditional on the analysed scope, available checks and effective policy. Findings do not establish intent. Static coverage cannot prove runtime safety. A quiet trial cannot prove it either. Pre-execution hooks depend on the agent invoking them. Watch events can be delayed or missed. Skillscanner does not provide continuous runtime interception, endpoint protection or network enforcement.

Use [private reporting](SECURITY.md) for a suspected vulnerability. Keep sensitive reproductions out of public issues, release notes, fixtures and synchronised tracker data. Public engineering work should describe the required invariant and safe acceptance criteria. Review this document whenever a change introduces a recipient, privilege, storage boundary or new trust assumption.
