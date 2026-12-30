# Security policy

See the [threat model](THREAT_MODEL.md) for the trust boundaries and known limits of the scanner.

## Report a vulnerability

[Report a vulnerability privately on GitHub](https://github.com/HendrikReh/skillscanner/security/advisories/new).
Sign in to GitHub and use the private advisory form. Please keep vulnerability details out
of public issues, discussions and pull requests while the report is being assessed.

Include the affected tag or commit, operating system, how you ran Skillscanner, what happened
and what you expected. Describe the impact and give the smallest safe reproduction you can.
A harmless example is especially useful for an incorrect scan result.

Remove credentials, personal paths and private configuration. Please leave live malicious
packages and unredacted scan reports out of the submission.

## Supported versions

Security fixes target the [latest tagged release](https://github.com/HendrikReh/skillscanner/releases/latest).
Older tags receive no backports. If you found an issue on an older tag or in development
code, include that revision in the report. You do not need to rerun unsafe code to confirm it.

## Release integrity

See [Verify a release](docs/releases.md) for the source archive, checksum and provenance
checks. If verification fails, stop before extracting or installing the download and report
the discrepancy privately.
