# Using Skillscanner

Start with the [installation and scan examples](../../README.md#scan-your-mac). The [user guide](https://hendrikreh.github.io/skillscanner/guide.html) covers commands, screenshots and exit codes. A [local copy](../../site/guide.html) is included in the repository.

| Task | Where to look |
| --- | --- |
| Read a result or use automation | [Current decision semantics](../reference/contracts.md#current-behaviour-at-fbbde2a) |
| Check a private repository | [Git login scope](../../README.md#private-repositories) |
| Understand what leaves the machine | [Online checks](../../README.md#what-uses-the-network) and [AI review outcomes](../claude-safeguards.md) |
| Understand a trial | [Isolation and limitations](../trials.md) |
| Understand coverage | [Measured detection results](../detection.md) |
| Verify a download or report a problem | [Verification](../releases.md) and [private reporting](../../SECURITY.md) |

Use `skillscanner scan --offline PATH` for a local scan without external checks. Replace `PATH` with the file or folder to inspect. Review findings and gaps separately. A pass cannot guarantee harmless behaviour.

The [roadmap](../../ROADMAP.md) describes proposed changes. Check the [changelog](../../CHANGELOG.md) before using new behaviour in automation.
