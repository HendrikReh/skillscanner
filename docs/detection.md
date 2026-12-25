# How well it detects

Measured in December 2026 at the end of milestone 3. A scanner that hides its misses is worse than none, so this page lists
them too.

## What we measured

| Set | Result |
| --- | --- |
| 29 harmless imitations of the attacks in the [plan](../PLAN.md), written by us | All flagged, 17 of them blocked |
| 9 honest items that look similar, written by us | None flagged; one is `incomplete`, because it needs a package |
| 36 ways to run downloaded code in Python under another name | All found |
| Everything installed on the developer's Mac | No `block`. About a third need a `review`, mostly for hooks and servers that start by themselves |

The samples are in [`tests/attacks.rs`](../crates/skillscanner-engine/tests/attacks.rs). Every rule also has a test that
fires and one that must not.

**These numbers flatter the scanner.** We wrote the samples and the rules. For an outside check, we scanned the test skills
that come with [SkillSpector](https://github.com/NVIDIA/SkillSpector) without looking at them first. Only 3 of 17 folders
were flagged. Some of the others are honest or about quality, but several were real misses. We added rules for those, and
now 7 are flagged. That set can't serve as an outside check again.

## What gets past it

- **New wording.** Rules for instructions look for English phrases. Another language or an unusual sentence is not found.
- **Harm that needs understanding.** "Cancel all open orders" may be the purpose of a skill or an attack. Rules can't tell.
- **A description that does not fit the code.** Only the claim to work offline is compared with what the code does.
- **Code that is not read.** Swift, Perl, PowerShell and others are only searched for known patterns. Compiled programs,
  packages and the code of editor extensions are not analysed. The report lists them, and the item is `incomplete`.
- **Code that hides well.** The scanner follows values through a script, but it does not run it. When a script is too
  complex to follow, the report says so.

## Compared with SkillSpector

We ran SkillSpector 2.14.0 on the same samples and on its own, without its language model and without network. They agree
on 50 of 72 items about whether something needs attention. They differ for these reasons:

- **Following data.** We follow a key from where it is read to where it is sent. An API key that goes to its own service is
  fine for us; SkillSpector reports the parts and adds up a score.
- **What starts by itself.** Hooks, servers and permissions weigh more for us, because they act before anyone decides.
- **Declared permissions.** SkillSpector compares a `permissions` list in the skill with the code. The agents we support do
  not read such a list, so we ignore it.
- **Quality.** SkillSpector also reports vague triggers and missing warnings. We leave that to a later milestone.

With a language model, SkillSpector should find more of what needs understanding. We did not test that.
