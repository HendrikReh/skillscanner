# Experiments

From milestone 0, with cases added for milestone 5. Not product code. They answer one question each and are kept so the answers can be checked again.

| Folder | Question |
| --- | --- |
| [baseline](../docs/development/performance.md) | Can we reproduce the [decision contract](../docs/reference/contracts.md) and offline CLI timings before changing them? |
| `autorun/claude_autorun.py` | What does Claude Code run by itself, can a hook gate a skill, and what switches items off, and which names does a skill have? |
| `autorun/codex_autorun.py` | The same for Codex |
| `gpui-window/` | Does gpui-kit 1.1 handle a large table, background events and hostile text? |

The two scripts run the real agent in a temporary home folder against a fake model server on `127.0.0.1`. They use no
account, token or personal setting. Each hook, server and skill in them only writes its own name to a log.

```bash
python3 experiments/autorun/claude_autorun.py          # all cases
python3 experiments/autorun/claude_autorun.py 08 15    # selected cases
CODEX_BIN=/path/to/codex python3 experiments/autorun/codex_autorun.py
```

**gpui-kit result:** version 1.1.0 builds with Apple's Command Line Tools alone, without Xcode's Metal compiler. A
table with 1,776 rows, events from a plain thread and theme switching all worked. The release build was 18 MB and used
about 90 MB of memory.
