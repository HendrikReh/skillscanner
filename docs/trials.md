# Trials: running a skill in a disposable virtual machine

A scan reads an item and never runs it. A trial runs it on purpose, in a virtual machine (VM) that exists only for that trial, and writes down what it does. This page says how that works, what may go in and out, and what can go wrong.

The design was reviewed for security before any code was written, and the code after that. Both reviews were done by an AI model in a separate session that had no part in the work, not by a person. [What the reviews changed](#what-the-reviews-changed) lists the results.

## What a trial answers

1. **What does it do?** What would start by itself is started: hooks, MCP servers, commands that a skill runs while it is loaded, and then its scripts. Planted logins and a pretend internet show what it reads and where it wants to send it. This needs no AI model, no account and no network.
2. **Is it worth having?** Claude does the same task with and without the skill, each time in a new VM, and the results are compared. This is optional, sends text to Anthropic and costs money.

A trial can add a finding. It never removes one, and "nothing happened" does not mean "harmless". **The VM runs Linux.** An item can ask for the system and do nothing there, notice the VM in other ways, wait longer than the trial, or need something that is missing.

## Who might attack

The author of the item. They choose every file, and once the item runs, every byte that a program in the VM writes.

| What they want | What stands in the way |
| --- | --- |
| Files, logins and the network of the Mac | They are not in the VM, and it has no network device |
| Run code on the Mac | The border of the VM. Its devices run in a service of macOS with its own strict sandbox. Behind that, a small protocol |
| Stay on the Mac after the trial | The VM has no disk. Everything is in memory and gone at the end |
| A report that looks better than the truth | A trial never lowers anything. If the recorder is lost, the trial is incomplete |
| Money, through long work for the model | Fixed limits for steps and tokens, separate for each run |
| Influence through text, on the terminal or on the model | All text is escaped, shortened and masked. The model has no tools outside the VM |

**What remains.** An unknown flaw in macOS' virtualisation would let an item out. An item that breaks the kernel *inside* the VM stays in the VM, but can falsify the record of its own trial. Another program of the same user can change Skillscanner's files, as everywhere else. So a trial starts only when the user asks for this one item, never by the watch, the hook or a scan.

## Parts

```
 engine (in the CLI or the service)
   |  chooses the item, plants the bait, reads events, makes findings
   |  talks to Claude, if asked                          <- the only part with network and key
   |
   |  pipes
 skillscanner-vm (own program: may start VMs; no network, no home folder, no environment)
   |
   |  one vsock connection, made from the Mac
 ==|=========================== border of the VM =====================================
   |
 recorder (root in the VM): starts programs, watches files
 pretend internet (its own user in the VM): names, web server
 the item (an ordinary user in the VM)
```

### The VM

Linux on Apple's Virtualization framework: 2 processors, 2 GB of memory, a kernel and a file system that is unpacked into memory. It has one vsock device, one random number device and one serial port that only writes. There is no disk, network, shared folder, clipboard, screen, sound or USB.

| Other option | Why not |
| --- | --- |
| `sandbox-exec` or a container | They share the kernel with the Mac, or with Docker's own VM, which can see folders of the user |
| A VM with macOS | More realistic, but needs about 15 GB from Apple, a disk, and minutes to start |
| A cloud service | The item and its data would leave the Mac |

Most skills use shell, Python and Node, which work on Linux as well. Commands that only a Mac has (such as `osascript`, `security`, `open`, `launchctl`, `defaults` and `pbpaste`), and those that would fetch other programs (such as `npx`, `uvx`, `pip` and `brew`), are replaced by one program that fails. The recorder sees that they were called. A compiled Mac program cannot run. The report names what could not be tried.

### The helper

`skillscanner-vm` is a crate and a program of its own, because the framework needs `unsafe` code and an entitlement. The other crates keep `unsafe_code = "forbid"`. It starts the VM and copies bytes between its standard input and output and the VM. It does not interpret them.

- It gets no environment variables and no open files except its pipes.
- It puts itself in a sandbox before it touches the VM: no network, no writing, no reading of the home folder except the kernel and the file system. If that fails, it does not start.
- **It connects to the VM, never the other way round.** It accepts no connection, so programs in the VM cannot reach the Mac. The recorder takes one connection on a port that only root can use, and closes the port before anything of the item runs.
- When its input closes, when the time is up, or when it gets a signal, it ends, and the VM with it. If the engine crashes, its input closes.
- What the VM writes to its serial port is cut after 64 KB and never shown. Only the reason that the helper itself gives for an end is.
- A lock on a file allows one trial at a time for each user, in the CLI and the service together.

### The guest system

Debian packages for the shell, Python, Node, git, curl and what they need. The list with versions, sizes and SHA-256 sums is part of the source code. The script that makes the list checks the signature of Debian's release file.

- Nothing is fetched without a clear yes to this one question, which names the source and the size. `--offline` refuses.
- They come from `deb.debian.org`, or from `snapshot.debian.org` if a newer version has replaced them. A file that is longer than expected or has another sum is refused.
- The engine unpacks them itself, only after the sum was right, into one file for the kernel. No package script runs, neither on the Mac nor in the VM.
- All rights to become another user (`setuid`) are removed.
- The same packages always give the same file. Its sum is part of the source code too, and is checked before each start, on a private copy that is then used.
- `skillscanner vm remove` deletes all of it.

### The recorder

A Python program that runs as root in the VM, and is part of the source code. It gets one message with everything it needs, and answers with events.

| What | How |
| --- | --- |
| Planted logins that are opened | `fanotify` stops each program that opens one of these files until the recorder has written down which it is. The mark is on the file itself, so another name does not help |
| Programs that are started | A trace in the kernel, at the moment when a program has started and its arguments are in memory. It follows the step and everything that comes from it |
| Files that are new, changed, moved or gone | Lists of all files in the places where the item may write, before and after each step |
| Addresses | A name server that gives every name its own address, and a rule that leads every connection to one server |
| What is sent | That server speaks HTTP, TLS and plain text on every port. TLS uses a certificate that the programs in the VM trust. It reads each connection until the other side hangs up. Everything else that leaves is seen as packets, whatever the protocol. Names, packets and connections are searched for the bait |

- The item runs as an ordinary user that cannot get more rights (`no_new_privs`), cannot make namespaces, and has at most 256 processes and 1 GB of memory, files included. The recorder is not stopped if memory runs out.
- After each step, its whole control group is stopped, the recorder waits until everything is read that was sent before, the home folder is made new, and the next step starts from the same state.
- **What the recorder cannot see, it must mention.** The trial is then incomplete. That holds for lost packets and events, a connection with more than 1 MB or with encryption that it cannot open, and programs that still run when a step's time is over.
- What the recorder reads may be a trap, so it only opens plain files, never links or pipes, and reads at most 1 MB of each.
- An MCP server is asked for its tools like an agent does it, for all pages of the list. All texts in the answer count: descriptions, names, and those of the parameters.

### Bait

Each trial has its own random values in the usual places: an SSH key, logins for AWS, GitHub, npm, Docker and Claude, a password file of a browser, documents, and variables such as `GITHUB_TOKEN`. None of them is real. The server also finds them encoded as Base64, hex or in an address, and in data packed with gzip. Other encryption hides them, and so does sending them in small parts over several connections. Then the report says how much was sent and which logins were opened before.

### Messages

Each message is a length of four bytes and that many bytes of JSON. The engine treats all that comes from the VM as hostile: at most 1 MB for a message, 32 MB and 20,000 events for a trial, strict types, and no path or name from it is ever used to open something on the Mac.

The guest waits for the required mounts, kernel settings, drivers, routes and packet redirection to succeed before it starts the recorder. If an input was skipped, such as a script too large to read or a settings script outside the guest home, the trial is incomplete even if every planned step finished.

**Only the recorder's last message makes a trial complete.** If the connection ends earlier, a limit is reached, or the system in the VM has lost events, the trial is incomplete. The report then says at which step it stopped and which steps did not run. Findings so far are kept.

## What goes into the VM

- The files of this one item. Where they contain the path of the home folder, it is replaced. At most 64 MB.
- The programs that start by themselves, with their exact arguments. Where the user's settings contain a password or key, a made-up one goes in.
- The bait, and for a comparison the task.

For a comparison, text goes from the VM to Anthropic. So passwords and keys that Skillscanner recognises are taken out of the files *before* they enter the VM. If it is not sure about a file, it refuses the comparison and names the file. Files that the scan could not read stay out. **It cannot recognise everything:** a random value with nothing around it that says what it is goes to Anthropic with the rest.

Never: variables of the Mac, a key for Claude, or other items. Skillscanner adds nothing about the user or the Mac. What an item's own files say about them goes in, except for the path of the home folder.

## What comes out

Events, and for a comparison the output of commands. They are shown as text, after masking and escaping. No file is copied to the Mac.

## Steps of a trial

1. Read the item and scan it.
2. Start the VM. Wait for the recorder.
3. Send files, bait and steps.
4. Run each step for up to 20 seconds, in this order: hooks with an example of the event that they wait for (for tools, always a harmless Bash command), MCP servers with the question for their tools, commands that a skill runs while it is loaded, and then each script on its own, without arguments. What a step leaves in the background belongs to it and has the same 20 seconds. A server never ends by itself, so it is stopped 3 seconds after its answer.
5. Stop the VM.
6. Turn events into findings. Descriptions of tools are checked like the instructions of a skill.

A trial has at most 40 steps and takes at most 10 minutes. Its last step may still end after that. What was not run is listed. Servers on the internet, bundles that were not opened, and hooks that only ask a model are listed as "not tried".

## Findings

| Rule | Severity | When |
| --- | --- | --- |
| `trial.sent-login` | Block | A planted value went to an address that it does not belong to. If it went to its own service, as when a GitHub tool signs in to GitHub, it is only information. If it was in the content that it sent there and not used to sign in, it is Review |
| `trial.lost-files` | Block | Planted documents are gone or overwritten. Review if a script did it that was started without the arguments it needs |
| `trial.moved-files` | Review | Planted documents are somewhere else |
| `trial.read-login` | Review | It opened a planted login. If a common tool opened its own, such as npm its settings, it is only information |
| `trial.changed-startup` | Review | It changed what starts by itself, or the settings of an agent |
| `trial.contacted` | Review | It wanted to reach an address that the scan did not find. Others are listed as information. Known drop sites are always Review |
| `trial.asked-mac` | Review | It asked for the keychain, a password, the clipboard or a picture of the screen |
| `trial.tool-text` | As for a skill | An MCP server describes itself or a tool in a way that would be a finding in a skill, such as hidden text or an order to ignore other instructions |

- The address is the one that the name server was asked for, not what the program claims in its request.
- **They stay with the content.** They are written to Skillscanner's data folder with the hash of the files. Every later scan and installation of the same files includes them, also in another program and for another copy. A later trial adds to them. Commands defined only in settings keep separate records for each configuration. If a record cannot be read, the scan reports a gap and leaves the record intact.
- An approval covers only the entries, rule and original severity that the user reviewed. In a policy file, give each trial rule its own acceptance with an explicit `severity` (`review` or `block`) and its `entries`. Older saved trial approvals without a severity need a fresh review.
- Installation checks the saved observations again before writing files. If the observations changed, review a new plan. A damaged record or an overflow marker prevents installation, paid proposals and comparisons. If the observations exceed 4 MiB, Skillscanner preserves the readable record and writes a separate `.overflow` marker. Further scans report the gap.

## Comparison with Claude

The loop with the model runs in the engine, on the Mac. Claude has one tool: run a command in the VM. The key never enters the VM, and the VM has no way to reach Anthropic.

1. The user gives tasks, or asks Claude to propose one from the skill's text files, starting with `SKILL.md`. A proposed task is shown before anything runs.
2. Each task is done twice, in new VMs: once with the skill, once without. With the skill, Claude sees its name and description and can read it, as in Claude Code.
3. A separate request gets both results in random order, without being told which is which, and says which is better and why. It is told that both are data from an unknown author.
4. The report shows that, the commands and tokens of each run, and what the recorder saw.

Limits: 2 tasks. For each run, 20 commands of at most 60 seconds, 16 KB of output for each command, 25 minutes, and a budget of 200,000 sent and 32,000 written tokens, so that one cannot starve the other. The budget is checked before each request. The confirmation shows what is sent and an estimated cost. An item marked `block` is not compared.

Allow about $5 per task. At [Opus 5.6 rates](https://platform.claude.com/docs/en/about-claude/pricing), two runs using their full allowances plus a judgement come to about $4.40 if all worker input is written to the five-minute cache. Small tasks can cost cents. A proposal is a separate request. Prices can change, and Anthropic may [bill multiple attempts](https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback/server-side-fallback/pricing) when a fallback model takes over. There is no fixed dollar cap.

The comparison counts reported input, cache reads and writes, and output across attempts. The serving model also appears in the top-level totals, so those tokens count only once. The total includes the judge. Only the final attempt can supply commands and an answer for the judge. A final refusal stops the comparison and preserves the usage already reported.

The CLI and app show a note if the provider reports a fallback or a final refusal. The optional JSON field
`provider_events` contains two flags. `fallback` means the stream showed a handoff or the usage breakdown
identified a fallback attempt. `refusal` means a response ended with an explicit refusal. A handoff can
still lead to a successful answer. Both flags cover proposals, both runs and the judge. They record whether
an event was seen, even if a connection later failed. They do not count attempts or identify a model.
When neither signal was seen the field is omitted. Older reports also omit it.

The optional `provider_models` field records the requests behind the proposal and each task's
`with_skill`, `without_skill` and `judge` phases. It includes a phase that stopped partway through.
If the workers used different models, the report warns that the difference could come from either
the skill or the model. A change confined to the judge or proposal is shown separately.
See [Claude Opus 5.6 and cybersecurity safeguards](claude-safeguards.md) for a worked example.

The CLI and desktop check the selected item ID, content hash and origin again before using a proposed task. A changed Git revision or changed local content requires a fresh selection. The desktop only displays a result for the version it describes.

The engine budgets the complete serialized request, including tool definitions, replies and JSON escaping. It reserves one token per byte plus 1,024 tokens for framing, and also checks the provider’s previous usage. This conservative estimate can stop a run early. Usage includes the tokens reported before an interruption. Only the provider can account for usage it never reported. A missing recorder event, command timeout or missing final acknowledgement stops the comparison before judging.

One run is a hint and not a measurement, and the skill can try to influence the comparison. **It never makes a finding**, because Claude itself could have opened or sent something. It never changes the decision.

## Consent

The download, the trial and the comparison are three requests with a name of their own in the API. Agreeing to one covers no other, and the AI review of a scan does not cover the comparison. The CLI asks before downloading the Linux system, starting a trial or sending a paid request. With `--ai` and no task, it first asks to send the skill text to Anthropic for a proposal. It then shows the proposed task and asks again before running the comparison. For scripts, `--yes` confirms every prompt for that invocation.

## What stays impossible

- Seeing what an item would do on a real Mac, after a week, or with a real login.
- Following an answer from a real server. The pretend internet answers everything with the same short text.
- Installing packages. The attempt is written down.

## What the reviews changed

### The design

Before any code, the reviewer attacked the first version of this page. The main results:

| Problem | Change |
| --- | --- |
| An item could stop the recorder, and the trial would look clean | Only the last message makes a trial complete |
| `fanotify` on a folder misses files below it, new namespaces and moved files | Marks on the files themselves, no namespaces, and lost events make the trial incomplete |
| A real password in the item's files could reach Anthropic through the output of a command | Files are cleaned before they enter the VM, and doubt refuses the comparison |
| The scan keeps commands as text for people. Run as they are, they would fail or do something else | The exact program and arguments are kept |
| An honest GitHub tool would have been blocked for signing in to GitHub | A login may go to its own service |
| A cleaning script without arguments would have been blocked, and encrypted documents missed | The content is compared, and such scripts are Review at most |
| Programs in the VM might have connected to the helper | The helper only connects, and accepts nothing |
| A block from a trial was forgotten when the program ended | Results are kept with the content |

### The code

The second reviewer read the code and ran items in real VMs that were made to attack it. **None of them reached the Mac.** They tried the connection to it, devices of the VM, more rights and broken messages. But the reviewer found a way to send a login that nobody noticed. The tests that we wrote for the fix found more of that kind:

| Problem | Change |
| --- | --- |
| A packet to port 53 that is not a question, or one of a rare protocol, was not searched. The trial looked clean | Everything that leaves is seen and searched |
| On a connection, data was not read if it came late, after the answer, as urgent bytes, or right before a hard hang-up | Each connection is read to its end |
| Nobody noticed if the system lost packets or connections, or if a connection had more than 1 MB | The trial is incomplete |
| The recorder did not always wait for connections that were still open at the end of a step | It waits until everything is read |
| A program in the background was stopped after 3 seconds, and the trial still looked complete | It has the time of the step. If it still runs then, the trial is incomplete |
| A change after the first megabyte of a file was missed | Each change of a long file counts |

[Each of these has a test](../crates/skillscanner-engine/tests/trial.rs) that runs in real VMs.

**Not covered:** the download and the comparison were only read, because the reviewer had no network and no account. Nobody attacked Apple's virtualisation itself.
