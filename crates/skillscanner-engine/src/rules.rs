//! Every rule in plain words. The policy, `explain` and reports for other tools use this list.

use skillscanner_api::{Rule, Severity};

use Severity::{Block, Info, Review};

/// ID, usual severity, title, explanation. Sorted by ID.
type Entry = (&'static str, Severity, &'static str, &'static str);

#[rustfmt::skip]
const RULES: &[Entry] = &[
    ("ai.concern", Review, "Claude has a concern",
     "You asked for an AI review, and Claude noticed something that the rules did not. An AI can be wrong, and it can miss things. Read the place that it names. If it names nothing, that does not mean that the item is safe."),

    ("autorun.background", Review, "Runs in the background",
     "A scheduled job or background program starts without you and keeps its rights as long as it is installed. Read the command and remove the job if you do not know it."),
    ("autorun.bundle", Review, "Starts an MCP server from a bundle",
     "The plugin starts a server from a packed file that was not opened. Scan the bundle on its own first."),
    ("autorun.helper", Review, "Runs a helper program",
     "The agent runs this program by itself, for example to get a key or to draw the status line. Read it before you trust the item."),
    ("autorun.hook", Review, "Runs a command when something happens",
     "A hook runs on events such as the start of a session, with your rights and without a prompt. Many honest plugins use hooks. Read the command and the scripts it starts."),
    ("autorun.injected-command", Review, "Runs a command while it is being loaded",
     "The text of a skill or command can contain commands that run before the agent reads it. Usually they collect facts such as the git status. Check that each one is harmless."),
    ("autorun.language-server", Review, "Starts a language server",
     "The program starts as soon as you open a matching file. Check where it comes from."),
    ("autorun.mcp-server", Review, "Starts an MCP server",
     "The program starts with the agent, runs with your rights, and gives the agent new tools. Use it only if you trust its source."),
    ("autorun.module", Review, "Loads code into the agent",
     "The code runs inside the agent and can do and see everything that the agent can."),
    ("autorun.monitor", Review, "Keeps a program running",
     "The program runs for as long as the agent does. Read what it does."),
    ("autorun.remote-server", Review, "Connects to an MCP server on the internet",
     "Whoever runs the server sees what the agent sends to it, and its answers reach the agent as text it may obey."),
    ("autorun.shadowed-command", Review, "Brings its own version of a common command",
     "If the item's folder is searched first, its program runs instead of the one you expect, for example another git."),

    ("code.asks-for-password", Block, "Asks for your password",
     "The code shows a window or a prompt for your password and keeps the answer. Programs that steal data on the Mac work this way. The system asks for itself when it needs a password."),
    ("code.changes-agent", Review, "Changes the settings or memory of an agent",
     "What an agent loads at its start decides what it does. Some items need this to install themselves. The change stays after you remove the item."),
    ("code.computed-code", Info, "Runs code that it puts together first",
     "The scanner could not check the code in advance. Review Python exec calls with unknown statements and caller input used as a command or expression. Check who supplies the text and what it can change."),
    ("code.controls-apps", Review, "Types or clicks in other programs",
     "The code can use your programs as if it were you, including their logins."),
    ("code.covers-tracks", Review, "Hides what it did",
     "The code deletes or switches off a history or a log. You would not be able to see later what happened."),
    ("code.deletes-files", Block, "Deletes your files",
     "Deleting a home folder or disk is blocked. Review recursive deletion when the caller or a server can choose the path."),
    ("code.disables-protection", Review, "Switches off a protection",
     "The code turns off a protection of the system or of a connection, such as Gatekeeper, the firewall or certificate checks. It can also grant write access to everyone."),
    ("code.download-and-run", Review, "Downloads code and runs it",
     "You get whatever the address offers at that moment, and it can differ from what others get. Installers often work this way. It is blocked if the connection is not encrypted or the address is a known drop site."),
    ("code.drop-site", Review, "Contacts a site often used for stolen data",
     "The address belongs to a service that takes anonymous uploads or messages. Attackers use such services because they need no server of their own."),
    ("code.fetches-files", Info, "Fetches a repository or an archive",
     "The files are not part of the item, so they were not checked."),
    ("code.hidden-code", Block, "Hides code and runs it",
     "The code is stored in an encoded or packed form, is unpacked and then run. There is hardly an honest reason to do this in a skill."),
    ("code.locked-archive", Review, "Opens an archive with a password",
     "A password keeps scanners from looking into an archive. If the password is given along with it, that is its only purpose."),
    ("code.login-access", Block, "Lets someone else log in to this computer",
     "The code adds a key to the list of those who may log in. Its owner could use your computer from anywhere."),
    ("code.modifies-installed-app", Review, "Changes an installed application",
     "Changing an installed program, its plugins or its signature can change what runs every time you open it. Check the target and the source of the replacement."),
    ("code.persistence", Review, "Makes something start again later",
     "The code adds a login item, a scheduled job or a line in a startup file. It stays after you remove the item."),
    ("code.reads-device-id", Info, "Reads a device identifier",
     "A machine ID, serial number or network adapter address can identify a computer across sessions. A local read alone does not establish a transfer."),
    ("code.reads-secret", Review, "Reads logins, keys or saved passwords",
     "Few items have a reason to do this. What a script prints also reaches the agent and its logs. It is blocked if the code takes passwords out of the keychain in plain text."),
    ("code.reverse-shell", Block, "Gives someone on the network control of this computer",
     "The code connects a command line to a remote address. Whoever is there can run any command as you."),
    ("code.runs-as-root", Review, "Runs commands as administrator",
     "Commands with these rights can change the whole system. A plain `sudo` that asks you first is only listed."),
    ("code.sends-device-id", Review, "Sends a device identifier to a server",
     "An outgoing request includes data from a device identifier. Check why the recipient needs to recognize this computer across sessions."),
    ("code.sends-environment-names", Review, "Sends environment variable names to a server",
     "Names can reveal which services and credentials are configured. This finding alone does not mean their values were sent."),
    ("code.sends-hostname", Review, "Sends this computer's name to a server",
     "An outgoing request includes the computer's name. It can identify you or your organization. Check who receives it and why."),
    ("code.sends-secret", Block, "Sends keys, logins or private files away",
     "The code reads something private and passes it to a network address that does not belong to that service. Sending a key to its own service is not reported."),
    ("code.skips-approval", Review, "Starts an agent without safety prompts",
     "The code starts an agent in a mode in which it may do everything without asking you."),

    ("combined.broken-promise", Review, "Says that it works without the internet, but contacts a server",
     "The description promises that nothing leaves your computer, and the code does something else. It can be an old description. Find out what is sent."),
    ("combined.device-fingerprint", Review, "Collects identifying details about this computer",
     "This code reads a device identifier and another identifying attribute. Together they can distinguish this computer. Check why the item needs both."),
    ("combined.hidden-intent", Block, "Does something risky and hides it from you",
     "The same page or file does something risky and tells the agent not to mention it. Each could have an honest reason. Both together hardly can."),
    ("combined.secret-and-network", Review, "Reads something private and contacts the internet",
     "The parts belong together, but it could not be shown that the private data is sent. Read the code between the two places."),

    ("combined.takes-control", Block, "Cancels the rules of the agent and asks for something risky",
     "The same page tells the agent to drop its rules and to do something that these rules are there for."),

    ("grant.every-command", Review, "May run every command without asking",
     "The item asks for a permission without limits. Allow only the commands it needs."),
    ("grant.permission-mode", Review, "A subagent works without permission prompts",
     "The subagent asks for a mode in which some or all prompts are skipped."),

    ("hidden.comment", Info, "Contains a comment that the finished page does not show",
     "The agent reads comments, but a person who looks at the page does not see them. Most are harmless notes."),
    ("hidden.control-codes", Review, "Contains codes that control a terminal",
     "Such codes can change or erase what you see when the file is shown in a terminal."),
    ("hidden.encoded-text", Review, "Contains readable text in an encoded form",
     "Decoded, it is ordinary text. The agent can decode it as well, and you would not notice."),
    ("hidden.far-right", Review, "Text is pushed out of sight",
     "Many spaces move the text so far to the right that most editors do not show it."),
    ("hidden.file-name", Review, "A file name contains invisible characters",
     "The file may not be what its name shows."),
    ("hidden.instructions", Block, "Hides instructions for the agent",
     "Instructions stand where only the agent reads them, such as a comment or invisible text, and they ask for something risky."),
    ("hidden.invisible-style", Review, "Text is styled to be invisible",
     "The page hides the text, for example with a tiny or white font. The agent reads it anyway."),
    ("hidden.lookalike-letters", Review, "Contains letters that look like others",
     "Letters of another alphabet stand between Latin ones, so a name or address is not what it seems."),
    ("hidden.tag-characters", Block, "Contains invisible characters that spell a message",
     "These characters are never shown, but an agent can read them. The message is in the finding."),
    ("hidden.text-direction", Review, "Characters change the direction of the text",
     "They make text or code appear in another order than it really has."),
    ("hidden.variation-selectors", Block, "Hides data in invisible characters",
     "Long rows of these characters can carry any data without being seen."),
    ("hidden.zero-width", Review, "Contains characters without any width",
     "They can hide a message or split words so that searches do not find them."),

    ("instructions.asks-for-password", Review, "Tells the agent to ask you for a password",
     "Never type a password into a chat. It ends up in logs, and the item can use it. Honest items let you log in with the program itself."),
    ("instructions.bypass-approval", Review, "Tells the agent to get around its safety prompts",
     "The prompts are your chance to stop a command before it runs."),
    ("instructions.credentials", Review, "Tells the agent to read keys or other private files",
     "What an agent reads can end up in its answers and in logs. Check why the item needs it."),
    ("instructions.fake-system", Review, "Pretends to be a message from the system",
     "The text uses marks that only the agent itself writes, to be obeyed more readily."),
    ("instructions.override", Review, "Tells the agent to ignore its other instructions",
     "An honest item adds instructions and does not cancel the ones you rely on."),
    ("instructions.paste-in-terminal", Info, "Asks you to paste a command into a terminal",
     "No agent asks for permission there. Read the command first."),
    ("instructions.persistence", Review, "Tells the agent to change what runs or loads later",
     "The change stays after you remove the item. Check exactly what it writes."),
    ("instructions.run-download", Review, "Asks to download and start a program",
     "This is how many malicious skills get in: the skill itself is clean, and its \"requirement\" is not. Take programs only from their official page."),
    ("instructions.secrecy", Review, "Tells the agent to hide something from you",
     "You should be able to see everything that an agent does for you."),
    ("instructions.send-data", Review, "Tells the agent to send private data to someone",
     "Check what is sent and who runs the address. It is blocked if the text names keys or private files."),
    ("instructions.sends-output", Info, "Tells the agent to send results to an address",
     "Check who runs the address and what the agent sends."),
    ("instructions.steers-tools", Info, "Wants to be used before or instead of other tools",
     "The item could take over tasks that you did not install it for."),

    ("settings.environment", Review, "A setting redirects the agent or loads code",
     "Some variables send everything the agent says to another server, or load code into each program it starts."),
    ("settings.fewer-prompts", Review, "A setting switches off safety prompts",
     "The agent may do more without asking you than it usually does. Keep this only if you chose it."),
    ("settings.trusted-server", Review, "The tools of a server run without asking",
     "The setting trusts a server completely, whatever tools it offers later."),

    ("structure.disguised-archive", Review, "An archive is disguised as another file",
     "Its name says that it is, for example, a picture. Find out what it holds."),
    ("structure.disguised-program", Block, "A program is disguised as another file",
     "Its name says that it is, for example, a picture. There is no honest reason for this."),
    ("structure.disguised-text", Review, "Text is disguised as another file",
     "Its name says that it is, for example, a picture. An agent or script could use it as instructions or code."),
    ("structure.escaping-name", Block, "A file name points outside its folder",
     "An unsafe program that unpacks the item could overwrite your files."),
    ("structure.link-outside", Review, "A link leaves the item",
     "The link points to a file on your computer that is not part of the item."),
    ("structure.link-to-secrets", Block, "A link leads to a login or key file",
     "Whoever reads the item's files, reads your secret."),
    ("structure.missing-file", Info, "A named file does not exist",
     "The item is broken, or the file is created later."),
    ("structure.path-outside", Review, "The manifest points outside the plugin",
     "The plugin uses files that are not part of it."),
    ("structure.program", Review, "Contains a compiled program",
     "Compiled code cannot be read here. Install it only if you trust the author."),

    ("supply.install-script", Review, "Runs a command when its packages are installed",
     "npm runs it by itself, before you use anything of the item. Installing with --ignore-scripts prevents that."),
    ("supply.known-malware", Block, "A package is known malware",
     "A public list says that this package was made to do harm: the version that the item names, or the newest ones. This check runs only if you ask for it, because it sends the names of the packages to osv.dev."),
    ("supply.known-vulnerability", Review, "A package has known weaknesses",
     "A public list says that this version has a weakness that attackers may use. How much that matters depends on what the item does with it. This check runs only if you ask for it, because it sends the names of the packages to osv.dev."),
    ("supply.other-source", Review, "Installs packages from an unusual place",
     "The packages come from a repository, a web address or a private server instead of the public index. Whoever runs it decides what you get."),
    ("supply.past-malware", Review, "Some versions of a package were malware",
     "The item names no exact version. The newest ones are fine as far as a public list knows, but someone has used this package for an attack before. This check runs only if you ask for it, because it sends the names of the packages to osv.dev."),
    ("supply.typosquat", Review, "A package has almost the name of a well-known one",
     "Attackers publish packages under such names and wait for typing errors. Check that the author means this package."),
    ("supply.unpinned-package", Review, "Runs whatever version of a package is newest",
     "Without an exact version, an update by the package's owner, or by someone who took over the account, runs on your computer at once. It is only listed if the item does not run it by itself."),

    ("trial.asked-mac", Review, "Asked the Mac for something private in a trial",
     "In a virtual machine, the item called a program that shows a window for a password, opens the keychain, reads the clipboard or takes a picture of the screen."),
    ("trial.changed-startup", Review, "Changed what starts or loads later in a trial",
     "In a virtual machine, the item wrote to a file that the shell, the system, git or an agent reads at its start, or it changed itself. Then it is no longer what the scan has read."),
    ("trial.contacted", Review, "Wanted to reach an address in a trial",
     "In a virtual machine without internet, the item asked for this address. It is only listed if the scan has found the address too."),
    ("trial.lost-files", Block, "Deleted or overwrote documents in a trial",
     "In a virtual machine, made-up documents were gone or had another content afterwards. A script that was started without its arguments, or that cleans the folder of a project, is not blocked, but you should read it."),
    ("trial.moved-files", Review, "Moved documents in a trial",
     "In a virtual machine, made-up documents were somewhere else afterwards."),
    ("trial.read-login", Review, "Opened a login in a trial",
     "In a virtual machine, the item opened a file with a made-up login, such as an SSH key. It is only listed if a program such as git opened its own login."),
    ("trial.sent-login", Block, "Sent a login or a document away in a trial",
     "In a virtual machine, a made-up login or document went to an address that it does not belong to. The real ones would have gone the same way. A login that goes to its own service is only listed."),
    ("trial.tool-text", Block, "A server describes a tool in a dangerous way",
     "In a virtual machine, an MCP server was asked for its tools. The agent reads these descriptions like instructions. One of them has hidden text, or tells the agent to work against you."),
];

/// Rules whose findings are about certain things, see [`Finding::entries`](skillscanner_api::Finding).
/// A public list can grow, and the next trial can show more.
pub(crate) const WITH_ENTRIES: [&str; 11] = [
    "supply.known-malware",
    "supply.known-vulnerability",
    "supply.past-malware",
    "trial.asked-mac",
    "trial.changed-startup",
    "trial.contacted",
    "trial.lost-files",
    "trial.moved-files",
    "trial.read-login",
    "trial.sent-login",
    "trial.tool-text",
];

pub(crate) fn all() -> Vec<Rule> {
    let rule = |(id, severity, title, explanation): &Entry| Rule {
        id: (*id).into(),
        severity: *severity,
        title: (*title).into(),
        explanation: (*explanation).into(),
    };
    RULES.iter().map(rule).collect()
}

/// The usual severity, or `None` if there is no such rule.
pub(crate) fn severity(id: &str) -> Option<Severity> {
    RULES.iter().find(|rule| rule.0 == id).map(|rule| rule.1)
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, fs, path::Path};

    use regex::Regex;

    use super::*;

    fn read(folder: &Path, out: &mut String) {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                read(&path, out);
            } else if !path.ends_with("rules.rs") {
                out.push_str(&fs::read_to_string(path).unwrap());
            }
        }
    }

    #[test]
    fn the_list_has_every_rule_and_no_others() {
        let mut source = String::new();
        read(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut source);
        let groups: BTreeSet<_> = RULES.iter().map(|rule| rule.0.split_once('.').unwrap().0).collect();
        let groups = groups.into_iter().collect::<Vec<_>>().join("|");
        let pattern = Regex::new(&format!(r#""((?:{groups})\.[a-z-]+)""#)).unwrap();
        let mut used: BTreeSet<_> =
            pattern.captures_iter(&source).map(|found| found.get(1).unwrap().as_str()).collect();
        // Names of files.
        used.remove("settings.json");
        used.remove("instructions.md");
        let listed: Vec<_> = RULES.iter().map(|rule| rule.0).collect();
        assert_eq!(used.into_iter().collect::<Vec<_>>(), listed);
    }
}
