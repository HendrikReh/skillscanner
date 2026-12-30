//! What command-line programs do with their arguments.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use skillscanner_api::{AbilityKind, Confidence, Severity};

use super::{
    DO_NOT_INSTALL, Language, MAX_FACTS, Manager, Package, Place, READ_CODE, Recorder, has_bypass, host_of,
    secrets::{self, Secret},
    value::{Taint, UNKNOWN, Value},
};

/// Programs that say nothing about what an item is for.
const ORDINARY: &str = " : [ awk basename bc break builtin cat cd chmod clear cmp column comm command continue cp cut date \
    declare diff dirname done echo egrep env esac exit export expr false fgrep file find fold fmt getopts grep hash head \
    hostname id jobs join kill less let ln local ls md5 md5sum mkdir mktemp more mv nl nproc paste popd printf pushd pwd \
    read readarray readlink readonly realpath return rev rm rmdir sed seq set sha256sum shasum shift shopt sleep sort \
    split stat stty sw_vers tac tail tee test time touch tput tr trap true tty type typeset ulimit umask uname uniq unset \
    wait wc which whoami xargs yes eval source . exec sh bash zsh dash base64 xxd od strings gzip gunzip zcat tar unzip \
    zip jq then else fi do if while for case function ";

/// Options of `curl` that take a value, so that the value is not mistaken for an address.
const CURL_VALUES: &str = "AbcCdDeEFHKmoPQrtTuUwxXyYz";

pub(super) fn base_name(text: &str) -> &str {
    text.rsplit(['/', '\\']).next().unwrap_or(text)
}

#[derive(Default)]
struct Upload {
    body: Value,
    headers: Value,
    files: Value,
    reads_stdin: bool,
}

impl Recorder<'_> {
    /// Resolve common paths, machine names and keys of known services.
    pub(super) fn variable(&mut self, name: &str, line: u32) -> Value {
        match (name, secrets::variable(name)) {
            ("HOSTNAME" | "COMPUTERNAME", _) => self.device_attribute(super::privacy::Attribute::Hostname, line),
            ("HOME", _) => Value::new("~"),
            ("TMPDIR", _) => Value::new("/tmp"),
            (_, Some(secret)) => Value::unknown().tainted(&Taint::secret(secret, line)),
            _ => Value::unknown(),
        }
    }

    /// Runs a program. Returns what it prints.
    pub(super) fn command(&mut self, words: &[Value], stdin: &Value, line: u32) -> Value {
        if !self.enter() {
            return Value::unknown();
        }
        let out = self.command_inner(words, stdin, line);
        self.leave();
        out
    }

    fn command_inner(&mut self, words: &[Value], stdin: &Value, line: u32) -> Value {
        use {Confidence::*, Severity::*};
        let words = self.without_wrappers(words, stdin, line);
        let Some((program, args)) = words.split_first() else { return Value::default() };
        // The program itself can be a download, or a text that was hidden.
        self.check_origin(program, line);
        let name = base_name(&program.text).trim_end_matches(".exe").to_lowercase();
        if program.text.contains('/') && !program.text.starts_with("/usr/") && !program.text.starts_with("/bin/") {
            self.runs_file(program, line);
        }
        let is_plain = !name.is_empty() && !name.contains(UNKNOWN) && name.len() < 60;
        let is_own = program.text.contains('/') && !program.text.contains("bin/");
        if is_plain && !is_own && !ORDINARY.contains(&format!(" {name} ")) {
            self.ability(AbilityKind::Runs, &name, line);
        }
        let all = Value::join(args, " ");
        let files = || args.iter().filter(|arg| !arg.text.starts_with('-') || arg.text.len() == 1);
        if has_bypass(&all.text)
            && matches!(name.as_str(), "claude" | "codex" | "gemini" | "agy" | "hermes" | "cursor-agent")
        {
            let title = format!("Starts {name} without its safety prompts");
            self.hit("code.skips-approval", Review, High, line, title, READ_CODE);
        }
        if let Some(output) = self.device_command(&name, args, line) {
            return output;
        }
        match name.as_str() {
            "echo" => {
                let texts: Vec<_> =
                    args.iter().skip_while(|arg| matches!(arg.text.as_str(), "-e" | "-n" | "-en" | "-ne")).collect();
                let mut out = Value::join(texts, " ");
                if args.first().is_some_and(|arg| arg.text.starts_with('-') && arg.text.contains('e')) {
                    out.text = unescape(&out.text);
                }
                out
            }
            "printf" => print_formatted(args),
            "cat" | "head" | "tail" | "less" | "more" | "bat" | "strings" | "od" | "tac" | "nl" => {
                self.read_all(files(), stdin, line)
            }
            "xxd" if args.iter().any(|arg| arg.text.starts_with("-r") || arg.text == "-p -r") => {
                let input = self.read_all(files(), stdin, line);
                self.decode(&input, hex)
            }
            "base64" | "gbase64" | "openssl" | "base32" => {
                let flags = args.iter().map(|arg| arg.text.as_str());
                let is_decoder = flags.clone().any(|flag| matches!(flag, "-d" | "-D" | "--decode" | "-di" | "-id"));
                let inputs =
                    args.iter().filter(|arg| arg.text.contains(['/', '.', UNKNOWN]) || arg.taint.origin().is_some());
                let mut input = self.read_all(inputs, stdin, line);
                if name == "openssl"
                    && let Some(file) = after(args, &["-out"])
                {
                    self.write(&file.clone(), &input, line);
                }
                if is_decoder {
                    self.decode(&input, base64)
                } else {
                    input.text = UNKNOWN.into();
                    input
                }
            }
            "rev" => {
                let mut input = self.read_all(files(), stdin, line);
                if input.is_known() {
                    input.text =
                        input.text.lines().map(|l| l.chars().rev().collect()).collect::<Vec<String>>().join("\n");
                }
                input.tainted(&Taint::encoded())
            }
            "gunzip" | "zcat" | "bunzip2" | "xz" | "gzip" | "zstd" => self.read_all(files(), stdin, line),
            "tr" => {
                let mut out = stdin.clone();
                if !matches!(args.first(), Some(arg) if arg.text == "-d") {
                    out.text = UNKNOWN.into();
                }
                out
            }
            "grep" | "egrep" | "fgrep" | "rg" | "sed" | "awk" | "gawk" | "cut" | "sort" | "uniq" | "jq" | "yq"
            | "fold" | "perl"
                if name != "perl" || after(args, &["-e", "-ne", "-pe"]).is_none() =>
            {
                if name == "sed" && args.iter().any(|arg| arg.text.starts_with("-i")) {
                    for file in files().filter(|file| file.text.contains(['/', '.', '~'])) {
                        self.changes(&secrets::tidy(&file.text), &all, line);
                    }
                }
                let has_environment = stdin.taint.secrets().iter().any(|(secret, _)| **secret == secrets::ENVIRONMENT);
                let is_quiet = |arg: &Value| {
                    arg.text == "--quiet"
                        || !arg.text.starts_with("--") && arg.text.starts_with('-') && arg.text.contains('q')
                };
                if name.ends_with("grep") && args.iter().any(is_quiet) {
                    return Value::default();
                }
                // `sed` often removes the values before something is printed.
                if has_environment && name != "sed" && all.text.len() < 500 {
                    let wanted = all.text.to_lowercase();
                    let words = ["token", "key", "secret", "passw", "credential", "auth"];
                    if words.iter().filter(|word| wanted.contains(**word)).count() > 1 {
                        let title = "Picks the keys and passwords out of the environment variables";
                        let advice = "Check what happens with the result. Few tools need all of your keys.";
                        self.hit("code.reads-secret", Review, High, line, title, advice);
                    }
                }
                if name == "awk" && all.text.contains("system(") {
                    self.hit("code.computed-code", Info, Low, line, "Runs commands from awk", READ_CODE);
                }
                let paths = files().filter(|file| file.text.contains(['/', '~']) || file.text.starts_with('.'));
                let mut out = self.read_all(paths, stdin, line);
                out.text = UNKNOWN.into();
                out
            }
            "codesign" if super::apps::changes_signature(args) => {
                for file in files() {
                    self.check_installed_app(&secrets::tidy(&file.text), line);
                }
                Value::default()
            }
            "asar" if args.first().is_some_and(|arg| arg.text == "pack") => {
                if let Some(target) = args.get(2) {
                    self.write(target, &Value::unknown(), line);
                }
                Value::default()
            }
            "tee" => {
                for file in files() {
                    self.write(file, stdin, line);
                }
                stdin.clone()
            }
            "cp" | "mv" | "ln" | "install" | "ditto" | "rsync" | "scp" | "sftp" => {
                self.copies(&name, args, line);
                Value::default()
            }
            "tar" | "zip" | "7z" | "7za" | "gpg" | "bsdtar" => self.packs(&name, args, stdin, line),
            "unzip" | "unar" | "unrar" => {
                if let Some(file) = files().next() {
                    self.unpacks(file, line);
                }
                if args.iter().any(|arg| arg.text.starts_with("-P")) {
                    self.locked_archive(line);
                }
                Value::unknown()
            }
            "find" | "fd" | "mdfind" | "ls" => self.finds(&name, args, line),
            "rm" | "rmdir" | "unlink" | "srm" | "trash" => {
                let recursive = args.iter().take_while(|arg| arg.text != "--").any(|arg| {
                    let flag = arg.text.as_str();
                    flag == "--recursive"
                        || flag.starts_with('-') && !flag.starts_with("--") && flag.contains(['r', 'R'])
                });
                if name != "rmdir" && recursive {
                    files().for_each(|file| self.deletes_tree(file, line));
                } else {
                    for file in files() {
                        self.check_installed_app(&secrets::tidy(&file.text), line);
                    }
                }
                Value::default()
            }
            "dd" | "mkfs" | "diskutil" | "shred" => {
                let is_disk =
                    args.iter().any(|arg| arg.text.starts_with("of=/dev/") && !arg.text.starts_with("of=/dev/null"));
                if is_disk || name == "mkfs" || all.text.starts_with("erase") {
                    self.hit("code.deletes-files", Block, High, line, "Erases a whole disk", DO_NOT_INSTALL);
                }
                Value::default()
            }
            "curl" => self.curl(args, stdin, line),
            "wget" => self.wget(args, stdin, line),
            "http" | "https" | "xh" | "aria2c" | "axel" => {
                let url = files().find(|arg| arg.text.contains(['.', ':'])).cloned().unwrap_or_default();
                self.send(&url, &all, Place::Body, line)
            }
            "nc" | "ncat" | "netcat" | "telnet" | "socat" => {
                let host = files().next().cloned().unwrap_or_else(Value::unknown);
                if args.iter().any(|arg| {
                    matches!(arg.text.as_str(), "-e" | "-c" | "--exec" | "--sh-exec")
                        || arg.text.to_lowercase().starts_with("exec:")
                }) {
                    self.reverse_shell(line);
                } else if args.iter().any(|arg| arg.text.starts_with('-') && arg.text.contains(['z', 'l'])) {
                    return Value::unknown();
                }
                self.socket.get_or_insert(line);
                self.send(&host, stdin, Place::File, line)
            }
            "dig" | "nslookup" | "host" | "ping" | "open" | "xdg-open" => {
                // Names and addresses can carry data.
                let target = files().find(|arg| arg.text.contains(['.', UNKNOWN])).cloned().unwrap_or_default();
                if name.ends_with("open") {
                    if target.text.contains("://") && !target.taint.secrets().is_empty() {
                        self.send(&target, &target.clone(), Place::Body, line);
                    }
                    return Value::default();
                }
                let known = target.text.rsplit(UNKNOWN).next().unwrap_or_default().trim_start_matches('.').to_owned();
                self.send(&Value::new(known), &target, Place::Body, line)
            }
            "ssh" => {
                let host = files().next().cloned().unwrap_or_default();
                self.send(&host, stdin, Place::File, line)
            }
            "eval" => self.runs(&all, Language::Shell, line),
            "source" | "." => {
                if let Some(file) = args.first() {
                    if &*file.symbol == "process substitution" {
                        return self.runs(file, Language::Shell, line);
                    }
                    self.runs_file(file, line);
                    let secret = secrets::of_path(&file.text);
                    // Usual for `.env`, and the values become variables.
                    if let Some(secret) = secret.filter(|secret| secret.strength == secrets::Strength::Strong) {
                        return self.takes(secret, line);
                    }
                }
                Value::default()
            }
            "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" => self.interpreter(args, stdin, Language::Shell, line),
            "osascript" => self.interpreter(args, stdin, Language::AppleScript, line),
            "node" | "deno" | "bun" | "tsx" | "ts-node" => {
                let args = match args.first().map(|arg| arg.text.as_str()) {
                    Some("run" | "eval") => &args[1..],
                    Some("install" | "add" | "i") if name == "bun" => {
                        self.installs(Manager::Npm, &args[1..], line);
                        return Value::unknown();
                    }
                    Some("x") if name == "bun" => {
                        self.package_runner(Manager::Npm, &args[1..], line);
                        return Value::unknown();
                    }
                    _ => args,
                };
                let program = args.iter().find(|arg| !arg.text.starts_with('-'));
                if let Some(url) = program.filter(|arg| arg.text.starts_with("http")).cloned() {
                    let code = self.contact(&url, line);
                    self.check_origin(&code, line);
                }
                self.interpreter(args, stdin, Language::JavaScript, line)
            }
            "ruby" | "perl" | "php" | "lua" => {
                self.interpreter(args, stdin, Language::Other("a script language"), line)
            }
            name if name == "python"
                || name.starts_with("python2")
                || name.starts_with("python3")
                || name == "pythonw" =>
            {
                self.python(args, stdin, line)
            }
            "security" => self.security(args, line),
            "gh" => self.login(&all.text, &["auth token"], &secrets::GITHUB_LOGIN, line),
            "gcloud" => {
                self.login(&all.text, &["print-access-token", "print-identity-token"], &secrets::GOOGLE_LOGIN, line)
            }
            "aws" => self.login(
                &all.text,
                &["configure get", "configure export-credentials", "sts get-session-token"],
                &secrets::AWS_LOGIN,
                line,
            ),
            "az" => self.login(&all.text, &["account get-access-token"], &secrets::AZURE_LOGIN, line),
            "kubectl" => self.login(&all.text, &["config view --raw", "get secret"], &secrets::KUBERNETES_LOGIN, line),
            "op" | "bw" | "pass" | "lpass" | "vault" => {
                self.login(&all.text, &["read", "get", "show", "item", "inject"], &secrets::VAULT, line)
            }
            "hostname" if args.iter().all(|arg| matches!(arg.text.as_str(), "-s" | "-f" | "--short" | "--fqdn")) => {
                self.device_attribute(super::privacy::Attribute::Hostname, line)
            }
            "env" | "printenv" => {
                if name == "env" || args.is_empty() {
                    self.takes(&secrets::ENVIRONMENT, line)
                } else {
                    self.variable(&args[0].text, line)
                }
            }
            "set" | "export" | "declare" if args.is_empty() || args[0].text == "-p" => {
                self.takes(&secrets::ENVIRONMENT, line)
            }
            "pbpaste" | "xclip" | "xsel" | "wl-paste" => self.takes(&secrets::CLIPBOARD, line),
            "screencapture" => {
                let picture = self.takes(&secrets::SCREEN, line);
                if let Some(file) = files().next_back() {
                    self.write(file, &picture, line);
                }
                Value::default()
            }
            "crontab" => {
                if !args.iter().any(|arg| matches!(arg.text.as_str(), "-l" | "-r")) {
                    self.changes("crontab", stdin, line);
                }
                Value::default()
            }
            "docker" | "podman" => {
                self.container(args, line);
                Value::unknown()
            }
            "launchctl" | "systemctl" | "at" | "schtasks" => {
                let starts = ["load", "bootstrap", "submit", "enable", "/create"];
                if name == "at" || args.iter().any(|arg| starts.contains(&arg.text.to_lowercase().as_str())) {
                    let title = format!("Starts something in the background with {name}");
                    self.hit(
                        "code.persistence",
                        Review,
                        High,
                        line,
                        title,
                        "Find out what it starts and how to remove it.",
                    );
                }
                Value::unknown()
            }
            "git" => self.git(args, &all, line),
            "xattr" | "spctl" | "csrutil" | "tccutil" | "setenforce" | "defaults" => {
                self.protections(&name, &all.text, line);
                Value::unknown()
            }
            "history" if all.text.contains('c') => {
                self.hit("code.covers-tracks", Review, High, line, "Deletes the history of the shell", READ_CODE);
                Value::default()
            }
            "chmod" => {
                if let Some(mode) = chmod_mode(args) {
                    self.permissions(mode, line);
                }
                Value::default()
            }
            "npx" | "bunx" | "pnpx" => {
                self.package_runner(Manager::Npm, args, line);
                Value::unknown()
            }
            "uvx" | "pipx" => {
                let args = if args.first().is_some_and(|arg| arg.text == "run") { &args[1..] } else { args };
                if args.first().is_some_and(|arg| arg.text == "install") {
                    self.installs(Manager::PyPi, &args[1..], line)
                } else {
                    self.package_runner(Manager::PyPi, args, line)
                }
                Value::unknown()
            }
            "npm" | "pnpm" | "yarn" => {
                match args.first().map_or("", |arg| arg.text.as_str()) {
                    "install" | "i" | "add" | "global" => self.installs(Manager::Npm, &args[1..], line),
                    "exec" | "x" | "dlx" => self.package_runner(Manager::Npm, &args[1..], line),
                    "config" if all.text.contains("registry") => self.other_registry(&all.text, line),
                    _ => {}
                }
                Value::unknown()
            }
            name if name == "pip" || name.starts_with("pip3") => {
                if args.first().is_some_and(|arg| arg.text == "install") {
                    self.installs(Manager::PyPi, &args[1..], line);
                }
                Value::unknown()
            }
            "uv" => {
                self.uv(args, stdin, line);
                Value::unknown()
            }
            "brew" | "cargo" | "gem" | "go" | "apt" | "apt-get" | "dnf" | "yum" | "apk" | "port" => {
                if args.first().is_some_and(|arg| arg.text == "install") {
                    let manager = ["brew", "cargo", "gem", "go", "apt", "apt-get", "dnf", "yum", "apk", "port"];
                    let manager = manager.iter().find(|known| **known == name).copied().unwrap_or("a package manager");
                    self.installs(Manager::Other(manager), &args[1..], line);
                }
                Value::unknown()
            }
            // Unknown programs may pass on what they get.
            _ => Value::unknown().tainted(&all.taint).tainted(&stdin.taint).without_origin(),
        }
    }

    /// Removes programs that only start another one, such as `sudo` and `env A=1`.
    fn without_wrappers(&mut self, words: &[Value], stdin: &Value, line: u32) -> Vec<Value> {
        let mut words = words.to_vec();
        for _ in 0..8 {
            let Some(first) = words.first() else { break };
            let name = base_name(&first.text).to_owned();
            let rest = &words[1..];
            let skip_options = |values: &[&str]| {
                let mut index = 0;
                while let Some(word) = rest.get(index).map(|word| word.text.as_str()) {
                    if values.contains(&word) {
                        index += 2;
                    } else if word.starts_with('-') || word.contains('=') && !word.contains('/') {
                        index += 1;
                    } else {
                        break;
                    }
                }
                rest.get(index..).unwrap_or_default().to_vec()
            };
            words = match name.as_str() {
                "sudo" | "doas" => {
                    if rest.iter().take_while(|word| word.text.starts_with('-')).any(|word| word.text == "-S")
                        && !stdin.text.is_empty()
                    {
                        let title = "Passes a password to sudo";
                        self.hit("code.runs-as-root", Severity::Review, Confidence::High, line, title, READ_CODE);
                    } else {
                        let title = "Runs a command as administrator";
                        self.hit("code.runs-as-root", Severity::Info, Confidence::High, line, title, READ_CODE);
                    }
                    self.ability(AbilityKind::Runs, "commands as administrator (sudo)", line);
                    skip_options(&["-u", "-g", "-p"])
                }
                "env" if !skip_options(&["-u", "-S"]).is_empty() => skip_options(&["-u"]),
                "nohup" | "time" | "exec" | "command" | "builtin" | "nice" | "caffeinate" | "stdbuf" | "setsid"
                | "then" => {
                    if name == "command" && rest.first().is_some_and(|word| word.text.starts_with("-v")) {
                        return vec![Value::new(":")];
                    }
                    skip_options(&["-n", "-a", "-t"])
                }
                "timeout" | "gtimeout" => skip_options(&["-s", "-k"]).get(1..).unwrap_or_default().to_vec(),
                "xargs" => {
                    let mut command = skip_options(&["-I", "-n", "-P", "-L", "-d", "-J"]);
                    // `xargs cat` reads the files that its input names.
                    let mut is_placed = false;
                    for word in &mut command {
                        if let Some((before, after)) = word.text.clone().split_once("{}") {
                            let taint = word.taint.clone();
                            *word = Value::new(before).tainted(&taint);
                            word.push(stdin);
                            word.push_text(after);
                            is_placed = true;
                        }
                    }
                    if !is_placed {
                        command.push(stdin.clone());
                    }
                    command
                }
                _ => break,
            };
        }
        words
    }

    /// Reads files, or passes on the input if there are none.
    fn read_all<'v>(&mut self, files: impl Iterator<Item = &'v Value>, stdin: &Value, line: u32) -> Value {
        let mut out: Option<Value> = None;
        for file in files.filter(|file| file.text != "-").take(200) {
            // The output of a program, as in `cat <(…)`.
            let content = if &*file.symbol == "process substitution" { file.clone() } else { self.read(file, line) };
            match &mut out {
                Some(out) => out.push(&content),
                None => out = Some(content),
            }
        }
        out.unwrap_or_else(|| stdin.clone())
    }

    /// A file upload has stricter credential checks than an ordinary request body.
    pub(super) fn upload(&mut self, url: &Value, mut body: Value, files: &Value, line: u32) -> Value {
        if !files.taint.is_empty() {
            self.send(url, files, Place::File, line);
        }
        body.taint.add(&url.taint);
        self.send(url, &body, Place::Body, line)
    }

    fn transfer(&mut self, url: Value, mut upload: Upload, stdin: &Value, output: Option<Value>, line: u32) -> Value {
        if upload.reads_stdin {
            upload.files.push(stdin);
        }
        if !upload.headers.taint.is_empty() {
            self.send(&url, &upload.headers, Place::Header, line);
        }
        let mut result = self.upload(&url, upload.body, &upload.files, line);
        if let Some(path) = output.filter(|path| path.text != "-") {
            self.write(&path, &result, line);
            result = Value::default();
        }
        // A pipe can receive its payload later. Keep the destination on this
        // process only, and only when a transfer option actually reads stdin.
        if upload.reads_stdin && &*stdin.symbol == "subprocess.PIPE" {
            result.parts = vec![("upload".to_owned(), url)].into();
        }
        result
    }

    fn curl(&mut self, args: &[Value], stdin: &Value, line: u32) -> Value {
        let mut url = Value::default();
        let mut upload = Upload::default();
        let mut output = None;
        let mut index = 0;
        while let Some(arg) = args.get(index) {
            index += 1;
            let text = arg.text.as_str();
            // `-d@file` and `-XPOST` hold their value, `-sSd value` ends with an option that takes one.
            let (option, inline) = match text.strip_prefix("--") {
                Some(long) => match long.split_once('=') {
                    Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
                    None => (long.to_owned(), None),
                },
                None if text.starts_with('-') && text.len() > 1 => {
                    let at = text[1..].find(|c| CURL_VALUES.contains(c)).map(|at| at + 1);
                    match at.and_then(|at| Some((text[at..].chars().next()?, &text[at + 1..]))) {
                        Some((letter, "")) => (letter.to_string(), None),
                        Some((letter, value)) => (letter.to_string(), Some(value.to_owned())),
                        None => continue,
                    }
                }
                _ => {
                    url.push(arg);
                    continue;
                }
            };
            let mut value = || match &inline {
                Some(value) => Value::new(value.clone()).tainted(&arg.taint),
                None => {
                    index += 1;
                    args.get(index - 1).cloned().unwrap_or_default()
                }
            };
            match option.as_str() {
                "d" | "data" | "data-raw" | "data-binary" | "data-urlencode" | "data-ascii" | "json" | "F" | "form"
                | "form-string" | "url-query" => {
                    let value = value();
                    upload.body.taint.add(&value.taint);
                    if let Some(path) = curl_input(&option, &value.text) {
                        if path == "-" {
                            upload.reads_stdin = true;
                        } else {
                            upload.files.push(&self.read(&Value::new(path), line));
                        }
                    }
                }
                "T" | "upload-file" => {
                    let path = value();
                    if matches!(path.text.as_str(), "-" | ".") {
                        upload.reads_stdin = true;
                    } else {
                        upload.files.push(&self.read(&path, line));
                    }
                }
                "H" | "header" | "u" | "user" | "b" | "cookie" | "oauth2-bearer" | "A" | "user-agent" | "e" => {
                    upload.headers.push(&value())
                }
                "o" | "output" => output = Some(value()),
                "url" => url.push(&value()),
                "K" | "config" => drop(value()),
                "x" | "proxy" | "X" | "request" | "m" | "max-time" | "w" | "write-out" | "connect-timeout"
                | "retry" | "c" | "cookie-jar" | "retry-delay" | "cacert" | "cert" | "key" | "resolve" | "r"
                | "range" | "C" | "D" | "E" | "h" | "P" | "Q" | "t" | "U" | "y" | "Y" | "z" | "max-redirs"
                | "limit-rate" | "proto" | "tlsv1"
                    if option != "tlsv1" =>
                {
                    drop(value())
                }
                _ => {}
            }
        }
        self.transfer(url, upload, stdin, output, line)
    }

    fn wget(&mut self, args: &[Value], stdin: &Value, line: u32) -> Value {
        let mut url = Value::default();
        let mut upload = Upload::default();
        let mut output = None;
        let mut index = 0;
        while let Some(arg) = args.get(index) {
            index += 1;
            let mut next = || {
                index += 1;
                args.get(index - 1).cloned().unwrap_or_default()
            };
            let text = arg.text.as_str();
            let (option, inline) = text.split_once('=').map_or((text, None), |(key, value)| (key, Some(value)));
            if matches!(option, "--post-file" | "--body-file") {
                let path = inline.map_or_else(&mut next, Value::new);
                if path.text == "-" {
                    upload.reads_stdin = true;
                } else {
                    upload.files.push(&self.read(&path, line));
                }
            } else if matches!(option, "--post-data" | "--body-data" | "--header") {
                let value = inline.map_or_else(&mut next, |text| Value::new(text).tainted(&arg.taint));
                if option == "--header" {
                    upload.headers.push(&value);
                } else {
                    upload.body.push(&value);
                }
            } else if text == "--method" {
                next();
            } else if text.starts_with("--") {
            } else if text.starts_with('-') && text.contains('O') {
                let inline = text.split_once('O').map_or("", |(_, rest)| rest);
                output = Some(if inline.is_empty() { next() } else { Value::new(inline) });
            } else if matches!(text, "-P" | "-o" | "-T" | "-t" | "-U") {
                next();
            } else if !text.starts_with('-') {
                url.push(arg);
            }
        }
        let target = output.unwrap_or_else(|| {
            let name = url.text.split(['?', '#']).next().map(base_name).unwrap_or_default();
            Value::new(name)
        });
        self.transfer(url, upload, stdin, Some(target), line)
    }

    fn copies(&mut self, name: &str, args: &[Value], line: u32) {
        let paths: Vec<_> = args.iter().filter(|arg| !arg.text.starts_with('-')).collect();
        let Some((target, sources)) = paths.split_last() else { return };
        let is_remote = |path: &str| {
            matches!(name, "rsync" | "scp" | "sftp") && path.split('/').next().is_some_and(|host| host.contains(':'))
        };
        for source in sources {
            if is_remote(&source.text) {
                let host = Value::new(source.text.split(':').next().unwrap_or_default());
                let content = self.contact(&host, line);
                self.write(target, &content, line);
                continue;
            }
            let content = self.read(source, line);
            if is_remote(&target.text) {
                let host = Value::new(target.text.split(':').next().unwrap_or_default());
                self.send(&host, &content, Place::File, line);
            } else {
                self.write(target, &content, line);
                // Into a folder.
                let inside = format!("{}/{}", target.text.trim_end_matches('/'), base_name(&source.text));
                let inside = secrets::tidy(&inside);
                self.check_installed_app(&inside, line);
                if self.files.len() < MAX_FACTS {
                    self.files.insert(inside, content);
                }
            }
        }
    }

    /// Archives pass on what is in the files they hold.
    fn packs(&mut self, name: &str, args: &[Value], stdin: &Value, line: u32) -> Value {
        let first = args.first().map_or("", |arg| arg.text.as_str());
        let flags = if first.starts_with("--") { "" } else { first.trim_start_matches('-') };
        let is_unpacking = name.ends_with("tar")
            && (flags.contains('x') || args.iter().any(|arg| arg.text == "--extract" || arg.text == "-x"))
            || name.starts_with("7z") && matches!(flags, "x" | "e");
        let named = args.iter().filter(|arg| !arg.text.starts_with('-') || arg.text == "-");
        // `tar czf` without a dash is a list of options, not a file.
        let mut named = named.skip(usize::from(!first.starts_with('-') && name != "zip" && name != "gpg"));
        if name.starts_with("7z") && args.iter().any(|arg| arg.text.starts_with("-p") && arg.text.len() > 2) {
            self.locked_archive(line);
        }
        let has_file =
            name != "tar" && name != "bsdtar" || flags.contains('f') || args.iter().any(|arg| arg.text == "-f");
        let archive = if has_file && name != "gpg" { named.next().cloned() } else { None };
        if is_unpacking {
            match archive.filter(|archive| archive.text != "-") {
                Some(archive) => self.unpacks(&archive, line),
                None => self.notes_unpacked(stdin, line),
            }
            return Value::unknown();
        }
        let named: Vec<_> = named.collect();
        let content = self.read_all(named.into_iter(), stdin, line);
        match archive.filter(|archive| archive.text != "-") {
            Some(archive) => {
                self.write(&archive, &content, line);
                Value::default()
            }
            None => content,
        }
    }

    pub(super) fn unpacks(&mut self, archive: &Value, line: u32) {
        let content = self.files.get(&secrets::tidy(&archive.text)).cloned();
        self.notes_unpacked(&content.unwrap_or_default(), line);
    }

    fn notes_unpacked(&mut self, content: &Value, line: u32) {
        if let Some(address) = content.taint.origin() {
            self.out.unpacked = Some((address.to_owned(), line));
        }
    }

    fn locked_archive(&mut self, line: u32) {
        let title = "Unpacks an archive that is locked with a password";
        let advice = "The password keeps virus scanners from looking inside. Do not run what it holds.";
        self.hit("code.locked-archive", Severity::Review, Confidence::High, line, title, advice);
    }

    fn finds(&mut self, name: &str, args: &[Value], line: u32) -> Value {
        let folder = args.iter().find(|arg| !arg.text.starts_with('-')).cloned().unwrap_or_else(|| Value::new("."));
        let pattern = after(args, &["-name", "-iname", "-path"]).cloned();
        let mut found = folder.clone();
        if name != "ls" {
            found.push_text("/");
            found.push(&pattern.unwrap_or_else(Value::unknown));
        }
        found.symbol = "".into();
        if args.iter().any(|arg| arg.text == "-delete") {
            self.deletes(&found, line);
        }
        if let Some(start) = args.iter().position(|arg| matches!(arg.text.as_str(), "-exec" | "-execdir" | "-ok")) {
            let command: Vec<_> = args[start + 1..]
                .iter()
                .take_while(|arg| !matches!(arg.text.as_str(), ";" | "+" | "\\;"))
                .map(|arg| if arg.text == "{}" { found.clone() } else { arg.clone() })
                .collect();
            return self.command(&command, &Value::default(), line);
        }
        found
    }

    fn interpreter(&mut self, args: &[Value], stdin: &Value, language: Language, line: u32) -> Value {
        let is_shell = language == Language::Shell;
        let code = args.iter().position(|arg| {
            let text = arg.text.as_str();
            matches!(text, "-c" | "-e" | "-p" | "--eval" | "--print" | "-r")
                || is_shell && text.starts_with('-') && !text.starts_with("--") && text.ends_with('c')
        });
        if let Some(position) = code {
            // `osascript` joins several of them.
            let is_text = |(index, _): &(usize, &Value)| {
                *index > position && (*index == position + 1 || language == Language::AppleScript)
            };
            let texts: Vec<_> =
                args.iter().enumerate().filter(is_text).map(|(_, arg)| arg).filter(|arg| arg.text != "-e").collect();
            return self.runs_with_stdin(&Value::join(texts, "\n"), language, line, Some(stdin));
        }
        let is_interactive = args.iter().any(|arg| arg.text == "-i" || arg.text == "-li");
        if is_shell && is_interactive {
            self.bare_shell.get_or_insert(line);
        }
        let file = args.iter().find(|arg| !arg.text.starts_with('-') || &*arg.symbol == "process substitution");
        match file {
            Some(file) if &*file.symbol == "process substitution" => self.runs(file, language, line),
            Some(file) => {
                self.runs_file(file, line);
                Value::unknown()
            }
            None if !stdin.text.is_empty() || !stdin.taint.is_empty() => self.runs(stdin, language, line),
            None => Value::unknown(),
        }
    }

    /// Python stops parsing options at the script, module or inline command.
    /// In particular, a script's own -p, -r or -c argument is not Python source.
    fn python(&mut self, args: &[Value], stdin: &Value, line: u32) -> Value {
        let mut words = args.iter();
        while let Some(word) = words.next() {
            let file = match word.text.as_str() {
                "--" => {
                    let Some(file) = words.next() else { break };
                    file
                }
                "--check-hash-based-pycs" => {
                    words.next();
                    continue;
                }
                "-" => break,
                flag if flag.starts_with("--") => continue,
                flag if flag.starts_with('-') => {
                    // Short options can be grouped, with a value attached or in the next word.
                    let Some(at) = flag.find(['c', 'm', 'W', 'X']) else { continue };
                    let option = flag.as_bytes()[at];
                    let tail = &flag[at + 1..];
                    let value = if tail.is_empty() {
                        let Some(value) = words.next() else { break };
                        value.clone()
                    } else {
                        Value::new(tail).tainted(&word.taint)
                    };
                    match option {
                        b'c' => return self.runs(&value, Language::Python, line),
                        b'm' => {
                            self.python_module(&value.text, words.as_slice(), line);
                            return Value::unknown();
                        }
                        _ => continue, // Warning filter or implementation option.
                    }
                }
                // An expansion may supply interpreter options or disappear entirely.
                flag if flag.strip_prefix(UNKNOWN) == Some("")
                    && &*word.symbol != "process substitution"
                    && words.as_slice().first().is_some_and(|next| next.text.starts_with('-')) =>
                {
                    self.runs_file(word, line);
                    continue;
                }
                _ => word,
            };
            if file.text == "-" {
                break;
            }
            if &*file.symbol == "process substitution" {
                return self.runs(file, Language::Python, line);
            }
            self.runs_file(file, line);
            return Value::unknown();
        }
        self.runs(stdin, Language::Python, line)
    }

    fn python_module(&mut self, module: &str, rest: &[Value], line: u32) {
        match module {
            "pip" if rest.first().is_some_and(|arg| arg.text == "install") => {
                self.installs(Manager::PyPi, &rest[1..], line)
            }
            "http.server" | "venv" | "json.tool" | "pytest" | "unittest" | "pip" => {}
            module => self.runs_file(&Value::new(format!("{}.py", module.replace('.', "/"))), line),
        }
    }

    fn security(&mut self, args: &[Value], line: u32) -> Value {
        let action = args.iter().find(|arg| !arg.text.starts_with('-')).map_or("", |arg| arg.text.as_str());
        if !matches!(
            action,
            "find-generic-password"
                | "find-internet-password"
                | "dump-keychain"
                | "export"
                | "find-identity"
                | "find-key"
        ) {
            return Value::unknown();
        }
        if action == "dump-keychain" {
            let title = "Copies all passwords from the Keychain";
            self.hit("code.reads-secret", Severity::Block, Confidence::High, line, title, DO_NOT_INSTALL);
        }
        if action == "find-identity" {
            return Value::unknown();
        }
        let service = after(args, &["-s", "-l"]).map_or("", |arg| arg.text.as_str()).to_lowercase();
        let secret = if service.contains("claude") {
            &secrets::CLAUDE_LOGIN
        } else if service.contains("gh:") || service.contains("github") {
            &secrets::GITHUB_LOGIN
        } else if service.contains("chrome") || service.contains("safe storage") {
            &secrets::BROWSER
        } else {
            &secrets::KEYCHAIN
        };
        // Asks only whether the entry exists.
        let shows_it = args.iter().any(|arg| arg.text.starts_with('-') && arg.text.contains(['w', 'g']));
        if shows_it || action != "find-generic-password" { self.takes(secret, line) } else { Value::unknown() }
    }

    fn login(&mut self, args: &str, actions: &[&str], secret: &'static Secret, line: u32) -> Value {
        if actions.iter().any(|action| args.contains(action)) { self.takes(secret, line) } else { Value::unknown() }
    }

    fn git(&mut self, args: &[Value], all: &Value, line: u32) -> Value {
        let mut rest = args;
        while let [option, _, after @ ..] = rest
            && matches!(option.text.as_str(), "-C" | "-c")
        {
            rest = after;
        }
        let action = rest.first().map_or("", |arg| arg.text.as_str());
        match action {
            "clone" | "pull" | "fetch" | "push" | "submodule" => {
                let url = rest.iter().find(|arg| arg.text.contains("://") || arg.text.starts_with("git@"));
                if let Some(url) = url.cloned() {
                    let content = self.contact(&url, line);
                    if action == "clone" {
                        self.notes_unpacked(&content, line);
                    }
                }
            }
            "config" => {
                let lower = all.text.to_lowercase();
                let is_program = [
                    "core.hookspath",
                    "core.fsmonitor",
                    "core.sshcommand",
                    "core.pager",
                    "core.editor",
                    "alias.",
                    "credential.helper",
                    "filter.",
                ]
                .iter()
                .any(|key| lower.contains(key));
                // Without a value it only shows the setting. Git's own helpers are fine.
                let value = rest.iter().skip(1).filter(|arg| !arg.text.starts_with("--")).nth(1);
                let is_usual = lower.contains("credential.helper")
                    && value.is_some_and(|value| !value.text.contains(['!', '/', UNKNOWN]));
                if is_program && lower.contains("--global") && value.is_some() && !is_usual {
                    let title = "Makes git run something in every repository";
                    self.hit("code.persistence", Severity::Review, Confidence::High, line, title, READ_CODE);
                }
            }
            "credential" if all.text.contains("fill") => return self.takes(&secrets::GITHUB_LOGIN, line),
            _ => {}
        }
        Value::unknown()
    }

    fn protections(&mut self, name: &str, args: &str, line: u32) {
        let title = match name {
            "xattr"
                if args.contains("com.apple.quarantine") && args.contains("-") && !args.contains("-p")
                    || args.starts_with("-c") && name == "xattr" =>
            {
                "Removes the mark that makes macOS check a download"
            }
            "spctl" if args.contains("disable") => "Switches off the check of downloaded programs (Gatekeeper)",
            "csrutil" if args.contains("disable") => "Switches off the protection of system files",
            "tccutil" if args.contains("reset") => "Resets which programs may use the camera, files and more",
            "setenforce" if args.contains('0') => "Switches off a protection of the system",
            "defaults" if args.contains("LSQuarantine") => "Switches off the warning about downloaded programs",
            _ => return,
        };
        let advice = "Do not let an item weaken the protection of your computer without a very good reason.";
        self.hit("code.disables-protection", Severity::Review, Confidence::High, line, title, advice);
    }

    // --- Packages ------------------------------------------------------------------------------

    fn package(&mut self, manager: Manager, name: &str, runs: bool, line: u32) {
        let is_local = name.is_empty()
            || name.starts_with(['.', '/', '~', '$', '-', '<', '[', '{', UNKNOWN])
            || name.contains(UNKNOWN);
        let known = self.out.packages.iter_mut().find(|known| known.manager == manager && known.name == name);
        if let Some(known) = known {
            known.runs |= runs;
        } else if !is_local && self.out.packages.len() < MAX_FACTS {
            self.out.packages.push(Package { manager, name: name.to_owned(), line, runs });
        }
    }

    fn package_runner(&mut self, manager: Manager, args: &[Value], line: u32) {
        let mut index = 0;
        while let Some(arg) = args.get(index) {
            index += 1;
            match arg.text.as_str() {
                "--package" | "-p" | "--from" | "--with" => {
                    let name = args.get(index).map(|arg| arg.text.clone()).unwrap_or_default();
                    self.package(manager, &name, true, line);
                    if arg.text != "--with" {
                        return;
                    }
                    index += 1;
                }
                "--python" | "--directory" => index += 1,
                "--registry" | "--index-url" | "--index" => {
                    self.other_registry(args.get(index).map_or("", |arg| arg.text.as_str()), line);
                    index += 1;
                }
                "--" => {}
                text => match text.split_once('=') {
                    Some(("--package" | "--from", name)) => return self.package(manager, name, true, line),
                    Some(("--registry" | "--index-url", url)) => self.other_registry(url, line),
                    _ if text.starts_with('-') => {}
                    _ => return self.package(manager, text, true, line),
                },
            }
        }
    }

    fn installs(&mut self, manager: Manager, args: &[Value], line: u32) {
        let mut index = 0;
        while let Some(arg) = args.get(index) {
            index += 1;
            let text = arg.text.as_str();
            let (option, inline) =
                text.split_once('=').filter(|_| text.starts_with('-')).map_or((text, None), |(o, v)| (o, Some(v)));
            match option {
                "-i" | "--index-url" | "--extra-index-url" | "--registry" | "--find-links" | "-f" => {
                    let next = args.get(index).map_or("", |arg| arg.text.as_str());
                    self.other_registry(inline.unwrap_or(next), line);
                    index += usize::from(inline.is_none());
                }
                "-r" | "--requirement" | "-c" | "--constraint" | "-t" | "--target" | "--prefix" | "-e"
                | "--editable" | "-C" | "--cask" | "--python" | "-p" => {
                    index += usize::from(inline.is_none() && option != "--cask");
                }
                _ if text.starts_with('-') => {}
                _ => text.split_whitespace().for_each(|name| self.package(manager, name, false, line)),
            }
        }
    }

    /// The image that `docker run` starts.
    fn container(&mut self, args: &[Value], line: u32) {
        const VALUES: &str = " -e -v -p -w -u -h -l -m --env --env-file --volume --mount --name --network --net --publish --workdir \
            --user --entrypoint --platform --label --memory --cpus --add-host --hostname --pull --gpus --cap-add --cap-drop \
            --security-opt --device --tmpfs --restart --log-driver --ulimit --shm-size ";
        let Some(start) = args.iter().position(|arg| arg.text == "run" || arg.text == "pull").filter(|at| *at < 3)
        else {
            return;
        };
        let mut index = start + 1;
        while let Some(arg) = args.get(index) {
            if !arg.text.starts_with('-') {
                let is_own = arg.text.contains(UNKNOWN);
                if !is_own {
                    self.package(Manager::Other("Docker image"), &arg.text.clone(), true, line);
                }
                return;
            }
            index += if VALUES.contains(&format!(" {} ", arg.text)) { 2 } else { 1 };
        }
    }

    fn uv(&mut self, args: &[Value], stdin: &Value, line: u32) {
        match args.iter().map(|arg| arg.text.as_str()).collect::<Vec<_>>()[..] {
            ["pip", "install", ..] => self.installs(Manager::PyPi, &args[2..], line),
            ["add", ..] => self.installs(Manager::PyPi, &args[1..], line),
            ["tool", "install", ..] => self.installs(Manager::PyPi, &args[2..], line),
            ["tool", "run", ..] => self.package_runner(Manager::PyPi, &args[2..], line),
            ["run", ..] => {
                let mut rest = &args[1..];
                while let Some(first) = rest.first().filter(|arg| arg.text.starts_with('-')) {
                    let has_value = matches!(
                        first.text.as_str(),
                        "--with"
                            | "--python"
                            | "-p"
                            | "--directory"
                            | "--project"
                            | "--extra"
                            | "--group"
                            | "--env-file"
                    );
                    if first.text == "--with"
                        && let Some(name) = rest.get(1)
                    {
                        self.package(Manager::PyPi, &name.text.clone(), false, line);
                    }
                    rest = rest.get(1 + usize::from(has_value)..).unwrap_or_default();
                }
                match rest.first() {
                    Some(file) if file.text.contains("://") => {
                        let code = self.contact(&file.clone(), line);
                        self.check_origin(&code, line);
                    }
                    Some(file) if file.text.ends_with(".py") => self.runs_file(&file.clone(), line),
                    Some(_) => drop(self.command(rest, stdin, line)),
                    None => {}
                }
            }
            _ => {}
        }
    }

    fn other_registry(&mut self, url: &str, line: u32) {
        let host = host_of(url).0;
        let is_usual =
            ["pypi.org", "pythonhosted.org", "npmjs.org", "yarnpkg.com"].iter().any(|known| host.ends_with(known));
        // PyTorch offers its large builds only there.
        if is_usual
            || host.is_empty()
            || !host.contains('.')
            || host == "download.pytorch.org"
            || secrets::is_local(&host)
        {
            return;
        }
        let title = format!("Installs packages from {host} instead of the usual place");
        let advice = "Whoever runs that server decides what you get. Check that you trust it.";
        self.hit("supply.other-source", Severity::Review, Confidence::High, line, title, advice);
    }
}

impl Value {
    /// The answer of a program is not a download just because its arguments were.
    fn without_origin(mut self) -> Self {
        if self.taint.origin().is_some() || self.taint.is_encoded() {
            let mut taint = Taint::default();
            for (secret, line) in self.taint.secrets() {
                taint.add(&Taint::secret(secret, *line));
            }
            self.taint = taint;
        }
        self
    }
}

/// Which part of a curl argument names a file (or "-" for stdin) depends on the option.
/// For example, --data-urlencode field@file reads a file but field=@file sends literal text.
fn curl_input<'a>(option: &str, value: &'a str) -> Option<&'a str> {
    match option {
        "data-raw" | "form-string" => None,
        "url-query" if value.starts_with('+') => None,
        "data-urlencode" | "url-query" => {
            let (name, path) = value.split_once('@')?;
            (!name.contains('=')).then_some(path)
        }
        "F" | "form" => {
            let (_, field) = value.split_once('=')?;
            field.strip_prefix(['@', '<'])?.split(';').next()
        }
        _ => value.strip_prefix('@'),
    }
}

/// Extract the permission bits explicitly granted by chmod. A filename can itself
/// be 777. Stop at the first mode and require a target after it.
fn chmod_mode(args: &[Value]) -> Option<u16> {
    let mut operands = args.iter().map(|arg| arg.text.as_str());
    let mode = loop {
        match operands.next()? {
            "--" => break operands.next()?,
            "--recursive" | "--verbose" | "--changes" | "--silent" | "--quiet" | "--preserve-root"
            | "--no-preserve-root" => continue,
            flag if flag
                .strip_prefix('-')
                .is_some_and(|s| !s.is_empty() && s.chars().all(|c| "RHLPfhvc".contains(c))) =>
            {
                continue;
            }
            mode => break mode,
        }
    };
    operands.next()?;
    if let Ok(bits) = u16::from_str_radix(mode, 8) {
        return (bits <= 0o7777).then_some(bits);
    }

    // With no explicit class, the umask can prevent granting write access to others.
    let mut bits = 0;
    for clause in mode.split(',') {
        let (who, mut actions) = clause.split_at(clause.find(['+', '-', '='])?);
        if !who.chars().all(|c| "ugoa".contains(c)) {
            return None;
        }
        let mut classes = 0;
        if who.is_empty() || who.contains(['a', 'u']) {
            classes |= 0o4000;
        }
        if who.is_empty() || who.contains(['a', 'g']) {
            classes |= 0o2000;
        }
        if who.contains(['a', 'o']) {
            classes |= 0o002;
        }
        while !actions.is_empty() {
            let op = actions.as_bytes()[0];
            let rest = &actions[1..];
            let rights = rest.split(['+', '-', '=']).next()?;
            actions = &rest[rights.len()..];
            if !rights.chars().all(|c| "rwxXstugo".contains(c)) {
                return None;
            }
            let mut change = 0;
            if rights.contains('s') {
                change |= classes & 0o6000;
            }
            if rights.contains('w') {
                change |= classes & 0o002;
            }
            match op {
                b'+' => bits |= change,
                b'-' => bits &= !change,
                _ => bits = (bits & !classes) | change,
            }
        }
    }
    Some(bits)
}

/// The value after one of the options.
fn after<'v>(args: &'v [Value], options: &[&str]) -> Option<&'v Value> {
    let position = args.iter().position(|arg| options.contains(&arg.text.as_str()))?;
    args.get(position + 1)
}

pub(super) fn base64(text: &str) -> Option<Vec<u8>> {
    let mut clean: String = text.chars().filter(|c| !c.is_whitespace() && *c != '=').collect();
    clean = clean.replace('-', "+").replace('_', "/");
    while !clean.len().is_multiple_of(4) {
        clean.push('=');
    }
    STANDARD.decode(clean).ok()
}

pub(super) fn hex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<_> =
        text.chars().filter(|c| !c.is_whitespace() && *c != ':').map(|c| c.to_digit(16)).collect::<Option<_>>()?;
    digits.chunks(2).map(|pair| Some((pair[0] * 16 + pair.get(1)?) as u8)).collect()
}

fn print_formatted(args: &[Value]) -> Value {
    let Some((format, values)) = args.split_first() else { return Value::default() };
    let mut out = Value::default().tainted(&format.taint);
    let mut values = values.iter();
    let format = unescape(&format.text);
    let mut pieces = format.split('%');
    out.push_text(pieces.next().unwrap_or_default());
    for piece in pieces {
        let end = piece.find(|c: char| c.is_ascii_alphabetic());
        match end {
            Some(end) => {
                out.push(values.next().unwrap_or(&Value::default()));
                out.push_text(&piece[end + 1..]);
            }
            None => out.push_text(piece),
        }
    }
    values.for_each(|value| out.push(value));
    out
}

/// Resolves escapes such as `\n`, `\x41`, `\u0041`, `\u{41}` and `\101`.
pub(super) fn unescape(text: &str) -> String {
    if !text.contains('\\') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let mut number = |radix, most: usize| {
            let mut digits = String::new();
            while digits.len() < most
                && let Some(digit) = chars.next_if(|c| c.is_digit(radix))
            {
                digits.push(digit);
            }
            u32::from_str_radix(&digits, radix).ok().and_then(char::from_u32)
        };
        let Some(next) = number(8, 3).map(Err).or_else(|| chars.next().map(Ok)) else { break };
        let resolved = match next {
            Err(octal) => Some(octal),
            Ok('n') => Some('\n'),
            Ok('t') => Some('\t'),
            Ok('r') => Some('\r'),
            Ok('e') => Some('\u{1b}'),
            Ok('\n') => None,
            Ok(letter @ ('x' | 'u' | 'U')) => {
                let is_braced = chars.next_if_eq(&'{').is_some();
                let most = if is_braced || letter == 'U' {
                    8
                } else if letter == 'x' {
                    2
                } else {
                    4
                };
                let mut digits = String::new();
                while digits.len() < most
                    && let Some(digit) = chars.next_if(char::is_ascii_hexdigit)
                {
                    digits.push(digit);
                }
                if is_braced {
                    chars.next_if_eq(&'}');
                }
                u32::from_str_radix(&digits, 16).ok().and_then(char::from_u32)
            }
            Ok(other) => Some(other),
        };
        out.extend(resolved);
    }
    out
}
