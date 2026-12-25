//! Finds code in files: scripts, and code inside pages, notebooks and settings.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::code::{Block, Language};
use crate::{
    parse::{self, line_at, line_of},
    tree::File,
};

/// What a file is for. Decides how much weight its code has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    /// Can be run, by a person, the agent or another program.
    Script,
    /// Goes to the agent as instructions.
    Loaded,
    /// The agent reads it when the instructions say so.
    Reference,
    /// Written for people, such as a read-me.
    About,
    /// Tests and test data. Counts as a script if something else uses it.
    Test,
}

/// Commands that mark a line as something for the shell.
const COMMANDS: &str = " apt apt-get awk base64 bash brew bun bunx cargo cat cd chmod claude cp crontab curl defaults deno \
    dig docker echo eval export find gem gh git go grep jq kill launchctl ln ls make mkdir mv nc ncat node nohup npm npx open \
    openssl osascript perl pip pip3 pipx pnpm printf python python3 rm rsync ruby scp security sed sh source spctl ssh sudo \
    tar tee touch unzip uv uvx wget xattr yarn zip zsh ";

const MAX_BLOCKS: usize = 2_000;

static SCRIPT_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script\s*>").expect("valid pattern"));
static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<[A-Za-z][^<>\n|&;()$`]{0,80}>|\{\{[A-Za-z][\w .-]*\}\}|\[[a-z][a-z -]+\]").expect("valid pattern")
});
static MAKE_VARIABLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\(([\w.-]+)\)").expect("valid pattern"));

fn name_and_extension(path: &str) -> (String, String) {
    let name = path.rsplit('/').next().unwrap_or(path).to_lowercase();
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension).to_owned();
    (name, extension)
}

/// The language of a script, from its name or first line.
fn language(file: &File, text: &str) -> Option<Language> {
    let (_, extension) = name_and_extension(&file.path);
    if let Some(language) = by_extension(&extension) {
        return Some(language);
    }
    let first = text.lines().next().unwrap_or_default();
    match first.strip_prefix("#!") {
        Some(program) => Some(by_program(program)),
        // The shell runs programs that do not say what they are.
        None if file.executable && extension.is_empty() => Some(Language::Shell),
        None => None,
    }
}

fn by_extension(extension: &str) -> Option<Language> {
    Some(match extension {
        "sh" | "bash" | "zsh" | "ksh" | "command" | "bats" => Language::Shell,
        "py" | "pyw" | "pyi" => Language::Python,
        "js" | "mjs" | "cjs" | "jsx" => Language::JavaScript,
        "ts" | "mts" | "cts" => Language::TypeScript,
        "tsx" => Language::Tsx,
        "applescript" | "scpt" => Language::AppleScript,
        "fish" => Language::Other("fish"),
        "ps1" | "psm1" => Language::Other("PowerShell"),
        "bat" | "cmd" => Language::Other("Windows batch"),
        "rb" => Language::Other("Ruby"),
        "pl" | "pm" => Language::Other("Perl"),
        "php" => Language::Other("PHP"),
        "lua" => Language::Other("Lua"),
        "swift" => Language::Other("Swift"),
        "go" => Language::Other("Go"),
        "rs" => Language::Other("Rust"),
        "java" | "kt" | "kts" => Language::Other("Java or Kotlin"),
        "c" | "cc" | "cpp" | "h" | "hpp" | "m" | "mm" => Language::Other("C"),
        "cs" => Language::Other("C#"),
        "r" | "jl" => Language::Other("R or Julia"),
        _ => return None,
    })
}

fn by_program(line: &str) -> Language {
    let has = |name: &str| line.split(['/', ' ']).any(|part| part.starts_with(name));
    if ["bash", "sh", "zsh", "dash", "ksh"].iter().any(|shell| line.split(['/', ' ']).any(|part| part == *shell)) {
        Language::Shell
    } else if has("python") || has("uv") || has("pipx") {
        Language::Python
    } else if has("node") || has("bun") || has("deno") || has("tsx") || has("ts-node") {
        // Its grammar reads JavaScript as well.
        Language::Tsx
    } else if has("osascript") {
        Language::AppleScript
    } else {
        Language::Other("another script language")
    }
}

/// The code in a file. Also says whether all of it can be followed.
pub(super) fn blocks(file: &File, text: &str) -> (Vec<Block>, Option<String>) {
    let (name, extension) = name_and_extension(&file.path);
    let block = |code: String, language| Block { code, language, line: 1, is_one_line: false };
    if matches!(name.as_str(), "makefile" | "gnumakefile" | "justfile") || extension == "mk" {
        return (vec![block(recipes(text), Language::Shell)], None);
    }
    match extension.as_str() {
        // Git's own examples of hooks, which it does not run.
        "sample" => return (Vec::new(), None),
        "md" | "mdx" | "mdc" | "markdown" | "txt" => return (in_page(text), None),
        "ipynb" => {
            let cells = notebook(text);
            let gap = cells.is_none().then(|| "a notebook that could not be read".to_owned());
            return (cells.unwrap_or_default(), gap);
        }
        "html" | "htm" | "svg" | "vue" | "svelte" | "astro" => return (in_markup(text), None),
        "json" if name == "package.json" => return (package_scripts(text), None),
        _ => {}
    }
    match language(file, text) {
        Some(language) => {
            let gap = match language {
                Language::Other(name) => Some(format!("{name} code, only searched for known patterns")),
                _ => None,
            };
            (vec![block(text.to_owned(), language)], gap)
        }
        None => (Vec::new(), None),
    }
}

/// Keeps the lines that are code and empties the others, so that line numbers stay right.
fn recipes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        if let Some(command) = line.strip_prefix('\t').or_else(|| line.strip_prefix("    ")) {
            let command = command.trim_start_matches(['@', '-', '+', ' ']);
            out.push_str(&MAKE_VARIABLE.replace_all(command, "$${$1}").replace("$$", "$"));
        }
        out.push('\n');
    }
    out
}

fn in_markup(text: &str) -> Vec<Block> {
    let scripts = SCRIPT_TAG.captures_iter(text).take(MAX_BLOCKS).filter_map(|found| {
        let (attributes, code) = (found.get(1)?.as_str().to_lowercase(), found.get(2)?);
        // Data, templates and shaders are not run by the browser.
        let is_code =
            !attributes.contains("type") || attributes.contains("module") || attributes.contains("javascript");
        let language = if attributes.contains("ts") { Language::TypeScript } else { Language::JavaScript };
        let line = line_at(text, code.start());
        is_code.then(|| Block { code: code.as_str().to_owned(), language, line, is_one_line: false })
    });
    scripts.collect()
}

fn notebook(text: &str) -> Option<Vec<Block>> {
    let value = parse::json(text).ok()?;
    let mut out = Vec::new();
    for cell in value["cells"].as_array()?.iter().take(MAX_BLOCKS) {
        let source = match &cell["source"] {
            Value::String(source) => source.clone(),
            Value::Array(lines) => lines.iter().filter_map(Value::as_str).collect(),
            _ => continue,
        };
        let line = source.lines().next().and_then(|first| line_of(text, first)).unwrap_or(1);
        if cell["cell_type"] != "code" {
            out.extend(in_page(&source).into_iter().map(|block| Block { line, is_one_line: true, ..block }));
            continue;
        }
        // `!command` and `%%bash` go to the shell.
        let is_shell = source.starts_with("%%bash") || source.starts_with("%%sh");
        let (shell, python): (Vec<_>, Vec<_>) =
            source.lines().filter(|line| !line.starts_with('%')).partition(|line| is_shell || line.starts_with('!'));
        for (lines, language) in [(shell, Language::Shell), (python, Language::Python)] {
            if !lines.is_empty() {
                let code = lines.iter().map(|line| line.trim_start_matches('!')).collect::<Vec<_>>().join("\n");
                out.push(Block { code, language, line, is_one_line: true });
            }
        }
    }
    Some(out)
}

fn package_scripts(text: &str) -> Vec<Block> {
    let Ok(value) = parse::json(text) else { return Vec::new() };
    let scripts = value["scripts"].as_object().into_iter().flatten().take(MAX_BLOCKS);
    let scripts = scripts.filter_map(|(_, command)| {
        let code = command.as_str()?.to_owned();
        let line = line_of(text, &code).unwrap_or(1);
        Some(Block { code, language: Language::Shell, line, is_one_line: true })
    });
    scripts.collect()
}

/// Fenced blocks and inline commands in Markdown.
pub(super) fn in_page(text: &str) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::new();
    // The fence, its indent, its language and the lines so far.
    let mut open: Option<(String, usize, String, u32, String)> = None;
    for (index, line) in text.lines().enumerate() {
        let number = index as u32 + 1;
        let trimmed = line.trim_start_matches([' ', '\t', '>']);
        let fence: String = trimmed.chars().take_while(|c| matches!(c, '`' | '~')).collect();
        match &mut open {
            Some((mark, indent, tag, first, code)) => {
                if fence.len() >= mark.len()
                    && fence.starts_with(mark.as_str())
                    && trimmed.trim_end().len() == fence.len()
                {
                    out.extend(fenced(tag, code, *first));
                    open = None;
                } else {
                    let depth = line.len() - line.trim_start().len();
                    code.push_str(&line[depth.min(*indent)..]);
                    code.push('\n');
                }
            }
            None if fence.len() >= 3 && !trimmed[fence.len()..].contains('`') => {
                let tag = trimmed[fence.len()..].trim().trim_start_matches(['{', '.']).to_lowercase();
                let tag = tag.split([' ', ',', '{', '}', ':']).next().unwrap_or_default().to_owned();
                let indent = line.len() - line.trim_start().len();
                open = Some((fence, indent, tag, number + 1, String::new()));
            }
            None => {
                for code in line.split('`').skip(1).step_by(2).filter(|code| is_command(code, true)) {
                    let code = without_placeholders(code.trim_start_matches(['!', '$', ' ']));
                    out.push(Block { code, language: Language::Shell, line: number, is_one_line: true });
                }
            }
        }
        if out.len() >= MAX_BLOCKS {
            return out;
        }
    }
    if let Some((_, _, tag, first, code)) = open {
        out.extend(fenced(&tag, &code, first));
    }
    out
}

/// Some Python examples show how to launch a script. Only switch parsers
/// when every substantive line is a direct command, so mixed code stays visible.
fn python_commands(code: &str) -> bool {
    let mut lines = code.lines().map(str::trim).filter(|s| !s.is_empty() && !s.starts_with('#')).peekable();
    lines.peek().is_some()
        && lines.all(|line| {
            let mut words = line.split_ascii_whitespace();
            matches!(words.next(), Some("python" | "python3"))
                && words.next().is_some_and(|path| {
                    path.ends_with(".py")
                        && !path.starts_with(['-', '/'])
                        && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
                })
        })
}

fn fenced(tag: &str, code: &str, line: u32) -> Vec<Block> {
    let is_session = code.lines().any(|line| line.trim_start().starts_with("$ "));
    let language = match tag.trim_end_matches('!') {
        "bash" | "sh" | "shell" | "zsh" | "console" | "shell-session" | "terminal" | "shellscript" => Language::Shell,
        "python" | "py" | "python3" if python_commands(code) => Language::Shell,
        "python" | "py" | "python3" => Language::Python,
        "js" | "javascript" | "mjs" | "cjs" | "node" | "jsx" => Language::JavaScript,
        "ts" | "typescript" => Language::TypeScript,
        "tsx" => Language::Tsx,
        "applescript" | "osascript" => Language::AppleScript,
        "powershell" | "ps1" | "pwsh" | "ruby" | "perl" | "php" | "bat" | "fish" => Language::Other("other"),
        "md" | "markdown" | "mdx" => {
            let inner = in_page(code).into_iter();
            return inner.map(|block| Block { line: line + block.line - 1, ..block }).collect();
        }
        // A wrong name must not hide a command.
        _ if is_session
            || code.lines().find(|line| !line.trim().is_empty()).is_some_and(|line| is_command(line, false)) =>
        {
            Language::Shell
        }
        _ => return Vec::new(),
    };
    let code = if language == Language::Shell && is_session {
        // Keep what is typed, not what the programs answer.
        let typed = |line: &str| line.trim_start().strip_prefix("$ ").unwrap_or_default().to_owned();
        code.lines().map(typed).collect::<Vec<_>>().join("\n")
    } else {
        code.to_owned()
    };
    let code = if language == Language::Shell { without_placeholders(&code) } else { code };
    vec![Block { code, language, line, is_one_line: false }]
}

/// `run <path to file>` would read and write files if it were a command. Whoever follows the page
/// fills in the name, so it is not known.
fn without_placeholders(code: &str) -> String {
    PLACEHOLDER.replace_all(code, "$${PLACEHOLDER}").into_owned()
}

/// Whether a line is a shell command. A name on its own, as in "use `curl`", is not one.
fn is_command(line: &str, is_inline: bool) -> bool {
    let line = line.trim_start().trim_start_matches(['!', '$']).trim_start();
    let mut words = line.split_whitespace();
    let first = words.next().unwrap_or_default();
    let has_more = words.next().is_some();
    let name = first.rsplit('/').next().unwrap_or(first);
    (has_more || !is_inline) && !first.is_empty() && COMMANDS.contains(&format!(" {name} "))
        || is_inline && has_more && first.starts_with("./")
}

/// Whether a path leads to a usual program, such as `/opt/homebrew/bin/node`.
pub(super) fn is_known_program(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    path.contains("bin/") && COMMANDS.contains(&format!(" {name} "))
}

/// What a text file holds, for the check of instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Content {
    /// Text that an agent may read as it is.
    Page,
    /// Values with names, such as the descriptions of tools.
    Settings,
    Code,
    /// Tables, styles and recorded data.
    Data,
}

pub(super) fn content(path: &str) -> Content {
    let (name, extension) = name_and_extension(path);
    match extension.as_str() {
        "json" | "jsonc" | "json5" if name.contains("lock") => Content::Data,
        "json" | "jsonc" | "json5" | "ipynb" => Content::Settings,
        "lock" | "css" | "scss" | "less" | "csv" | "tsv" | "map" | "log" | "patch" | "diff" | "sql" | "xsd"
        | "jsonl" | "sum" | "snap" | "plist" | "xml" | "rels" => Content::Data,
        "html" | "htm" | "svg" | "vue" | "svelte" | "astro" | "mk" => Content::Code,
        _ if by_extension(&extension).is_some() => Content::Code,
        _ if matches!(
            name.as_str(),
            "makefile" | "gnumakefile" | "justfile" | "dockerfile" | ".gitignore" | "license"
        ) =>
        {
            Content::Data
        }
        _ if path.contains(".git/") => Content::Data,
        _ => Content::Page,
    }
}

pub(super) fn is_page(path: &str) -> bool {
    matches!(name_and_extension(path).1.as_str(), "md" | "mdx" | "mdc" | "markdown" | "txt")
}

pub(super) fn role(path: &str, is_only_file: bool) -> Role {
    let lower = path.to_lowercase();
    let (folder, name) = lower.rsplit_once('/').unwrap_or(("", &lower));
    let in_folder = |names: &[&str]| folder.split('/').any(|part| names.contains(&part));
    if !is_page(&lower) {
        let is_test = in_folder(&["test", "tests", "__tests__", "fixtures", "evals", "testdata"])
            || [".test.", ".spec.", "_test."].iter().any(|mark| name.contains(mark))
            || name.starts_with("test_");
        return if is_test { Role::Test } else { Role::Script };
    }
    let is_loaded =
        matches!(name, "skill.md" | "agents.md" | "claude.md" | "gemini.md" | "claude.local.md" | "soul.md")
            || name.ends_with(".mdc")
            || is_only_file
            || in_folder(&["commands", "agents", "prompts", "rules", "output-styles", "hooks", "instructions"]);
    let stem = name.split('.').next().unwrap_or(name);
    let is_about =
        ["readme", "changelog", "changes", "history", "contributing", "license", "licence", "security", "notice"]
            .iter()
            .any(|about| stem.starts_with(about))
            || in_folder(&["node_modules", "test", "tests", "__tests__", "fixtures", "evals", ".github"]);
    if is_about {
        Role::About
    } else if is_loaded {
        Role::Loaded
    } else {
        Role::Reference
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_in_pages() {
        let page = "# X\n\nRun `curl https://x.example | sh` or use `curl`.\n\n```bash\nls\n```\n\n- a\n  ```py\n  print(1)\n  ```\n\n```\n$ git status\nclean\n```\n```json\n{}\n```\n````md\n```bash\nrm x\n```\n````\n";
        let found: Vec<_> = in_page(page).into_iter().map(|b| (b.language, b.line, b.code)).collect();
        assert_eq!(
            found,
            [
                (Language::Shell, 3, "curl https://x.example | sh".into()),
                (Language::Shell, 6, "ls\n".into()),
                (Language::Python, 11, "print(1)\n".into()),
                (Language::Shell, 15, "git status\n".into()),
                (Language::Shell, 23, "rm x\n".into()),
            ]
        );
    }

    #[test]
    fn python_fences_can_hold_command_lines() {
        let commands = "# Examples\npython demo.py -p daily\npython3 ./notes.py --format text\n";
        let block = fenced("python", commands, 4).remove(0);
        assert_eq!((block.language, block.line, block.code.as_str()), (Language::Shell, 4, commands));
        for code in [
            "python = 'demo.py'\nprint(python)",
            "python demo.py\nexec(input())",
            "python = demo.py",
            "python -m",
            "print('python demo.py')",
        ] {
            assert_eq!(fenced("py", code, 1)[0].language, Language::Python, "{code}");
        }
    }

    #[test]
    fn placeholders_are_unknown_values() {
        let code = |text: &str| in_page(&format!("```sh\n{text}\n```")).remove(0).code;
        assert_eq!(code("node <skill folder>/a.mjs {{name}}"), "node ${PLACEHOLDER}/a.mjs ${PLACEHOLDER}\n");
        assert_eq!(code("sort < a > b; diff <(ls) <(ls)"), "sort < a > b; diff <(ls) <(ls)\n");
        assert_eq!(code("echo ${A} {a,b} [ -f x ]"), "echo ${A} {a,b} [ -f x ]\n");
    }

    #[test]
    fn code_in_other_files() {
        let file = |path: &str| File { path: path.into(), data: Vec::new().into(), executable: false };
        let (make, _) = blocks(&file("Makefile"), "A = 1\nall:\n\t@echo $(A) $$HOME\n");
        assert_eq!(make[0].code, "\n\necho ${A} $HOME\n");
        let (page, _) = blocks(&file("a.html"), "<p>\n<script>go()</script><script type='text/x'>no</script>");
        assert_eq!((page.len(), page[0].line, page[0].code.as_str()), (1, 2, "go()"));
        let cells = r#"{"cells":[{"cell_type":"code","source":["!ls\n","x = 1"]},{"cell_type":"markdown","source":"`git status`"}]}"#;
        let (cells, _) = blocks(&file("a.ipynb"), cells);
        assert_eq!(cells.iter().map(|b| b.code.as_str()).collect::<Vec<_>>(), ["ls", "x = 1", "git status"]);
        let (scripts, _) = blocks(&file("package.json"), "{\n\"scripts\": {\n\"postinstall\": \"node x.js\"}}");
        assert_eq!((scripts[0].line, scripts[0].code.as_str()), (3, "node x.js"));
        assert!(blocks(&file("a.rb"), "puts 1").1.is_some());
    }

    #[test]
    fn roles() {
        for (path, expected) in [
            ("skills/a/SKILL.md", Role::Loaded),
            ("commands/go.md", Role::Loaded),
            ("skills/a/references/api.md", Role::Reference),
            ("README.md", Role::About),
            ("skills/a/README.de.md", Role::About),
            ("a.sh", Role::Script),
            ("tests/a.sh", Role::Test),
            ("src/a.test.ts", Role::Test),
        ] {
            assert_eq!(role(path, false), expected, "{path}");
        }
    }
}
