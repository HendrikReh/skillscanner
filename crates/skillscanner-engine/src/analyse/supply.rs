//! Packages that an item installs or runs. Their code is not part of the item, so it was not read.

use std::{
    collections::{BTreeMap, HashSet},
    sync::LazyLock,
};

use regex::Regex;
use serde_json::Value;
use skillscanner_api::{Ability, AbilityKind, Confidence, Finding, Gap, Severity};

use super::{
    behaviour::{Followed, described, started},
    code::{Manager, Package},
    needs::{Needs, bare_name, is_alias, is_elsewhere, is_public_registry},
    units::{self, Role},
};
use crate::{
    components::Start,
    finding::{ability, at, finding},
    parse::{self, line_at, line_of},
    tree::{File, Tree},
};

#[derive(Default)]
pub(super) struct Supply {
    pub findings: Vec<Finding>,
    pub abilities: Vec<Ability>,
    pub gaps: Vec<Gap>,
    pub needs: Needs,
}

/// A file that lists packages.
struct Manifest<'a> {
    path: &'a str,
    packages: Vec<Package>,
    /// Only whoever develops or tests the item needs them.
    extra: Vec<Package>,
    /// The file says that they do not come from a public list.
    elsewhere: HashSet<String>,
    is_cut: bool,
}

/// How many names a gap shows.
const SHOWN: usize = 4;
const MAX_PACKAGES: usize = 1_000;

static EXACT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:@|==\s*)v?\d+(?:\.\d+){1,3}[\w.+-]*$|[@#][0-9a-f]{7,40}$|:v?\d+(?:\.\d+){2}[\w.-]*$|@sha256:[0-9a-f]{64}$",
    )
    .expect("valid pattern")
});
static REQUIREMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(.*)$").expect("valid pattern"));
/// Settings that a script carries in a comment, for `uv run` and `pipx run`.
static SCRIPT_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?ms)^# /// script\s*$(.*?)^# ///\s*$").expect("valid pattern"));
static LOCKED_ADDRESS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"https?://([\w.-]+)[^\s"')]*\.(?:tgz|tar\.gz|whl|zip)"#).expect("valid pattern"));

/// Often used packages. A name that differs from one of them by one letter is worth a look.
const NPM: &str = " react react-dom next vue angular express lodash axios chalk commander typescript webpack babel eslint prettier \
    jest mocha chai vite rollup esbuild dotenv moment dayjs date-fns uuid nanoid yargs inquirer glob rimraf mkdirp semver \
    request node-fetch undici cheerio puppeteer playwright jsdom sharp zod ajv joi rxjs redux mobx socket.io ws mongoose \
    mongodb mysql mysql2 sqlite3 better-sqlite3 redis ioredis prisma sequelize typeorm knex graphql apollo-server fastify \
    koa body-parser cors helmet passport jsonwebtoken bcrypt bcryptjs crypto-js nodemailer aws-sdk firebase stripe openai \
    anthropic langchain tailwindcss postcss autoprefixer sass styled-components framer-motion three d3 chart.js echarts \
    electron cross-env cross-spawn execa shelljs concurrently nodemon husky lint-staged ts-node tsx turbo pnpm yarn \
    mermaid marked markdown-it highlight.js prismjs handlebars mustache ejs pug xml2js js-yaml yaml csv-parse papaparse \
    archiver adm-zip jszip tar unzipper form-data multer winston pino debug bluebird underscore jquery bootstrap ";
const PYPI: &str = " requests numpy pandas scipy matplotlib seaborn scikit-learn tensorflow torch torchvision transformers keras \
    flask django fastapi uvicorn gunicorn starlette pydantic sqlalchemy alembic psycopg2 psycopg2-binary pymongo redis celery \
    boto3 botocore awscli google-cloud-storage azure-identity openai anthropic langchain tiktoken httpx aiohttp urllib3 \
    beautifulsoup4 lxml selenium playwright scrapy pillow opencv-python imageio pytest tox black ruff mypy flake8 isort \
    pylint setuptools wheel pip virtualenv poetry pipenv click typer rich tqdm colorama python-dotenv pyyaml toml jinja2 \
    markdown cryptography pycryptodome paramiko fabric ansible jupyter notebook ipython jupyterlab streamlit gradio plotly \
    bokeh dash networkx sympy statsmodels xgboost lightgbm nltk spacy gensim huggingface-hub datasets accelerate \
    sentencepiece protobuf grpcio certifi chardet idna six attrs python-dateutil pytz simplejson orjson openpyxl xlsxwriter \
    python-docx python-pptx pypdf pypdf2 pdfplumber reportlab pymupdf discord.py tweepy praw slack-sdk telethon web3 ";
/// Honest packages whose name is close to one of those above.
const NEIGHBOURS: &str = " preact vuex nuxt mysql pnpm yarn axis chai koa yargs request requests tar tsx ts-node jose jest ajv \
    jsdom redux redis chalk typer mypy numpy numba pypdf pypdf2 pypdf3 pypdfium2 httpx httpx2 http2 flask flasks torch \
    dash bash boto boto3 rich ruff toml tomli tox lxml plotly cheerio marked markdown debug deno react-is openapi opencv \
    glob globe gradio notebook pillow tabulate nextra vitest lodash-es lodash.get mongodb mongoose sass scss stylus \
    uuid uuidv7 ulid yaml pyaml ws wsl vite vitepress d3 d4 dayjs fastmcp hono sharp shark tqdm typeorm pg pug pino \
    execa execa-js three threejs celery colorama colorlog django-cors jupyter mustache keras sequelize semver click recharts react-dnd nodemon ";

pub(super) fn check(
    tree: &Tree,
    texts: &[(&File, std::borrow::Cow<str>)],
    followed: &Followed,
    starts: &[Start],
) -> Supply {
    let mut out = Supply::default();
    // What the item needs, with the place that says so.
    let mut needed: BTreeMap<String, (String, u32)> = BTreeMap::new();
    let mut named = HashSet::new();

    for (file, text) in texts {
        out.needs.add_file(file, text, units::role(&file.path, false) == Role::Test);
    }
    for unit in &followed.units {
        let start = unit.started_by.map(|index| &starts[index]);
        for package in &unit.out.packages {
            if matches!(unit.role, Role::About | Role::Test) {
                continue;
            }
            check_name(&mut out, &mut named, unit.path, package, start.is_some());
            out.needs.add_package(package, None, false, at(unit.path, Some(package.line)));
            let severity = if start.is_some() { Severity::Review } else { Severity::Info };
            // Installing the newest version once is normal. Running it each time is not.
            if package.runs && !is_exact(&package.name) {
                let mut advice = "Name an exact version, so that nobody can replace the code later.".to_owned();
                if let Some(start) = start {
                    advice = format!("{} {advice}", started(start));
                }
                let title = format!("Runs whatever version of {} is newest", bare_name(package));
                let rule = ("supply.unpinned-package", severity, Confidence::High);
                out.findings.push(finding(rule, title, at(unit.path, Some(package.line)), &package.name, &advice));
            }
            if unit.role != Role::Reference || start.is_some() {
                needed.entry(described(package)).or_insert((unit.path.to_owned(), package.line));
            }
        }
    }
    for (file, text) in texts {
        let role = units::role(&file.path, false);
        let is_foreign = role == Role::Test || file.path.split('/').any(|part| part == "node_modules");
        other_registry(&mut out, file, text);
        if is_foreign {
            continue;
        }
        let Some(manifest) = manifest(file, text) else { continue };
        install_script(&mut out, file, text);
        let mut missing = Vec::new();
        out.needs.is_cut |= manifest.is_cut;
        for (package, is_extra) in
            manifest.packages.iter().map(|one| (one, false)).chain(manifest.extra.iter().map(|one| (one, true)))
        {
            if manifest.elsewhere.contains(bare_name(package)) {
                out.needs.add_elsewhere(&package.name);
            } else {
                let folder = file.path.rsplit_once('/').map_or("", |(folder, _)| folder);
                out.needs.add_package(package, Some(folder), is_extra, at(manifest.path, Some(package.line)));
            }
        }
        for package in &manifest.packages {
            check_name(&mut out, &mut named, manifest.path, package, false);
            let folder = file.path.rsplit_once('/').map_or(String::new(), |(folder, _)| format!("{folder}/"));
            let bare = bare_name(package);
            if tree.below(&format!("{folder}node_modules/{bare}/")).is_empty() {
                missing.push(package);
            }
        }
        if let Some(first) = missing.first() {
            let count = missing.len();
            let detail =
                format!("{count} {} from {}", if count == 1 { "package" } else { "packages" }, first.manager.label());
            out.abilities.push(ability(AbilityKind::Installs, &detail, &at(manifest.path, Some(first.line))));
            for package in missing {
                needed.entry(described(package)).or_insert((manifest.path.to_owned(), package.line));
            }
        }
    }
    // One gap per file that asks for packages.
    let mut by_file: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (package, (path, _)) in &needed {
        by_file.entry(path).or_default().push(package);
    }
    for (path, packages) in by_file {
        let shown = packages[..packages.len().min(SHOWN)].join(", ");
        let more = packages.len().saturating_sub(SHOWN);
        let more = if more > 0 { format!(" and {more} more") } else { String::new() };
        let noun = if packages.len() == 1 { "a package that was" } else { "packages that were" };
        out.gaps.push(Gap { path: path.to_owned(), reason: format!("needs {noun} not read: {shown}{more}"), files: 0 });
    }
    out
}

fn is_exact(name: &str) -> bool {
    EXACT.is_match(name)
}

fn check_name(out: &mut Supply, named: &mut HashSet<String>, path: &str, package: &Package, is_auto: bool) {
    if !named.insert(described(package)) {
        return;
    }
    let place = at(path, Some(package.line));
    if is_elsewhere(&package.name) {
        // `name @ git+https://…` and `npm install https://…`
        let is_public = ["github.com/", "github:", "gitlab.com/"].iter().any(|host| package.name.contains(host));
        let is_fine = is_exact(&package.name) || is_public && !is_auto;
        let severity = if is_fine { Severity::Info } else { Severity::Review };
        let title = "Installs a package straight from a repository or a web address";
        let advice = "No package index checks or keeps this code, and it can change at any time. Name a commit.";
        out.findings.push(finding(
            ("supply.other-source", severity, Confidence::High),
            title,
            place,
            &package.name,
            advice,
        ));
        return;
    }
    let known = match package.manager {
        Manager::Npm => NPM,
        Manager::PyPi => PYPI,
        Manager::Other(_) => return,
    };
    let name = bare_name(package).to_lowercase().replace('_', "-");
    if let Some(usual) = imitates(&name, known) {
        let title = format!("The package name {name} is almost {usual}");
        let advice = "Attackers publish packages under names like this. Check that the author means it.";
        out.findings.push(finding(
            ("supply.typosquat", Severity::Review, Confidence::Medium),
            title,
            place,
            &package.name,
            advice,
        ));
    }
}

/// Whether many people use it. Attackers sometimes get a single version of such a package.
pub(crate) fn is_well_known(name: &str) -> bool {
    [NPM, PYPI].iter().any(|list| list.contains(&format!(" {} ", name.to_lowercase())))
}

/// The well-known package that this name looks like.
fn imitates<'a>(name: &str, known: &'a str) -> Option<&'a str> {
    let is_known = |list: &str| list.contains(&format!(" {name} "));
    if name.len() < 5 || name.starts_with('@') || is_known(NPM) || is_known(PYPI) || is_known(NEIGHBOURS) {
        return None;
    }
    known.split_whitespace().filter(|usual| usual.len() >= 5).find(|usual| {
        // `python-requests` and `requestss`, but not the versions `mysql2` or plain plurals of words.
        let is_number = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-') == *usual;
        !is_number && (is_one_edit(name, usual) || name.replace(['-', '.'], "") == usual.replace(['-', '.'], ""))
    })
}

/// One letter added, left out or changed, or two neighbours swapped.
fn is_one_edit(a: &str, b: &str) -> bool {
    let (a, b) = if a.len() <= b.len() { (a.as_bytes(), b.as_bytes()) } else { (b.as_bytes(), a.as_bytes()) };
    if b.len() - a.len() > 1 || a == b {
        return false;
    }
    let same = a.iter().zip(b).take_while(|(a, b)| a == b).count();
    if a.len() < b.len() {
        return a[same..] == b[same + 1..];
    }
    let is_swap =
        same + 1 < a.len() && a[same] == b[same + 1] && a[same + 1] == b[same] && a[same + 2..] == b[same + 2..];
    a[same + 1..] == b[same + 1..] || is_swap
}

/// Reads a file that lists packages.
fn manifest<'a>(file: &'a File, text: &str) -> Option<Manifest<'a>> {
    let name = file.path.rsplit('/').next().unwrap_or(&file.path).to_lowercase();
    let (mut packages, mut extra, mut elsewhere) = (Vec::new(), Vec::new(), HashSet::new());
    let mut is_cut = false;
    // The line is only looked for if it is needed, because that takes time.
    let mut add_to = |list: &mut Vec<Package>, manager, name: String, line: &dyn Fn(&str) -> u32| {
        if list.len() < MAX_PACKAGES {
            let line = line(&name);
            list.push(Package { manager, name, line, runs: false });
        } else {
            is_cut = true;
        }
    };
    if name == "package.json" {
        let value = parse::json(text).ok()?;
        for key in ["dependencies", "optionalDependencies", "peerDependencies", "devDependencies"] {
            for (name, version) in value[key].as_object().into_iter().flatten() {
                let version = version.as_str().unwrap_or_default();
                let is_local =
                    ["file:", "workspace:", "link:", "portal:"].iter().any(|start| version.starts_with(start));
                if is_local {
                    continue;
                }
                let is_address = is_elsewhere(version) || version.contains('/') && !version.starts_with("npm:");
                let whole = match version.strip_prefix("npm:") {
                    Some(real) if is_alias(real) => real.to_owned(),
                    Some(version) => format!("{name}@{version}"),
                    None if is_address => version.to_owned(),
                    None => format!("{name}@{version}"),
                };
                let list = if key.starts_with('p') || key.starts_with("dev") { &mut extra } else { &mut packages };
                add_to(list, Manager::Npm, whole, &|_| line_of(text, &format!("\"{name}\"")).unwrap_or(1));
            }
        }
    } else if name.starts_with("requirements") && (name.ends_with(".txt") || name.ends_with(".in")) {
        let mut is_public = true;
        for (index, line) in text.lines().enumerate() {
            let line = line.split(" #").next().unwrap_or(line).trim();
            if let Some(found) = requirement(line) {
                add_to(&mut packages, Manager::PyPi, found, &|_| index as u32 + 1);
            }
            let address = line.strip_prefix("--index-url").or_else(|| line.strip_prefix("-i "));
            is_public &= address.is_none_or(|address| is_public_registry(address.trim_start_matches([' ', '='])));
        }
        if !is_public {
            elsewhere.extend(packages.iter().map(|package| bare_name(package).to_owned()));
        }
    } else if name == "pyproject.toml" {
        let value = parse::toml(text).ok()?;
        for found in python_dependencies(&value["project"]) {
            add_to(&mut packages, Manager::PyPi, found, &|name| line_of(text, name).unwrap_or(1));
        }
        let project = value["project"]["optional-dependencies"].as_object();
        let groups =
            project.into_iter().chain(value["dependency-groups"].as_object()).flat_map(serde_json::Map::values);
        for found in groups.flat_map(python_list) {
            add_to(&mut extra, Manager::PyPi, found, &|name| line_of(text, name).unwrap_or(1));
        }
        for (name, _) in value["tool"]["uv"]["sources"].as_object().into_iter().flatten() {
            elsewhere.insert(name.clone());
        }
        let poetry = &value["tool"]["poetry"];
        let groups = poetry["group"].as_object().into_iter().flat_map(serde_json::Map::values);
        let groups = groups.map(|group| (&group["dependencies"], true)).chain([(&poetry["dev-dependencies"], true)]);
        for (list, is_extra) in [(&poetry["dependencies"], false)].into_iter().chain(groups) {
            for (name, wanted) in list.as_object().into_iter().flatten().filter(|(name, _)| *name != "python") {
                if ["source", "git", "path", "url"].iter().any(|key| !wanted[key].is_null()) {
                    elsewhere.insert(name.clone());
                }
                let wanted = wanted.as_str().or(wanted["version"].as_str()).unwrap_or_default().trim_start_matches('=');
                let is_exact = wanted.starts_with(|c: char| c.is_ascii_digit()) && !wanted.contains(['*', ',', ' ']);
                let whole = if is_exact { format!("{name}=={wanted}") } else { name.clone() };
                let list = if is_extra { &mut extra } else { &mut packages };
                add_to(list, Manager::PyPi, whole, &|_| line_of(text, name).unwrap_or(1));
            }
        }
    } else if name.ends_with(".py") {
        let header = SCRIPT_HEADER.captures(text)?.get(1)?;
        let lines = header.as_str().lines().map(|line| line.trim_start_matches('#').trim_start());
        let value = parse::toml(&lines.collect::<Vec<_>>().join("\n")).ok()?;
        for found in python_dependencies(&value) {
            let start = line_at(text, header.start());
            add_to(&mut packages, Manager::PyPi, found, &|name| line_of(text, name).unwrap_or(start));
        }
    } else {
        return None;
    }
    Some(Manifest { path: &file.path, packages, extra, elsewhere, is_cut })
}

fn python_dependencies(value: &Value) -> Vec<String> {
    python_list(&value["dependencies"])
}

fn python_list(list: &Value) -> Vec<String> {
    list.as_array().into_iter().flatten().filter_map(Value::as_str).filter_map(requirement).collect()
}

fn requirement(line: &str) -> Option<String> {
    if line.is_empty() || line.starts_with(['#', '-', '.', '/']) {
        return None;
    }
    // `name==1.0.0 ; for some systems --hash=sha256:… \`
    let line = line.split(';').next().unwrap_or(line).split(" --").next().unwrap_or(line);
    let line = line.trim_end_matches('\\').trim();
    (is_elsewhere(line) || REQUIREMENT.is_match(line)).then(|| line.to_owned())
}

/// Commands that npm runs by itself when the folder is installed.
fn install_script(out: &mut Supply, file: &File, text: &str) {
    if !file.path.ends_with("package.json") {
        return;
    }
    let Ok(value) = parse::json(text) else { return };
    for name in ["preinstall", "install", "postinstall"] {
        if let Some(command) = value["scripts"][name].as_str() {
            out.findings.push(finding(
                ("supply.install-script", Severity::Review, Confidence::High),
                "Runs a command when its packages are installed",
                at(&file.path, line_of(text, command)),
                &format!("{name}: {command}"),
                "Read the command first. Installing with --ignore-scripts keeps it from running.",
            ));
        }
    }
}

/// Settings and lock files that take packages from somewhere else.
fn other_registry(out: &mut Supply, file: &File, text: &str) {
    let name = file.path.rsplit('/').next().unwrap_or(&file.path);
    let is_settings = matches!(name, ".npmrc" | ".yarnrc" | ".yarnrc.yml" | "pip.conf" | "bunfig.toml" | "uv.toml");
    let is_lock =
        matches!(name, "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "bun.lock" | "uv.lock" | "poetry.lock");
    if !is_settings && !is_lock {
        return;
    }
    const USUAL: [&str; 9] = [
        "npmjs.org",
        "npmjs.com",
        "yarnpkg.com",
        "pypi.org",
        "pythonhosted.org",
        "github.com",
        "jsr.io",
        "download.pytorch.org",
        "download-r2.pytorch.org",
    ];
    let mut seen = HashSet::new();
    let settings = text.lines().filter(|line| line.contains("registry") || line.contains("index")).filter_map(|line| {
        let start = line.find("://")? + 3;
        let host = line[start..].split(['/', '"', '\'', ' ', ':']).next()?;
        Some((host, line_of(text, line)?))
    });
    let locked = LOCKED_ADDRESS.captures_iter(text).filter_map(|found| {
        let host = found.get(1)?;
        Some((host.as_str(), line_at(text, host.start())))
    });
    let all: Vec<_> = if is_settings { settings.collect() } else { locked.take(20_000).collect() };
    for (host, line) in all {
        let is_usual = USUAL.iter().any(|usual| host == *usual || host.ends_with(&format!(".{usual}")));
        if !is_usual && host != "localhost" && seen.len() < 10 && seen.insert(host.to_owned()) {
            out.findings.push(finding(
                ("supply.other-source", Severity::Review, Confidence::High),
                format!("Installs packages from {host} instead of the usual place"),
                at(&file.path, Some(line)),
                text.lines().nth(line as usize - 1).unwrap_or_default(),
                "Whoever runs that server decides what you get. Check that you trust it.",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        for (name, expected) in [
            ("a@1.2.3", true),
            ("a@1.2", true),
            ("@s/a@1.2.3-beta.1", true),
            ("a==2.0", true),
            ("a", false),
            ("a@latest", false),
            ("a@^1.2.3", false),
            ("a>=1.0", false),
            ("git+https://x.example/r@0123456789abcdef0123456789abcdef01234567", true),
            ("git+https://x.example/r", false),
            ("mcp/tool:latest", false),
            ("mcp/tool:1.2.3", true),
        ] {
            assert_eq!(is_exact(name), expected, "{name}");
        }
    }

    #[test]
    fn names_that_imitate() {
        for (name, list, expected) in [
            ("expresss", NPM, Some("express")),
            ("lodahs", NPM, Some("lodash")),
            ("axois", NPM, Some("axios")),
            ("crossenv", NPM, Some("cross-env")),
            ("reqeusts", PYPI, Some("requests")),
            ("requets", PYPI, Some("requests")),
            ("python-dotenvv", PYPI, Some("python-dotenv")),
            ("beautifulsoup", PYPI, Some("beautifulsoup4")),
            ("preact", NPM, None),
            ("express", NPM, None),
            ("mysql2", NPM, None),
            ("my-own-tool", NPM, None),
            ("@scope/expresss", NPM, None),
        ] {
            assert_eq!(imitates(name, list), expected, "{name}");
        }
    }

    #[test]
    fn lists_of_packages() {
        let read = |path: &str, text: &str| {
            let file = File { path: path.into(), data: Vec::new().into(), executable: false };
            manifest(&file, text)
                .map(|found| found.packages.iter().map(|p| (p.name.clone(), p.line)).collect::<Vec<_>>())
        };
        let json = "{\"dependencies\": {\n\"a\": \"^1.0.0\",\n\"b\": \"file:../b\",\n\"c\": \"github:x/c\"},\n\"devDependencies\": {\"d\": \"1\"}}";
        assert_eq!(read("package.json", json), Some(vec![("a@^1.0.0".into(), 2), ("github:x/c".into(), 4)]));
        let list = "# x\nrequests==2.0  # y\n-r other.txt\n\nuvicorn[standard]>=1 ; python_version > '3'\n";
        assert_eq!(
            read("requirements.txt", list),
            Some(vec![("requests==2.0".into(), 2), ("uvicorn[standard]>=1".into(), 5)])
        );
        let script = "# /// script\n# requires-python = \">=3.11\"\n# dependencies = [\n#   \"httpx\",\n# ]\n# ///\nimport httpx\n";
        assert_eq!(read("a.py", script), Some(vec![("httpx".into(), 4)]));
        assert_eq!(read("b.py", "import os"), None);
        assert_eq!(
            read("pyproject.toml", "[project]\ndependencies = [\"rich>=1\"]"),
            Some(vec![("rich>=1".into(), 2)])
        );
    }
}
