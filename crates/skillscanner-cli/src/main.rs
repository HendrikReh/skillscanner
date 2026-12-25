//! The command line client. It only talks to the engine through the API.

mod sarif;
mod show;

use std::{
    collections::HashSet,
    fmt,
    io::{self, IsTerminal as _, Write as _},
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use skillscanner_api::{
    Agent, CompareRequest, CompareWith, Decision, Engine, EventKind, InventoryQuery, Item, JobId, Outcome,
    RemoteSource, ScanRequest, Source, visible,
};
use skillscanner_client::{Service, socket_file};
use skillscanner_engine::{LocalEngine, Locations};

/// Checks AI agent skills and plugins before they run on your computer.
///
/// Nothing that is checked is ever run. Only `scan` with a web address and `compare` use the network.
#[derive(Parser)]
#[command(name = "skillscanner", version, max_term_width = 100)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Read the settings from this file instead of ~/.config/skillscanner/config.yaml
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Read your rules from this file instead of ~/.config/skillscanner/policy.yaml
    #[arg(long, global = true, value_name = "FILE")]
    policy: Option<PathBuf>,
    /// Refuse everything that would need the network
    #[arg(long, global = true)]
    offline: bool,
    /// Let the background service do the work, with its own settings. Start it with `skillscannerd`
    #[arg(long, global = true, conflicts_with_all = ["config", "policy", "offline"])]
    service: bool,
}

#[derive(Subcommand)]
enum Command {
    /// List what your agents have installed
    List {
        #[command(flatten)]
        filter: Filter,
        #[arg(long, value_enum, default_value_t)]
        format: Format,
    },
    /// Check installed items, folders and files on this computer, or a git repository
    ///
    /// The exit code is 0 if everything passed, 1 if something needs a review or is blocked,
    /// 2 if the scan failed, and 3 if nothing was found but parts could not be checked.
    #[command(group(ArgGroup::new("what").args(["paths", "installed"]).required(true)))]
    Scan {
        /// Folders, .md files, .zip, .skill, .plugin, .mcpb or .dxt archives, or one https:// address
        #[arg(value_name = "PATH")]
        paths: Vec<String>,
        #[command(flatten)]
        place: Place,
        /// Check everything that your agents have installed
        #[arg(long)]
        installed: bool,
        #[command(flatten)]
        filter: Filter,
        /// Show every finding, ability and unread file
        #[arg(long)]
        details: bool,
        /// `sarif` is for code hosts and editors
        #[arg(long, value_enum, default_value_t)]
        format: ReportFormat,
    },
    /// Compare an installed plugin or skill with its git repository
    ///
    /// Shows what an update would change. The exit code is 0 if both are the same, 1 if they
    /// differ, 2 if the comparison failed, and 3 if no difference was found but parts could not be
    /// compared.
    Compare {
        /// The name of the item, or its ID from `list --format json`
        item: String,
        /// Compare with the commit that was installed, to see if the copy was changed since
        #[arg(long, conflicts_with = "with")]
        installed: bool,
        /// Compare with this https:// address instead of the recorded one
        #[arg(long, value_name = "URL")]
        with: Option<String>,
        #[command(flatten)]
        place: Place,
        /// Only look for the item in this agent
        #[arg(long, value_name = "AGENT", value_parser = agent)]
        agent: Option<Agent>,
        /// Show the changed lines
        #[arg(long)]
        details: bool,
        #[arg(long, value_enum, default_value_t)]
        format: Format,
    },
    /// Explain a rule that a report names, or list all rules
    Explain {
        /// For example `hidden.comment`, or only `hidden`
        rule: Option<String>,
        #[arg(long, value_enum, default_value_t)]
        format: Format,
    },
}

/// A place in a git repository.
#[derive(Args)]
struct Place {
    /// The branch, tag or full commit ID to read from the repository
    #[arg(long = "ref", value_name = "REF")]
    reference: Option<String>,
    /// Only this folder of the repository
    #[arg(long, value_name = "FOLDER")]
    path: Option<String>,
}

impl Place {
    fn is_empty(&self) -> bool {
        self.reference.is_none() && self.path.is_none()
    }

    fn of(self, url: String) -> RemoteSource {
        RemoteSource { url, reference: self.reference, path: self.path }
    }
}

#[derive(Args)]
struct Filter {
    /// Only this agent; can be repeated
    #[arg(long = "agent", value_name = "AGENT", value_parser = agent)]
    agents: Vec<Agent>,
    /// Include disabled items, marketplace catalogues and unused copies
    #[arg(long)]
    all: bool,
    /// Also search your home folder for skills and plugins in unusual places. The system may ask
    /// for access to some folders
    #[arg(long, conflicts_with = "agents")]
    everywhere: bool,
}

#[derive(Clone, Copy, Default, ValueEnum)]
enum Format {
    #[default]
    Text,
    Json,
}

#[derive(Clone, Copy, Default, ValueEnum)]
enum ReportFormat {
    #[default]
    Text,
    Json,
    Sarif,
}

impl From<Filter> for InventoryQuery {
    fn from(filter: Filter) -> Self {
        Self { agents: filter.agents, all: filter.all, everywhere: filter.everywhere }
    }
}

fn agent(name: &str) -> Result<Agent, String> {
    // The names are the ones that the API uses.
    serde_json::from_value(name.into()).map_err(|_| {
        let names = Agent::ALL.iter().filter_map(|agent| serde_json::to_value(agent).ok()?.as_str().map(str::to_owned));
        format!("use one of: {}", names.collect::<Vec<_>>().join(", "))
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    run(cli).unwrap_or_else(|error| {
        // Only the line breaks are our own; see `find`.
        let lines: Vec<_> = error.0.lines().map(visible).collect();
        eprintln!("error: {}", lines.join("\n"));
        ExitCode::from(2)
    })
}

struct Failure(String);

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<E: std::error::Error> From<E> for Failure {
    fn from(error: E) -> Self {
        Self(error.to_string())
    }
}

fn run(Cli { command, config, policy, offline, service }: Cli) -> Result<ExitCode, Failure> {
    let locations = Locations::from_env().ok_or(Failure("your home folder could not be found".into()))?;
    let style = show::Style::new(locations.home.clone());
    let engine: Box<dyn Engine> = if service {
        Box::new(Service::connect(socket_file(&locations.home))?)
    } else {
        let engine = LocalEngine::new(locations).with_files(config, policy);
        Box::new(if offline { engine.offline() } else { engine })
    };
    let engine = &*engine;
    match command {
        Command::List { filter, format } => {
            let inventory = engine.inventory(&filter.into())?;
            print(format, &inventory, || show::inventory(&style, &inventory))?;
            Ok(ExitCode::from(if inventory.problems.is_empty() { 0 } else { 3 }))
        }
        Command::Scan { mut paths, place, installed, filter, details, format } => {
            let is_remote = paths.iter().any(|path| is_remote(path));
            if !installed && (filter.all || filter.everywhere || !filter.agents.is_empty()) {
                return Err(Failure("--agent, --all and --everywhere only work with --installed.".into()));
            }
            if !is_remote && !place.is_empty() {
                return Err(Failure("--ref and --path only work with an https:// address.".into()));
            }
            let source = match paths.len() {
                _ if installed => Source::Installed(filter.into()),
                1 if is_remote => Source::Remote(place.of(paths.remove(0))),
                _ if is_remote => return Err(Failure("Name one https:// address, and nothing else.".into())),
                _ => Source::Local { paths },
            };
            let job = engine.start_scan(ScanRequest { source })?;
            wait(engine, job)?;
            let report = engine.report(job)?;
            match format {
                ReportFormat::Text => write(&show::report(&style, &report, details))?,
                ReportFormat::Json => write(&show::json(&report)?)?,
                ReportFormat::Sarif => {
                    // The engine resolves links in the paths, so this has to as well.
                    let folder = std::env::current_dir().and_then(|folder| folder.canonicalize()).unwrap_or_default();
                    write(&show::json(&sarif::report(&report, &engine.capabilities(), &folder))?)?;
                }
            }
            Ok(ExitCode::from(match report.decision() {
                Decision::Pass => 0,
                Decision::Review | Decision::Block => 1,
                Decision::Incomplete => 3,
            }))
        }
        Command::Compare { item, installed, with, place, agent, details, format } => {
            if with.is_none() && !place.is_empty() {
                return Err(Failure("--ref and --path only work with --with.".into()));
            }
            let with = match with {
                Some(url) => CompareWith::Remote(place.of(url)),
                None if installed => CompareWith::Installed,
                None => CompareWith::Newest,
            };
            let item = find(engine, &item, agent)?;
            let job = engine.start_compare(CompareRequest { item, with })?;
            wait(engine, job)?;
            let comparison = engine.comparison(job)?;
            print(format, &comparison, || show::comparison(&style, &comparison, details))?;
            Ok(ExitCode::from(match comparison.outcome() {
                Outcome::Same => 0,
                Outcome::Different => 1,
                Outcome::Incomplete => 3,
            }))
        }
        Command::Explain { rule, format } => {
            let mut rules = engine.capabilities().rules;
            if let Some(name) = &rule {
                rules.retain(|rule| rule.id == *name || rule.id.split('.').next() == Some(name));
            }
            if rules.is_empty() {
                return Err(Failure("there is no such rule. Run `skillscanner explain` to see them all.".into()));
            }
            print(format, &rules, || show::rules(&style, &rules))?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Finds the ID of an installed item by its name.
fn find(engine: &dyn Engine, name: &str, agent: Option<Agent>) -> Result<String, Failure> {
    let query = InventoryQuery { agents: agent.into_iter().collect(), all: true, everywhere: false };
    let items = engine.inventory(&query)?.items;
    if let Some(item) = items.iter().find(|item| item.id == name) {
        return Ok(item.id.clone());
    }
    let mut found: Vec<_> = items.iter().filter(|item| item.name == name).collect();
    // Unused copies often have the same name.
    if found.iter().any(|item| item.status.is_default()) {
        found.retain(|item| item.status.is_default());
    }
    // The same folder is often linked into several agents, but only one of them knows its source.
    found.sort_by_key(|item| item.upstream.is_none());
    let mut seen = HashSet::new();
    found.retain(|item| seen.insert(item.linked_to.as_ref().unwrap_or(&item.path)));
    match found[..] {
        [] => Err(Failure(format!("nothing named {name} is installed. Run `skillscanner list` to see the names."))),
        [item] => Ok(item.id.clone()),
        _ => {
            let line = |item: &&Item| format!("\n  {}  {}, {}", item.id, item.kind.label(), item.path);
            let lines: String = found.iter().map(line).collect();
            Err(Failure(format!("several items are named {name}. Add --agent, or use the ID of one of them:{lines}")))
        }
    }
}

fn is_remote(path: &str) -> bool {
    path.contains("://") || path.starts_with("git@") || path.starts_with("github.com/")
}

/// Shows progress until the job is done. Ctrl-C stops the job, not the program, so that nothing is
/// left behind and what is done so far is still shown.
fn wait(engine: &dyn Engine, job: JobId) -> Result<(), Failure> {
    let is_interrupted = Arc::new(AtomicBool::new(false));
    let flag = is_interrupted.clone();
    ctrlc::set_handler(move || {
        if flag.swap(true, Ordering::Relaxed) {
            std::process::exit(130);
        }
    })?;
    let show_progress = io::stderr().is_terminal();
    let (mut seen, mut total, mut done) = (0, 0, 0);
    let progress = |text: &str| {
        if show_progress {
            eprint!("\r\x1b[2K{text}");
        }
    };
    loop {
        if is_interrupted.load(Ordering::Relaxed) {
            engine.cancel(job)?;
        }
        for event in engine.events(job, seen, Duration::from_millis(200))? {
            seen = event.seq;
            let short = |name: &str| visible(name).chars().take(60).collect::<String>();
            match event.kind {
                EventKind::Fetching { url } => progress(&format!("reading {}", short(&url))),
                EventKind::Started { items } => total = items,
                EventKind::ItemStarted { name, .. } => progress(&format!("{}/{total} {}", done + 1, short(&name))),
                EventKind::ItemFinished { .. } => done += 1,
                EventKind::Finished => {
                    progress("");
                    return Ok(());
                }
            }
        }
    }
}

fn print(format: Format, value: &impl Serialize, text: impl FnOnce() -> String) -> Result<(), Failure> {
    write(&match format {
        Format::Text => text(),
        Format::Json => show::json(value)?,
    })
}

fn write(output: &str) -> Result<(), Failure> {
    match io::stdout().write_all(output.as_bytes()) {
        // The reader, such as `head`, has seen enough.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}
