//! The command line client. It only talks to the engine through the API.

mod show;

use std::{
    fmt,
    io::{self, IsTerminal as _, Write as _},
    process::ExitCode,
    time::Duration,
};

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use skillscanner_api::{Agent, Decision, Engine, EventKind, InventoryQuery, Report, ScanRequest, Source, visible};
use skillscanner_engine::{LocalEngine, Locations};

/// Checks AI agent skills and plugins before they run on your computer.
///
/// Nothing that is checked is ever run, and no network connection is made.
#[derive(Parser)]
#[command(name = "skillscanner", version, max_term_width = 100)]
struct Cli {
    #[command(subcommand)]
    command: Command,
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
    /// Check installed items, or a folder or file on this computer
    ///
    /// The exit code is 0 if everything passed, 1 if something needs a review or is blocked,
    /// 2 if the scan failed, and 3 if nothing was found but parts could not be checked.
    #[command(group(ArgGroup::new("what").args(["path", "installed"]).required(true)))]
    Scan {
        /// A folder, a .md file, or a .zip, .skill, .plugin, .mcpb or .dxt archive
        path: Option<String>,
        /// Check everything that your agents have installed
        #[arg(long)]
        installed: bool,
        #[command(flatten)]
        filter: Filter,
        /// Show every finding, ability and unread file
        #[arg(long)]
        details: bool,
        #[arg(long, value_enum, default_value_t)]
        format: Format,
    },
}

#[derive(Args)]
struct Filter {
    /// Only this agent; can be repeated
    #[arg(long = "agent", value_name = "AGENT", value_parser = agent)]
    agents: Vec<Agent>,
    /// Include disabled items, marketplace catalogues and unused copies
    #[arg(long)]
    all: bool,
}

#[derive(Clone, Copy, Default, ValueEnum)]
enum Format {
    #[default]
    Text,
    Json,
}

impl From<Filter> for InventoryQuery {
    fn from(filter: Filter) -> Self {
        Self { agents: filter.agents, all: filter.all }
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
    run(cli.command).unwrap_or_else(|error| {
        eprintln!("error: {}", visible(&error.to_string()));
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

fn run(command: Command) -> Result<ExitCode, Failure> {
    let locations = Locations::from_env().ok_or(Failure("your home folder could not be found".into()))?;
    let style = show::Style::new(locations.home.clone());
    let engine = LocalEngine::new(locations);
    match command {
        Command::List { filter, format } => {
            let inventory = engine.inventory(&filter.into())?;
            print(format, &inventory, || show::inventory(&style, &inventory))?;
            Ok(ExitCode::from(if inventory.problems.is_empty() { 0 } else { 3 }))
        }
        Command::Scan { path, filter, details, format, .. } => {
            let source = match path {
                Some(path) if is_remote(&path) => {
                    return Err(Failure(
                        "git repositories cannot be scanned yet. Clone it, then scan the folder.".into(),
                    ));
                }
                Some(_) if filter.all || !filter.agents.is_empty() => {
                    return Err(Failure("--agent and --all only work with --installed.".into()));
                }
                Some(path) => Source::Local { path },
                None => Source::Installed(filter.into()),
            };
            let report = scan(&engine, ScanRequest { source })?;
            print(format, &report, || show::report(&style, &report, details))?;
            Ok(ExitCode::from(match report.decision() {
                Decision::Pass => 0,
                Decision::Review | Decision::Block => 1,
                Decision::Incomplete => 3,
            }))
        }
    }
}

fn is_remote(path: &str) -> bool {
    path.contains("://") || path.starts_with("git@") || path.starts_with("github.com/")
}

fn scan(engine: &dyn Engine, request: ScanRequest) -> Result<Report, Failure> {
    let job = engine.start_scan(request)?;
    let show_progress = io::stderr().is_terminal();
    let (mut seen, mut total) = (0, 0);
    loop {
        for event in engine.events(job, seen, Duration::from_secs(60))? {
            seen = event.seq;
            match event.kind {
                EventKind::Started { items } => total = items,
                EventKind::ItemStarted { index, name } if show_progress => {
                    let name: String = visible(&name).chars().take(50).collect();
                    eprint!("\r\x1b[2K{}/{total} {name}", index + 1);
                }
                EventKind::Finished => {
                    if show_progress {
                        eprint!("\r\x1b[2K");
                    }
                    return Ok(engine.report(job)?);
                }
                _ => {}
            }
        }
    }
}

fn print(format: Format, value: &impl Serialize, text: impl FnOnce() -> String) -> Result<(), Failure> {
    let output = match format {
        Format::Text => text(),
        Format::Json => show::json(value)?,
    };
    match io::stdout().write_all(output.as_bytes()) {
        // The reader, such as `head`, has seen enough.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}
