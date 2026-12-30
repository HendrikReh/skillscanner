//! The command line client. It only talks to the engine through the API.

mod sarif;
mod show;

use std::{
    collections::HashSet,
    fmt,
    io::{self, IsTerminal as _, Read as _, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use skillscanner_api::{
    ActionId, ActionKind, ActionRequest, ActionState, Agent, BenefitRequest, CompareRequest, CompareWith,
    ComparisonEvents, Decision, Engine, Error, EvaluationRequest, EventKind, Grade, InventoryQuery, Item, JobId,
    Machine, OnlineCheck, Outcome, RemoteSource, ScanRequest, Severity, Source, TrialRequest, visible,
};
use skillscanner_client::{Service, socket_file};
use skillscanner_engine::{LocalEngine, Locations};

/// Checks AI agent skills and plugins before they run on your computer.
///
/// Nothing that is checked is ever run on your computer. Only `try` runs it, in a virtual machine
/// without network. The network is used only for web addresses, for `compare` and `vm prepare`, and for
/// the options --osv and --ai. Only purge is irreversible.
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
    /// 2 if the scan failed, and 3 if coverage was incomplete without a review or block.
    /// Check report problems even when review or block takes precedence.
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
        #[command(flatten)]
        online: Online,
        /// Show every finding, ability and unread file
        #[arg(long)]
        details: bool,
        /// `sarif` is for code hosts and editors
        #[arg(long, value_enum, default_value_t)]
        format: ReportFormat,
    },
    /// Say how good skills are, and which installed ones they overlap with
    ///
    /// Looks at the header, the description, named files, size, license and forgotten passwords. This
    /// says nothing about safety, so use `scan` for that. The exit code is 0 if there is nothing to
    /// improve, 1 if there is, 2 if it failed, and 3 if nothing was found but parts could not be read.
    #[command(group(ArgGroup::new("which").args(["items", "installed"]).required(true)))]
    Evaluate {
        /// Folders, files, one https:// address, or the names of installed items
        #[arg(value_name = "ITEM")]
        items: Vec<String>,
        #[command(flatten)]
        place: Place,
        /// Evaluate everything that your agents have installed
        #[arg(long)]
        installed: bool,
        #[command(flatten)]
        filter: Filter,
        /// Show what is good as well
        #[arg(long)]
        details: bool,
        #[arg(long, value_enum, default_value_t)]
        format: Format,
    },
    /// Run an item in a virtual machine, and say what it did
    ///
    /// Starts its hooks, servers and scripts one by one. The virtual machine runs Linux, has no
    /// network, and sees nothing of your computer: its logins and documents are made up. An item can
    /// behave differently there, so a trial without findings does not prove that it is harmless. The exit
    /// code is 0 if nothing was noticed, 1 if something was, 2 if the trial failed, and 3 if nothing was
    /// noticed but parts could not be tried.
    Try {
        /// A folder, file or archive, an https:// address, or the name of an installed item
        item: String,
        #[command(flatten)]
        place: Place,
        /// Only look for an installed item in this agent
        #[arg(long, value_name = "AGENT", value_parser = agent)]
        agent: Option<Agent>,
        /// Which one, if there are several: its name, or its ID from `scan --format json`
        #[arg(long = "item", value_name = "NAME")]
        one: Option<String>,
        /// Instead, let Claude do a task with and without the skill, and say whether it helps. Sends the
        /// text of the skill to the Claude API with your own account there, and costs money
        #[arg(long, conflicts_with = "offline")]
        ai: bool,
        /// The task for --ai, in your words; can be given twice. Without it, Claude proposes one
        #[arg(long = "task", value_name = "TEXT", requires = "ai")]
        tasks: Vec<String>,
        #[command(flatten)]
        consent: Consent,
        /// Show everything that it did and printed
        #[arg(long)]
        details: bool,
        #[arg(long, value_enum, default_value_t)]
        format: Format,
    },
    /// Show whether `try` can run on this computer, or change that
    Vm {
        #[command(subcommand)]
        command: Option<VmCommand>,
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
    /// Check a skill or plugin, and install exactly the files that were checked
    ///
    /// Anything that is there already is kept, so that `undo` can bring it back. What is blocked is
    /// not installed. For this and all other changes, the exit code is 0 if it was done, 1 if you or
    /// Skillscanner refused, and 2 if it failed. With --ai, an incomplete AI review
    /// stops unattended installation (exit 3). In a terminal, omit --yes to decide yourself.
    Install {
        /// A folder, .md file or archive, or an https:// address
        source: String,
        #[command(flatten)]
        place: Place,
        /// Install it for this agent
        #[arg(long, value_name = "AGENT", value_parser = agent)]
        agent: Agent,
        /// Which one, if there are several: its name, or its ID from `scan --format json`
        #[arg(long, value_name = "NAME")]
        item: Option<String>,
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        consent: Consent,
    },
    /// Take items away from your agents, and keep them in a safe place
    Quarantine {
        #[command(flatten)]
        which: Which,
        #[command(flatten)]
        consent: Consent,
    },
    /// Switch items off in the settings of your agents
    Disable {
        #[command(flatten)]
        which: Which,
        #[command(flatten)]
        consent: Consent,
    },
    /// Accept the findings of an item, for exactly its present content
    ///
    /// Always asks, so that a program or an agent cannot approve something by mistake.
    Approve {
        #[command(flatten)]
        which: Which,
        /// Why it is fine. Reports show it
        #[arg(long, value_name = "TEXT")]
        reason: String,
        #[command(flatten)]
        online: Online,
    },
    /// List what was changed with Skillscanner
    History {
        #[arg(long, value_enum, default_value_t)]
        format: Format,
    },
    /// Permanently delete one quarantine and its saved files. Cannot be undone.
    ///
    /// Always asks in a terminal after showing the plan.
    Purge {
        /// Quarantine number from history
        #[arg(value_name = "NUMBER")]
        action: u64,
    },
    /// Take back a change
    #[command(visible_alias = "restore")]
    Undo {
        /// The number of the change from `history`, or the name of what it was about
        change: String,
        #[command(flatten)]
        consent: Consent,
    },
    /// Report when something new is installed, or something installed changes
    ///
    /// The first time, it only takes note of what is there. Later, it also reports what has changed
    /// since the last time. Stop it with Ctrl-C.
    Watch {
        /// `json` prints one line for each change
        #[arg(long, value_enum, default_value_t)]
        format: Format,
    },
    /// Make Claude Code ask Skillscanner before it uses a skill
    ///
    /// Adds two hooks to the settings of Claude Code. Needs version 2.1.295 of it or later.
    Guard {
        /// Only `claude` can ask
        #[arg(value_name = "AGENT", value_parser = agent)]
        agent: Agent,
        #[command(flatten)]
        consent: Consent,
    },
    /// Answers an agent that asks before it uses a skill
    #[command(hide = true)]
    Hook {
        #[arg(value_name = "AGENT", value_parser = agent)]
        agent: Agent,
    },
    /// Explain a rule that a report names, or list all rules
    Explain {
        /// For example `hidden.comment`, or only `hidden`
        rule: Option<String>,
        #[arg(long, value_enum, default_value_t)]
        format: Format,
    },
}

#[derive(Subcommand)]
enum VmCommand {
    /// Download the Linux system for the virtual machine, from the servers of Debian
    Prepare {
        #[command(flatten)]
        consent: Consent,
    },
    /// Delete the Linux system
    Remove,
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
    /// Allow a saved Git login only for this HTTPS host (include any port). Requires an explicit URL.
    #[arg(long, value_name = "HOST")]
    git_auth_host: Option<String>,
}

impl Place {
    fn is_empty(&self) -> bool {
        self.reference.is_none() && self.path.is_none() && self.git_auth_host.is_none()
    }

    fn of(self, url: String) -> RemoteSource {
        RemoteSource { url, reference: self.reference, path: self.path, git_auth_host: self.git_auth_host }
    }
}

/// Checks that send something to a server. They are off unless someone asks for them.
#[derive(Args)]
struct Online {
    /// Also look up the packages that an item names in a public list of malware and weaknesses. Sends
    /// their names and versions to osv.dev
    #[arg(long, conflicts_with = "offline")]
    osv: bool,
    /// Also let Claude read each item and raise concerns. Sends the text of its files to the Claude API
    /// with your own account there, and costs money
    #[arg(long, conflicts_with = "offline")]
    ai: bool,
}

impl From<Online> for Vec<OnlineCheck> {
    fn from(Online { osv, ai }: Online) -> Self {
        let all = [(osv, OnlineCheck::Packages), (ai, OnlineCheck::Ai)];
        all.into_iter().filter(|(is_wanted, _)| *is_wanted).map(|(_, check)| check).collect()
    }
}

#[derive(Args)]
struct Consent {
    /// Do it without asking
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
struct Which {
    /// The names of the items, or their IDs from `list --format json`
    #[arg(required = true, value_name = "ITEM")]
    items: Vec<String>,
    /// Only look for them in this agent
    #[arg(long, value_name = "AGENT", value_parser = agent)]
    agent: Option<Agent>,
}

#[derive(Args)]
struct Filter {
    /// Only this agent; can be repeated
    #[arg(long = "agent", value_name = "AGENT", value_parser = agent)]
    agents: Vec<Agent>,
    /// Include disabled items, marketplace catalogues and unused copies
    #[arg(long)]
    all: bool,
    /// Also search your home folder for skills, plugins and project settings. The system may ask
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
    // Clap can miss conflicts between global options on opposite sides of a
    // subcommand. Check the combined options before contacting the service.
    if service && (offline || config.is_some() || policy.is_some()) {
        return Err(Failure("--service cannot be used with --offline, --config or --policy.".into()));
    }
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
        Command::Scan { paths, place, installed, filter, online, details, format } => {
            let source = source(paths, place, installed, filter)?;
            let job = engine.start_scan(ScanRequest { source, items: Vec::new(), online: online.into() })?;
            wait(engine, job, interrupted()?)?;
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
        Command::Evaluate { items, place, installed, filter, details, format } => {
            // A folder can have the same name as an item that is installed from it.
            let is_name = |item: &String| !is_remote(item) && !Path::new(item).exists();
            let source = if !installed && items.iter().all(is_name) {
                if place.git_auth_host.is_some() {
                    return Err(Failure("--git-auth-host requires an explicit https:// address.".into()));
                }
                let agent = match filter.agents[..] {
                    [] => None,
                    [agent] => Some(agent),
                    _ => return Err(Failure("Name one agent.".into())),
                };
                let ids = items.iter().map(|name| find(engine, name, agent)).collect::<Result<_, _>>()?;
                Source::Items { ids }
            } else {
                source(items, place, installed, filter)?
            };
            let job = engine.start_evaluation(EvaluationRequest::from(source))?;
            wait(engine, job, interrupted()?)?;
            let evaluation = engine.evaluation(job)?;
            print(format, &evaluation, || show::evaluation(&style, &evaluation, details))?;
            Ok(ExitCode::from(match evaluation.grade() {
                Grade::Improve | Grade::Poor => 1,
                Grade::Good if evaluation.is_partial() => 3,
                Grade::Good => 0,
            }))
        }
        Command::Try { item, place, agent, one, ai, tasks, consent, details, format } => {
            if !is_remote(&item) && !place.is_empty() {
                return Err(Failure("--ref, --path and --git-auth-host only work with an https:// address.".into()));
            }
            require_machine(engine)?;
            let is_interrupted = interrupted()?;
            if !consent.yes {
                let (question, refusal) = if !ai {
                    ("Run this item's hooks, servers and scripts in a disposable Linux VM?", "Nothing was run")
                } else if tasks.is_empty() {
                    eprintln!("{}", BenefitRequest::SENDS);
                    ("Send skill text to Anthropic for a paid task proposal?", "Nothing was sent")
                } else {
                    eprintln!("{}", BenefitRequest::SENDS);
                    ("Compare?", "Nothing was compared")
                };
                if !ask(question, refusal, is_interrupted)? {
                    eprintln!("{refusal}.");
                    return Ok(ExitCode::from(1));
                }
            }
            // A folder can have the same name as an item that is installed from it.
            let (source, item) = if !is_remote(&item) && !Path::new(&item).exists() {
                (Source::Items { ids: vec![find(engine, &item, agent)?] }, None)
            } else if agent.is_some() {
                return Err(Failure("--agent only works with the name of an installed item.".into()));
            } else {
                choose(engine, item, place, one)?
            };
            if ai {
                let request = BenefitRequest { expected: None, source, item, tasks };
                return benefit(engine, &style, request, consent.yes, format);
            }
            let job = engine.start_trial(TrialRequest { source, item })?;
            wait(engine, job, is_interrupted)?;
            let trial = engine.trial(job)?;
            print(format, &trial, || show::trial(&style, &trial, details))?;
            Ok(ExitCode::from(match trial.worst() {
                Some(Severity::Review | Severity::Block) => 1,
                _ if trial.is_partial() => 3,
                _ => 0,
            }))
        }
        Command::Vm { command } => machine(engine, command),
        Command::Compare { item, installed, with, place, agent, details, format } => {
            if with.is_none() && !place.is_empty() {
                return Err(Failure("--ref, --path and --git-auth-host only work with --with.".into()));
            }
            let with = match with {
                Some(url) => CompareWith::Remote(place.of(url)),
                None if installed => CompareWith::Installed,
                None => CompareWith::Newest,
            };
            let item = find(engine, &item, agent)?;
            let job = engine.start_compare(CompareRequest { item, with })?;
            wait(engine, job, interrupted()?)?;
            let comparison = engine.comparison(job)?;
            print(format, &comparison, || show::comparison(&style, &comparison, details))?;
            Ok(ExitCode::from(match comparison.outcome() {
                Outcome::Same => 0,
                Outcome::Different => 1,
                Outcome::Incomplete => 3,
            }))
        }
        Command::Install { source, place, agent, item, online, consent } => {
            if !is_remote(&source) && !place.is_empty() {
                return Err(Failure("--ref, --path and --git-auth-host only work with an https:// address.".into()));
            }
            let (source, item) = choose(engine, source, place, item)?;
            act(engine, &style, ActionRequest::Install { source, item, agent, online: online.into() }, consent.yes)
        }
        Command::Quarantine { which, consent } => {
            let mut items = Vec::new();
            for name in &which.items {
                items.push(find(engine, name, which.agent)?);
            }
            act(engine, &style, ActionRequest::Quarantine { items }, consent.yes)
        }
        Command::Disable { which, consent } => {
            let mut items = Vec::new();
            for name in &which.items {
                items.extend(find_switches(engine, name, which.agent)?);
            }
            act(engine, &style, ActionRequest::Disable { items }, consent.yes)
        }
        Command::Approve { which, reason, online } => {
            let [name] = &which.items[..] else { return Err(Failure("Approve one item at a time.".into())) };
            let item = find(engine, name, which.agent)?;
            act(engine, &style, ActionRequest::Approve { item, reason, online: online.into() }, false)
        }
        Command::History { format } => {
            let history = engine.history()?;
            print(format, &history, || show::history(&style, &history))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Purge { action } => act(engine, &style, ActionRequest::Purge { action: ActionId(action) }, false),
        Command::Undo { change, consent } => {
            let action = find_action(engine, &change)?;
            act(engine, &style, ActionRequest::Undo { action }, consent.yes)
        }
        Command::Watch { format } => watch(engine, &style, format),
        Command::Guard { agent, consent } => {
            let program = std::env::current_exe()?.to_string_lossy().into_owned();
            let arguments = vec!["hook".into(), "claude".into()];
            act(engine, &style, ActionRequest::Guard { agent, program, arguments }, consent.yes)
        }
        Command::Hook { .. } => {
            let mut input = String::new();
            io::stdin().read_to_string(&mut input)?;
            if let Some(answer) = skillscanner_client::answer(engine, &input) {
                write(&format!("{answer}\n"))?;
            }
            Ok(ExitCode::SUCCESS)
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

/// What to read, from the arguments of `scan` and `evaluate`.
fn source(mut paths: Vec<String>, place: Place, installed: bool, filter: Filter) -> Result<Source, Failure> {
    let is_remote = paths.iter().any(|path| is_remote(path));
    if !installed && (filter.all || filter.everywhere || !filter.agents.is_empty()) {
        return Err(Failure("--agent, --all and --everywhere only work with --installed.".into()));
    }
    if !is_remote && !place.is_empty() {
        return Err(Failure("--ref, --path and --git-auth-host only work with an https:// address.".into()));
    }
    Ok(match paths.len() {
        _ if installed => Source::Installed(filter.into()),
        1 if is_remote => Source::Remote(place.of(paths.remove(0))),
        _ if is_remote => return Err(Failure("Name one https:// address, and nothing else.".into())),
        _ => Source::Local { paths },
    })
}

fn require_machine(engine: &dyn Engine) -> Result<(), Failure> {
    match engine.machine()? {
        Machine::Ready => {}
        Machine::Missing { .. } => {
            return Err(Failure("this needs a Linux system. Get it with `skillscanner vm prepare`.".into()));
        }
        Machine::Unsupported { reason } => return Err(Failure(reason)),
    }
    Ok(())
}

/// Lets Claude work with and without a skill, after the user has seen the task and the price.
fn benefit(
    engine: &dyn Engine,
    style: &show::Style,
    mut request: BenefitRequest,
    is_agreed: bool,
    format: Format,
) -> Result<ExitCode, Failure> {
    let is_interrupted = interrupted()?;
    let mut proposal_tokens = 0;
    let mut proposal_events = ComparisonEvents::default();
    let mut proposal_calls = Vec::new();
    if request.tasks.is_empty() {
        let job = engine.start_benefit(request.clone())?;
        wait(engine, job, is_interrupted)?;
        let proposal = engine.benefit(job)?;
        request.expected = Some((&proposal.report).into());
        let Some(task) = proposal.proposed else {
            print(format, &proposal, || show::benefit(style, &proposal))?;
            return Ok(ExitCode::from(3));
        };
        proposal_tokens = proposal.tokens;
        proposal_events = proposal.provider_events;
        for note in proposal.provider_models.notes() {
            eprintln!("{note}");
        }
        proposal_calls = proposal.provider_models.proposal;
        if let Some(note) = proposal_events.note() {
            eprintln!("{note}");
        }
        eprintln!("Proposal usage reported by the provider: {proposal_tokens} tokens.");
        eprintln!("Claude proposes this task:\n\n  {}\n", visible(&task));
        request.tasks.push(task);
        if !is_agreed && !ask("Compare using this task?", "Nothing was compared", is_interrupted)? {
            eprintln!("Nothing was compared.");
            return Ok(ExitCode::from(1));
        }
    }
    let job = engine.start_benefit(request)?;
    wait(engine, job, is_interrupted)?;
    let mut benefit = engine.benefit(job)?;
    benefit.tokens = benefit.tokens.saturating_add(proposal_tokens);
    benefit.provider_events.include(proposal_events);
    benefit.provider_models.proposal.splice(..0, proposal_calls);
    print(format, &benefit, || show::benefit(style, &benefit))?;
    Ok(ExitCode::from(if benefit.problem.is_some() { 3 } else { 0 }))
}

/// `skillscanner vm`.
fn machine(engine: &dyn Engine, command: Option<VmCommand>) -> Result<ExitCode, Failure> {
    let state = engine.machine()?;
    match (command, state) {
        (None, state) => {
            write(&show::machine(&state))?;
            Ok(ExitCode::from(if state == Machine::Ready { 0 } else { 3 }))
        }
        (Some(VmCommand::Remove), _) => {
            engine.remove_machine()?;
            write("The Linux system is gone.\n")?;
            Ok(ExitCode::SUCCESS)
        }
        (Some(VmCommand::Prepare { .. }), Machine::Ready) => {
            write("The Linux system is already there.\n")?;
            Ok(ExitCode::SUCCESS)
        }
        (Some(VmCommand::Prepare { .. }), Machine::Unsupported { reason }) => Err(Failure(reason)),
        (Some(VmCommand::Prepare { consent }), Machine::Missing { files, bytes, from }) => {
            let is_interrupted = interrupted()?;
            if !consent.yes {
                write(&format!(
                    "Downloads {files} packages of Debian Linux, {} MB, from {from}.\nThey are compared with the \
                     sums in Skillscanner, and only ever run in the virtual machine.\n",
                    bytes / 1_000_000
                ))?;
                if !ask("Go on?", "Nothing was downloaded", is_interrupted)? {
                    write("Nothing was downloaded.\n")?;
                    return Ok(ExitCode::from(1));
                }
            }
            let job = engine.start_prepare()?;
            wait(engine, job, is_interrupted)?;
            if engine.machine()? != Machine::Ready {
                return Err(match engine.report(job) {
                    Err(error) => error.into(),
                    Ok(_) => Failure("the engine gave an unexpected answer.".into()),
                });
            }
            write("Done. Now `skillscanner try` works.\n")?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Asks the user a question. `nothing` says what did not happen if there is nobody to ask.
fn ask(question: &str, nothing: &str, is_interrupted: &AtomicBool) -> Result<bool, Failure> {
    if !io::stdin().is_terminal() {
        let way = "Add --yes to do this without a terminal.";
        return Err(Failure(format!("{nothing}, because nobody can be asked. {way}")));
    }
    eprint!("{question} [y/N] ");
    io::stderr().flush()?;
    // Until there is an answer, Ctrl-C ends the program at once.
    is_interrupted.store(true, Ordering::Relaxed);
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    is_interrupted.store(false, Ordering::Relaxed);
    Ok(["y", "yes"].contains(&answer.trim().to_lowercase().as_str()))
}

/// Another finding can take precedence over INCOMPLETE in the item decision.
/// Require evidence from the installation plan itself, including in service mode.
fn reviewed(lookups: &[skillscanner_api::Lookup]) -> bool {
    lookups.iter().find(|lookup| lookup.check == OnlineCheck::Ai).is_some_and(|lookup| {
        lookup.problem.is_none() && lookup.model_calls.last().is_some_and(|call| call.model.is_some() && !call.refusal)
    })
}

/// Shows what would happen, asks, and does it.
fn act(engine: &dyn Engine, style: &show::Style, request: ActionRequest, is_agreed: bool) -> Result<ExitCode, Failure> {
    let needs_review = matches!(&request, ActionRequest::Install { online, .. } if online.contains(&OnlineCheck::Ai));
    let always_ask = matches!(request, ActionRequest::Approve { .. } | ActionRequest::Purge { .. });
    let is_interrupted = interrupted()?;
    let job = engine.start_action(request)?;
    wait(engine, job, is_interrupted)?;
    if is_interrupted.load(Ordering::Relaxed) {
        write("Nothing was changed.\n")?;
        return Ok(ExitCode::from(130));
    }
    let plan = engine.plan(job)?;
    write(&show::plan(style, &plan))?;
    if plan.refusal.is_some() {
        return Ok(ExitCode::from(1));
    }
    let missing_review = needs_review && !plan.report.as_ref().is_some_and(|report| reviewed(&report.lookups));
    if missing_review && (is_agreed || !io::stdin().is_terminal()) {
        eprintln!("Nothing was installed. A complete AI review could not be confirmed.");
        return Ok(ExitCode::from(3));
    }
    if !is_agreed || always_ask {
        if !io::stdin().is_terminal() {
            let way = if always_ask { "Do this in a terminal." } else { "Add --yes to do this without a terminal." };
            return Err(Failure(format!("Nothing was changed, because nobody can be asked. {way}")));
        }
        let question = if missing_review {
            "A complete AI review could not be confirmed. Install anyway?"
        } else if plan.kind == ActionKind::Purge {
            "Permanently delete this quarantine? This cannot be undone."
        } else {
            "Go on?"
        };
        if !ask(question, "Nothing was changed", is_interrupted)? {
            write("Nothing was changed.\n")?;
            return Ok(ExitCode::from(1));
        }
    }
    let action = engine.apply(job)?;
    write(&show::done(&action))?;
    Ok(ExitCode::SUCCESS)
}

/// What to install. A name is looked up in a scan, and the commit stays the same afterwards.
fn choose(
    engine: &dyn Engine,
    source: String,
    place: Place,
    item: Option<String>,
) -> Result<(Source, Option<String>), Failure> {
    let source =
        if is_remote(&source) { Source::Remote(place.of(source)) } else { Source::Local { paths: vec![source] } };
    let Some(name) = item else { return Ok((source, None)) };
    let job = engine.start_scan(ScanRequest::from(source.clone()))?;
    wait(engine, job, interrupted()?)?;
    let report = engine.report(job)?;
    let source = match (source, report.commit) {
        (Source::Remote(source), Some(commit)) => Source::Remote(RemoteSource {
            url: commit.url,
            reference: Some(commit.commit),
            path: source.path,
            git_auth_host: source.git_auth_host,
        }),
        (source, _) => source,
    };
    let mut items: Vec<_> = report.items.into_iter().map(|report| report.item).collect();
    items.retain(|item| item.id == name || item.name == name && !item.install_for.is_empty());
    match &items[..] {
        [] => Err(Failure(format!("there is nothing named {name} in it that can be installed."))),
        [item] => Ok((source, Some(item.id.clone()))),
        items => Err(Failure(format!("several items are named {name}. Use the ID of one of them:{}", lines(items)))),
    }
}

/// Prints changes until the user stops it.
fn watch(engine: &dyn Engine, style: &show::Style, format: Format) -> Result<ExitCode, Failure> {
    let is_interrupted = interrupted()?;
    let job = engine.start_watch()?;
    let mut seen = 0;
    loop {
        if is_interrupted.load(Ordering::Relaxed) {
            engine.cancel(job)?;
        }
        for event in engine.events(job, seen, Duration::from_millis(500))? {
            seen = event.seq;
            match (event.kind, format) {
                (EventKind::Changed(change), Format::Text) => write(&show::change(style, &change))?,
                (EventKind::Changed(change), Format::Json) => write(&show::json_line(&change)?)?,
                (EventKind::Watching { items }, Format::Text) => {
                    eprintln!("Watching {items} items. Stop with Ctrl-C.");
                }
                (EventKind::Finished, _) => {
                    // Says why, if it could not go on.
                    return match engine.report(job) {
                        Err(Error::InvalidRequest(_)) | Ok(_) => Ok(ExitCode::SUCCESS),
                        Err(error) => Err(error.into()),
                    };
                }
                _ => {}
            }
        }
    }
}

/// The latest change that can still be undone, by its number or by what it was about.
fn find_action(engine: &dyn Engine, change: &str) -> Result<ActionId, Failure> {
    if let Ok(id) = change.parse() {
        return Ok(ActionId(id));
    }
    let actions = engine.history()?.actions;
    let found = actions.iter().find(|action| action.name == change && action.state != ActionState::Undone);
    found.map(|action| action.id).ok_or_else(|| {
        Failure(format!("there is nothing to undo for {change}. Run `skillscanner history` to see all changes."))
    })
}

/// Every agent that uses the item has its own switch.
fn find_switches(engine: &dyn Engine, name: &str, agent: Option<Agent>) -> Result<Vec<String>, Failure> {
    let first = find(engine, name, agent)?;
    let query = InventoryQuery { agents: agent.into_iter().collect(), all: true, everywhere: false };
    let items = engine.inventory(&query)?.items;
    let place = |item: &Item| item.linked_to.clone().unwrap_or_else(|| item.path.clone());
    let Some(known) = items.iter().find(|item| item.id == first) else { return Ok(vec![first]) };
    let is_same = |item: &&Item| item.kind == known.kind && item.name == known.name && place(item) == place(known);
    let same = items.iter().filter(is_same).filter(|item| item.actions.contains(&ActionKind::Disable));
    let ids: Vec<_> = same.map(|item| item.id.clone()).collect();
    // Then the engine says why it is not possible.
    Ok(if name == first || ids.is_empty() { vec![first] } else { ids })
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
            let lines = lines(found.iter().copied());
            Err(Failure(format!("several items are named {name}. Add --agent, or use the ID of one of them:{lines}")))
        }
    }
}

fn lines<'a>(items: impl IntoIterator<Item = &'a Item>) -> String {
    let line = |item: &Item| format!("\n  {}  {}, {}", item.id, item.kind.label(), item.path);
    items.into_iter().map(line).collect()
}

fn is_remote(path: &str) -> bool {
    path.contains("://") || path.starts_with("git@") || path.starts_with("github.com/")
}

/// Becomes true when the user presses Ctrl-C. If it is true already, the program ends.
fn interrupted() -> Result<&'static AtomicBool, Failure> {
    static FLAG: AtomicBool = AtomicBool::new(false);
    static HANDLER: OnceLock<()> = OnceLock::new();
    if HANDLER.set(()).is_ok() {
        ctrlc::set_handler(|| {
            if FLAG.swap(true, Ordering::Relaxed) {
                std::process::exit(130);
            }
        })?;
    }
    Ok(&FLAG)
}

/// Shows progress until the job is done. Ctrl-C stops the job, not the program, so that nothing is
/// left behind and what is done so far is still shown.
fn wait(engine: &dyn Engine, job: JobId, is_interrupted: &AtomicBool) -> Result<(), Failure> {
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
                EventKind::ItemFinished { .. } | EventKind::ItemEvaluated { .. } => done += 1,
                EventKind::Downloaded { bytes, of } => {
                    progress(&format!("{} of {} MB", bytes / 1_000_000, of / 1_000_000));
                }
                EventKind::Trying { step, of, what } => progress(&format!("{step}/{of} {}", short(&what))),
                EventKind::Watching { .. } | EventKind::Changed(_) => {}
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

#[cfg(test)]
mod install_tests {
    use super::*;
    use skillscanner_api::{Lookup, ModelCall};

    #[test]
    fn baseline_older_plan_does_not_confirm_review() {
        let old = include_str!("../../../experiments/baseline/older-plan.json");
        let skillscanner_api::Answer::Plan(plan) = serde_json::from_str(old).unwrap() else {
            panic!("expected an installation plan")
        };
        let report = plan.report.unwrap();
        assert_eq!(report.decision, Decision::Pass);
        assert!(report.lookups[0].model_calls.is_empty());
        assert!(!reviewed(&report.lookups));
    }

    #[test]
    fn unattended_review_requires_a_usable_final_answer() {
        let mut lookup = Lookup {
            check: OnlineCheck::Ai,
            sent: String::new(),
            server: String::new(),
            model_calls: Vec::new(),
            reused: false,
            problem: None,
        };
        let complete = |lookup: &Lookup| reviewed(std::slice::from_ref(lookup));
        assert!(!reviewed(&[]));
        assert!(!complete(&lookup));
        lookup.model_calls.push(ModelCall {
            requested_model: "primary".into(),
            model: Some("other".into()),
            fallback: true,
            refusal: true,
            refusal_category: Some("cyber".into()),
            ..Default::default()
        });
        lookup.problem = Some("the model refused to read it".into());
        assert!(!complete(&lookup));
        lookup.problem = None;
        assert!(!complete(&lookup));
        lookup.model_calls[0].refusal = false;
        lookup.model_calls[0].refusal_category = None;
        assert!(complete(&lookup));
        lookup.reused = true;
        assert!(complete(&lookup));
        lookup.problem = Some("the AI did not read long files".into());
        assert!(!complete(&lookup));
    }
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    #[test]
    fn missing_selection_is_visible_in_every_report_format() {
        let home = tempfile::tempdir().unwrap();
        let engine = LocalEngine::new(Locations::under(home.path())).offline();
        let id = "unresolved\u{202e}id";
        let request = Source::Items { ids: vec![id.to_owned(); 2] };
        let job = engine.start_scan(request.into()).unwrap();
        let mut after = 0;
        loop {
            let events = engine.events(job, after, Duration::from_secs(10)).unwrap();
            let last = events.last().unwrap();
            if last.kind == EventKind::Finished {
                break;
            }
            after = last.seq;
        }
        let report = engine.report(job).unwrap();
        assert_eq!(report.decision(), Decision::Incomplete);
        let style = show::Style::new(home.path().to_owned());
        let text = show::report(&style, &report, false);
        assert!(text.contains("Overall: incomplete") && text.contains(&visible(id)));
        let json: serde_json::Value = serde_json::from_str(&show::json(&report).unwrap()).unwrap();
        assert_eq!(json["problems"][0]["path"], id);
        assert_eq!(json["items"], serde_json::json!([]));
        let sarif = sarif::report(&report, &engine.capabilities(), home.path());
        let notices = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"].as_array().unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0]["level"], "warning");
        assert!(notices[0]["message"]["text"].as_str().unwrap().contains(&visible(id)));
    }
}
