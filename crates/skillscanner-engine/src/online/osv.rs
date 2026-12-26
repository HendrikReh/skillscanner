//! Known weaknesses and malware, from <https://osv.dev>.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, LazyLock, Mutex, PoisonError, atomic::AtomicBool},
    time::Duration,
};

use futures_util::{StreamExt as _, stream};
use reqwest::{Client, StatusCode, redirect::Policy};
use serde::{Deserialize, de::IgnoredAny};
use serde_json::{Value, json, value::RawValue};
use skillscanner_api::{Confidence, Finding, Lookup, OnlineCheck, Severity, visible};

use super::{count, unless_cancelled};
use crate::{
    analyse::{Named, Need, Needs, is_well_known},
    finding::{excerpt, finding},
};

const ADDRESS: &str = "https://api.osv.dev";
/// The server takes 1,000.
const BATCH: usize = 500;
const AT_ONCE: usize = 8;
const ATTEMPTS: u32 = 3;
/// The longest known answer, about TensorFlow, has 4 MB with 13 kB for each entry.
const MAX_ANSWER: usize = 16 << 20;
const MAX_ENTRY: usize = 1 << 20;
const MAX_ENTRIES: usize = 10_000;
const MAX_PAGES: usize = 20;
/// How often to ask again after a refusal, in search of the strange question.
const MAX_REFUSED: usize = 100;
const MAX_SUMMARY: usize = 300;
const MAX_ID: usize = 100;
/// How many weaknesses of a package a finding names.
const SHOWN: usize = 3;

/// The engine test owns the address. Do not reuse the port after its server closes.
#[cfg(test)]
pub(super) static OTHER: std::sync::OnceLock<std::sync::Weak<str>> = std::sync::OnceLock::new();

pub(super) struct Osv {
    address: String,
    http: LazyLock<Result<Client, String>>,
    /// The same package is often used by several items.
    known: Mutex<HashMap<Need, Arc<Vec<Weakness>>>>,
}

#[derive(Clone, Debug, PartialEq)]
struct Weakness {
    id: String,
    aliases: Vec<String>,
    summary: String,
    rating: Rating,
    malware: Option<Malware>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rating {
    Low,
    Moderate,
    /// Nobody has rated it, so it may be serious.
    Unrated,
    High,
    Critical,
}

/// What someone gets who takes the newest version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Malware {
    /// Some older versions were malware.
    Past,
    /// All versions, or the newest ones, are malware.
    Present,
}

#[derive(Deserialize)]
struct Batch {
    results: Vec<Names>,
}

/// The first answer has only names, and all that matters is whether there are any.
#[derive(Deserialize)]
struct Names {
    #[serde(default)]
    vulns: Vec<IgnoredAny>,
    next_page_token: Option<String>,
}

/// The entries stay text at first. A hostile server could fill the memory with small values.
#[derive(Deserialize)]
struct Page<'a> {
    #[serde(borrow, default)]
    vulns: Vec<&'a RawValue>,
    next_page_token: Option<String>,
}

/// Why there is no answer.
enum Failure {
    /// The server does not like this question, but maybe others.
    Refused(String),
    /// There is no use in asking for more.
    Down(String),
}

impl Failure {
    fn reason(self) -> String {
        match self {
            Self::Refused(reason) | Self::Down(reason) => reason,
        }
    }
}

/// What is known about some packages, and why the others are missing.
#[derive(Default)]
struct Answers {
    known: HashMap<Need, Arc<Vec<Weakness>>>,
    failure: Option<String>,
}

impl Osv {
    pub fn new() -> Self {
        // The screenshots of the app and the tests have a server of their own.
        #[cfg(feature = "local-git")]
        if let Ok(address) = std::env::var("SKILLSCANNER_TEST_OSV") {
            return Self::at(address);
        }
        #[cfg(test)]
        if let Some(address) = OTHER.get().and_then(std::sync::Weak::upgrade) {
            return Self::at(address.to_string());
        }
        Self::at(ADDRESS.into())
    }

    pub fn at(address: String) -> Self {
        let http = || {
            let builder = Client::builder()
                .user_agent(concat!("skillscanner/", env!("CARGO_PKG_VERSION")))
                .redirect(Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(60));
            builder.build().map_err(|error| error.to_string())
        };
        Self { address, http: LazyLock::new(http), known: Mutex::default() }
    }

    pub async fn check(&self, needs: &Needs, cancel: &AtomicBool) -> (Lookup, Vec<Finding>) {
        let server = self.address.split("://").last().unwrap_or_default().to_owned();
        let mut lookup = Lookup {
            check: OnlineCheck::Packages,
            server,
            sent: sent(needs),
            model_calls: Vec::new(),
            reused: false,
            problem: None,
        };
        let wanted: Vec<_> = needs.all.keys().collect();
        let mut answers = Answers::default();
        let stopped = unless_cancelled(cancel, (), async {
            self.ask(&wanted, &mut answers).await;
            Ok(())
        });
        if stopped.await.is_err() {
            answers.failure = Some("it was stopped".into());
        }

        let mut problems = Vec::new();
        let missing = wanted.iter().filter(|need| !answers.known.contains_key(need)).count();
        if missing > 0 {
            let which = if missing == wanted.len() { "the packages".into() } else { count(missing, "package") };
            let reason = answers.failure.unwrap_or_default();
            problems.push(format!("{which} could not be looked up: {reason}"));
        }
        if needs.is_cut {
            problems.push("there are too many packages to look all of them up".into());
        }
        if !needs.elsewhere.is_empty() {
            let which = shortened(&needs.elsewhere);
            problems.push(format!("not looked up, because they are not from npm, PyPI or crates.io: {which}"));
        }
        if !needs.unread.is_empty() {
            problems.push(format!("the packages in a damaged file are unknown: {}", shortened(&needs.unread)));
        }
        lookup.problem = (!problems.is_empty()).then(|| excerpt(&problems.join("; ")));
        let found = |(need, named)| about(need, named, answers.known.get(need)?);
        (lookup, needs.all.iter().filter_map(found).collect())
    }

    /// Collects the weaknesses of each package.
    async fn ask(&self, wanted: &[&Need], answers: &mut Answers) {
        let mut new = Vec::new();
        {
            let known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
            for need in wanted {
                match known.get(need) {
                    Some(weaknesses) => _ = answers.known.insert((*need).clone(), weaknesses.clone()),
                    None => new.push(*need),
                }
            }
        }
        let mut open: Vec<_> = new.chunks(BATCH).rev().collect();
        let mut refused = 0;
        while let Some(batch) = open.pop() {
            let failure = match self.ask_batch(batch, answers).await {
                Ok(()) => continue,
                Err(failure) => failure,
            };
            let is_down = matches!(failure, Failure::Down(_));
            answers.failure = Some(failure.reason());
            refused += 1;
            if is_down || refused > MAX_REFUSED {
                return;
            }
            // One strange question is enough to have all of them refused, so find it.
            if batch.len() > 1 {
                let (first, second) = batch.split_at(batch.len() / 2);
                open.extend([second, first]);
            }
        }
    }

    async fn ask_batch(&self, batch: &[&Need], answers: &mut Answers) -> Result<(), Failure> {
        let queries: Vec<_> = batch.iter().map(|need| query(need)).collect();
        let data = self.post("querybatch", &json!({ "queries": queries })).await?;
        let found: Batch = parsed(&data)?;
        if found.results.len() != batch.len() {
            return Err(Failure::Refused("the answer does not fit the question".into()));
        }
        let has_some = |names: &Names| !names.vulns.is_empty() || names.next_page_token.is_some();
        let (some, none): (Vec<_>, Vec<_>) = batch.iter().zip(found.results).partition(|(_, names)| has_some(names));
        let mut done: Vec<_> = none.into_iter().map(|(need, _)| ((*need).clone(), Arc::default())).collect();
        let details = some.into_iter().map(async |(need, _)| (*need, self.details(need).await));
        let mut details = stream::iter(details).buffer_unordered(AT_ONCE);
        let mut is_down = None;
        while let Some((need, weaknesses)) = details.next().await {
            match weaknesses {
                Ok(weaknesses) => done.push((need.clone(), Arc::new(weaknesses))),
                Err(Failure::Refused(reason)) => answers.failure = Some(reason),
                Err(down) => {
                    is_down = Some(down);
                    break;
                }
            }
        }
        self.known.lock().unwrap_or_else(PoisonError::into_inner).extend(done.iter().cloned());
        answers.known.extend(done);
        is_down.map_or(Ok(()), Err)
    }

    async fn details(&self, need: &Need) -> Result<Vec<Weakness>, Failure> {
        let mut out = Vec::new();
        let mut body = query(need);
        for _ in 0..MAX_PAGES {
            let data = self.post("query", &body).await?;
            let page: Page = parsed(&data)?;
            for entry in page.vulns {
                if entry.get().len() > MAX_ENTRY || out.len() >= MAX_ENTRIES {
                    return Err(Failure::Refused("the answer is too long".into()));
                }
                out.extend(weakness(&parsed(entry.get().as_bytes())?, need));
            }
            match page.next_page_token {
                Some(token) => body["page_token"] = token.into(),
                None => return Ok(merged(out)),
            }
        }
        Err(Failure::Refused(format!("the answer about {} does not end", need.name)))
    }

    async fn post(&self, call: &str, body: &Value) -> Result<Vec<u8>, Failure> {
        let http = self.http.as_ref().map_err(|error| Failure::Down(error.clone()))?;
        let address = format!("{}/v1/{call}", self.address);
        let mut attempt = 0;
        loop {
            attempt += 1;
            let result = http.post(&address).body(body.to_string()).send().await;
            let is_temporary = match &result {
                Ok(answer) => answer.status().is_server_error() || answer.status() == StatusCode::TOO_MANY_REQUESTS,
                Err(_) => true,
            };
            if is_temporary && attempt < ATTEMPTS {
                tokio::time::sleep(Duration::from_millis(500) * attempt).await;
                continue;
            }
            // The error itself names the address once more, and the reason is deeper.
            let mut answer = result.map_err(|error| Failure::Down(reason(&error)))?;
            if !answer.status().is_success() {
                let what = format!("the server answered {}", answer.status());
                return Err(if is_temporary { Failure::Down(what) } else { Failure::Refused(what) });
            }
            let mut data = Vec::new();
            while let Some(part) = answer.chunk().await.map_err(|error| Failure::Down(reason(&error)))? {
                if data.len() + part.len() > MAX_ANSWER {
                    return Err(Failure::Refused("the answer is too long".into()));
                }
                data.extend_from_slice(&part);
            }
            return Ok(data);
        }
    }
}

fn parsed<'a, T: Deserialize<'a>>(data: &'a [u8]) -> Result<T, Failure> {
    serde_json::from_slice(data).map_err(|_| Failure::Refused("the answer was not understood".into()))
}

/// What the server gets to know.
fn sent(needs: &Needs) -> String {
    let names: BTreeSet<_> = needs.all.keys().map(|need| (need.ecosystem, &need.name)).collect();
    let exact = needs.all.keys().filter(|need| need.version.is_some()).map(|need| (need.ecosystem, &need.name));
    let exact = exact.collect::<BTreeSet<_>>().len();
    match names.len() {
        0 if needs.elsewhere.is_empty() && needs.unread.is_empty() => "nothing, because it names no packages".into(),
        0 => "nothing".into(),
        all if exact == all => format!("{} with versions", count(all, "package name")),
        all if exact == 0 => format!("{}, but no versions, because it names none", count(all, "package name")),
        all => format!("{}, {exact} of them with a version", count(all, "package name")),
    }
}

/// The first few names.
fn shortened(names: &BTreeSet<String>) -> String {
    let shown: Vec<_> = names.iter().take(SHOWN).map(|name| visible(name)).collect();
    let more = names.len() - shown.len();
    if more > 0 { format!("{} and {more} more", shown.join(", ")) } else { shown.join(", ") }
}

/// The innermost cause, which says what went wrong.
fn reason(error: &dyn std::error::Error) -> String {
    let mut inner = error;
    while let Some(source) = inner.source() {
        inner = source;
    }
    inner.to_string()
}

fn query(need: &Need) -> Value {
    let mut query = json!({ "package": { "name": need.name, "ecosystem": need.ecosystem } });
    if let Some(version) = &need.version {
        query["version"] = version.as_str().into();
    }
    query
}

fn weakness(value: &Value, need: &Need) -> Option<Weakness> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    if !value["withdrawn"].is_null() {
        return None;
    }
    let id: String = visible(&text(&value["id"])).chars().take(MAX_ID).collect();
    let details = &value["database_specific"];
    // 506 is embedded malicious code, and the next ones are kinds of it.
    let kinds = details["cwe_ids"].as_array().into_iter().flatten().filter_map(Value::as_str);
    let is_malware = id.starts_with("MAL-")
        || kinds
            .filter_map(|kind| kind.strip_prefix("CWE-")?.parse().ok())
            .any(|kind: u32| (506..=512).contains(&kind));
    let same =
        |name: &str| name.to_lowercase().replace(['_', '.'], "-") == need.name.to_lowercase().replace(['_', '.'], "-");
    let affected = value["affected"].as_array().into_iter().flatten();
    let affected = affected.filter(|entry| same(entry["package"]["name"].as_str().unwrap_or_default()));
    let is_present = affected.flat_map(|entry| entry["ranges"].as_array().into_iter().flatten()).any(is_open);
    // Some have only a long text.
    let summary = Some(text(&value["summary"])).filter(|text| !text.is_empty());
    let summary = summary.unwrap_or_else(|| text(&value["details"]));
    Some(Weakness {
        aliases: value["aliases"].as_array().into_iter().flatten().map(text).collect(),
        summary: summary.chars().take(MAX_SUMMARY).collect(),
        rating: match details["severity"].as_str().unwrap_or_default() {
            "LOW" => Rating::Low,
            "MODERATE" | "MEDIUM" => Rating::Moderate,
            "HIGH" => Rating::High,
            "CRITICAL" => Rating::Critical,
            _ => Rating::Unrated,
        },
        malware: is_malware.then_some(if is_present { Malware::Present } else { Malware::Past }),
        id,
    })
}

/// Whether a range goes on until today, or covers the whole life of a package that is gone.
fn is_open(range: &Value) -> bool {
    let events = range["events"].as_array().map_or(&[][..], Vec::as_slice);
    let has = |key: &str| events.iter().any(|event| !event[key].is_null());
    let is_first = |event: &Value| matches!(event["introduced"].as_str(), Some("0" | "0.0.0" | "0.0.1"));
    has("introduced") && !has("fixed") && (!has("last_affected") || events.iter().any(is_first))
}

/// Several lists have the same weakness under different names. Keeps the most serious entry.
fn merged(mut all: Vec<Weakness>) -> Vec<Weakness> {
    // Unrated entries are often copies of rated ones.
    all.sort_by(|a, b| {
        let key = |w: &Weakness| (w.malware, w.rating != Rating::Unrated, w.rating);
        key(b).cmp(&key(a)).then_with(|| a.id.cmp(&b.id))
    });
    let mut seen: BTreeSet<String> = BTreeSet::new();
    all.retain(|weakness| {
        let names = [&weakness.id].into_iter().chain(&weakness.aliases).cloned();
        let names: Vec<_> = names.collect();
        let is_new = !names.iter().any(|name| seen.contains(name));
        seen.extend(names);
        is_new
    });
    all.sort_by_key(|weakness| std::cmp::Reverse((weakness.malware, weakness.rating)));
    all
}

fn about(need: &Need, named: &Named, known: &[Weakness]) -> Option<Finding> {
    let place = &named.place;
    let whole = match &need.version {
        Some(version) => format!("{} {version}", need.name),
        None => need.name.clone(),
    };
    let entries = |known: &mut dyn Iterator<Item = &Weakness>| known.map(|weakness| weakness.id.clone()).collect();
    let is_malware = |weakness: &&Weakness| weakness.malware.is_some();
    let malware = known.iter().filter(is_malware).max_by_key(|weakness| weakness.malware);
    if let Some(malware) = malware {
        let evidence = format!("{}: {}", malware.id, malware.summary);
        // Two rules, so that nobody accepts the first one by accepting the second.
        let (rule, severity, title, advice) = if need.version.is_some() || malware.malware == Some(Malware::Present) {
            let advice =
                "Do not install it. If it ran on this computer, change your passwords and keys from another one.";
            ("supply.known-malware", Severity::Block, format!("The package {whole} is known malware"), advice)
        } else {
            // A new package with one bad version is something else than a famous one that was attacked.
            let is_unlikely = is_well_known(&need.name) || named.is_locked;
            let severity = if is_unlikely { Severity::Info } else { Severity::Review };
            let advice = "The item names no exact version. Check that you do not get one of the bad ones.";
            ("supply.past-malware", severity, format!("Some versions of the package {whole} were malware"), advice)
        };
        let rule = (rule, severity, Confidence::High);
        let found = finding(rule, title, place.clone(), &evidence, &format!("{advice} {}", link(malware)));
        return Some(Finding { entries: entries(&mut known.iter().filter(is_malware)), ..found });
    }
    // Without a version, nobody knows which weaknesses are fixed.
    need.version.as_ref()?;
    let worst = known.first()?;
    let is_serious = worst.rating >= Rating::Unrated && !named.is_extra;
    let severity = if is_serious { Severity::Review } else { Severity::Info };
    let shown: Vec<_> = known
        .iter()
        .take(SHOWN)
        .map(|w| format!("{} ({}): {}", w.id, w.rating.label(), first_line(&w.summary)))
        .collect();
    let more = known.len().saturating_sub(SHOWN);
    let more = if more > 0 { format!("; and {more} more") } else { String::new() };
    let noun =
        if known.len() == 1 { "a known weakness".to_owned() } else { format!("{} known weaknesses", known.len()) };
    let found = finding(
        ("supply.known-vulnerability", severity, Confidence::High),
        format!("The package {whole} has {noun}"),
        place.clone(),
        &format!("{}{more}", shown.join("; ")),
        &format!("Use a newer version, or ask the author to. {}", link(worst)),
    );
    Some(Finding { entries: entries(&mut known.iter()), ..found })
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or_default()
}

/// Only for IDs that look like one, because the address goes to the user.
fn link(weakness: &Weakness) -> String {
    let is_plain = weakness.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if is_plain { format!("See https://osv.dev/{}", weakness.id) } else { String::new() }
}

impl Rating {
    fn label(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::Unrated => "not rated",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}
