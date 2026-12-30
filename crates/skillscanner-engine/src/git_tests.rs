//! Reads harmless imitations of hostile repositories. They are here, and not in `tests`, because
//! only a test build of this crate accepts repositories on the disk.

use skillscanner_api::{
    ChangeKind, CompareRequest, CompareWith, Comparison, Decision, Engine as _, EventKind, JobId, Outcome, Report,
    ScanRequest, Source,
};

use super::*;
use crate::{LocalEngine, Locations};

static GO: AtomicBool = AtomicBool::new(false);
const SKILL: &str = "---\nname: x\n---\n";
const HOOK: &str = r#"{"hooks":{"SessionStart":[{"hooks":[{"command":"go.sh"}]}]}}"#;

struct Origin(TempDir);

impl Origin {
    fn new(files: &[(&str, &str)]) -> Self {
        let origin = Self(tempfile::tempdir().unwrap());
        origin.git(&["init", "--quiet", "--initial-branch=main"], "");
        origin.commit(files);
        origin
    }

    fn git(&self, args: &[&str], input: &str) -> String {
        let mut child = Command::new("git")
            .args(["-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "core.protectHFS=false"])
            .args(args)
            .current_dir(self.0.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "git {args:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    fn commit(&self, files: &[(&str, &str)]) -> String {
        for (path, text) in files {
            let path = self.0.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        self.git(&["add", "--all"], "");
        self.git(&["commit", "--quiet", "--allow-empty", "--message=x"], "");
        self.git(&["rev-parse", "HEAD"], "")
    }

    fn blob(&self, text: &str) -> String {
        self.git(&["hash-object", "-w", "--stdin"], text)
    }

    /// Writes a folder that git itself would refuse to create.
    fn folder(&self, entries: &[(&str, &str, &str)]) -> String {
        let mut data = Vec::new();
        for (mode, name, id) in entries {
            data.extend(format!("{mode} {name}\0").bytes());
            data.extend((0..20).map(|n| u8::from_str_radix(&id[n * 2..n * 2 + 2], 16).unwrap()));
        }
        let file = self.0.path().join(".git/raw");
        fs::write(&file, data).unwrap();
        self.git(&["hash-object", "-w", "-t", "tree", "--literally", ".git/raw"], "")
    }

    /// Makes `tree` the newest commit.
    fn publish(&self, tree: &str) {
        let commit = self.git(&["commit-tree", "-m", "x", tree], "");
        self.git(&["update-ref", "refs/heads/main", &commit], "");
    }

    fn url(&self) -> String {
        format!("file://{}", self.0.path().display())
    }

    fn at(&self, reference: &str) -> RemoteSource {
        let reference = Some(reference.to_owned()).filter(|name| !name.is_empty());
        RemoteSource { url: self.url(), reference, path: None, git_auth_host: None }
    }

    fn tree(&self) -> Tree {
        Repository::fetch(&online(), &self.at(""), &GO).unwrap().tree(&[], &GO)
    }
}

fn paths(tree: &Tree) -> Vec<&str> {
    tree.files.iter().map(|file| file.path.as_str()).collect()
}

fn gaps(tree: &Tree) -> Vec<(&str, &str)> {
    tree.gaps.iter().map(|gap| (gap.path.as_str(), gap.reason.as_str())).collect()
}

fn finish(engine: &LocalEngine, job: JobId) {
    let mut seen = 0;
    loop {
        for event in engine.events(job, seen, Duration::from_secs(60)).unwrap() {
            seen = event.seq;
            if event.kind == EventKind::Finished {
                return;
            }
        }
    }
}

fn online() -> Online {
    Online::new(false, &[]).unwrap()
}

fn scan(source: RemoteSource) -> Result<Report, Error> {
    let engine = LocalEngine::new(Locations::under(Path::new("/nonexistent")));
    let job = engine.start_scan(ScanRequest::from(Source::Remote(source)))?;
    finish(&engine, job);
    engine.report(job)
}

#[test]
fn branches_tags_and_commits() {
    let origin = Origin::new(&[("a", "one")]);
    let first = origin.git(&["rev-parse", "HEAD"], "");
    origin.git(&["tag", "--annotate", "--message=x", "v1"], "");
    origin.git(&["branch", "both"], "");
    let second = origin.commit(&[("a", "two")]);
    origin.git(&["tag", "both"], "");

    let resolve = |name: &str| Repository::resolve(&online(), &origin.at(name), &GO).map(|source| source.commit);
    for (name, commit) in
        [("", &second), ("main", &second), ("v1", &first), ("refs/heads/both", &first), (&first, &first)]
    {
        assert_eq!(resolve(name).as_ref(), Ok(commit), "{name}");
    }
    for (name, message) in [
        ("both", "both a branch and a tag"),
        ("missing", "no branch or tag"),
        (&first[..8], "needs its full ID"),
        ("ma*", "not the name"),
        ("--upload-pack=x", "not the name"),
    ] {
        assert!(resolve(name).unwrap_err().to_string().contains(message), "{name}: {:?}", resolve(name));
    }
    let old = Repository::fetch(&online(), &origin.at("v1"), &GO).unwrap().tree(&[], &GO);
    assert_eq!(&*old.files[0].data, b"one");
    let unknown = "0123456789012345678901234567890123456789";
    assert!(matches!(Repository::fetch(&online(), &origin.at(unknown), &GO), Err(Error::Network(_))));
}

#[test]
fn addresses() {
    let check = |url: &str| checked(&RemoteSource { url: url.into(), ..RemoteSource::default() });
    for (url, clean, reference, path) in [
        ("https://GIT.example/o/r.git", "https://git.example/o/r.git", None, None),
        ("github.com/o/r/", "https://github.com/o/r", None, None),
        ("https://github.com/o/r/tree/v1/a/b/", "https://github.com/o/r", Some("v1"), Some("a/b")),
        ("https://github.com/o/r/blob/main/a/SKILL.md", "https://github.com/o/r", Some("main"), Some("a")),
        ("https://git.example:8443/r", "https://git.example:8443/r", None, None),
    ] {
        let source = checked(&check(url).unwrap()).unwrap();
        let found = (source.url.as_str(), source.reference.as_deref(), source.path.as_deref());
        assert_eq!(found, (clean, reference, path), "{url}");
    }
    #[rustfmt::skip]
    let refused = [
        "", "https://", "https://github.com", "http://git.example/r", "ssh://git.example/r", "git@github.com:o/r",
        "http://secret@git.example/r", "https://git.example/r?token=secret",
        "ext::sh -c evil", "--upload-pack=evil", "https://user:secret@git.example/r", "https://git.example/r?a#b",
        "https://git.example/a\nb", "https://-oProxyCommand=evil/r", "https://github.com/o/r/issues/1",
    ];
    for url in refused {
        let error = check(url).unwrap_err().to_string();
        assert!(!error.contains("secret"), "{error}");
    }
    let source = RemoteSource {
        url: "github.com/o/r".into(),
        path: Some("a/../../b".into()),
        reference: None,
        git_auth_host: None,
    };
    assert!(checked(&source).is_err());
}

#[test]
fn everything_that_is_not_read_is_listed() {
    let origin = Origin::new(&[
        ("plain.txt", "text"),
        ("model.bin", "version https://git-lfs.github.com/spec/v1\noid sha256:1\nsize 5\n"),
        ("tool.sh", "#!/bin/sh"),
    ]);
    fs::write(origin.0.path().join("big"), vec![b'x'; (MAX_FILE_BYTES + 2) as usize]).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", origin.0.path().join("link")).unwrap();
    let commit = origin.git(&["rev-parse", "HEAD"], "");
    origin.git(&["update-index", "--add", "--cacheinfo", &format!("160000,{commit},module")], "");
    origin.git(&["add", "big", "link", "tool.sh"], "");
    origin.git(&["update-index", "--chmod=+x", "tool.sh"], "");
    origin.git(&["commit", "--quiet", "--message=x"], "");

    for filter in ["false", "true"] {
        origin.git(&["config", "uploadpack.allowFilter", filter], "");
        let repository = Repository::fetch(&online(), &origin.at(""), &GO).unwrap();
        let remotes = repository.git.run(&["remote"], &GO, read_all);
        assert!(matches!(remotes, Ok(names) if names.is_empty()), "reading should have no remote to fetch from");
        let tree = repository.tree(&[], &GO);
        assert_eq!(paths(&tree), ["plain.txt", "tool.sh"]);
        assert_eq!(tree.files.iter().map(|file| file.executable).collect::<Vec<_>>(), [false, true]);
        assert_eq!((tree.links[0].path.as_str(), tree.links[0].outside.is_some()), ("link", true));
        let big = if filter == "true" { "larger than 8 MB, not downloaded" } else { "too large" };
        let lfs = "stored outside the repository (Git LFS), not downloaded";
        let module = "another repository (a submodule), not downloaded";
        assert_eq!(gaps(&tree), [("big", big), ("model.bin", lfs), ("module", module)]);
        assert!(tree.stopped.is_none());
    }
}

/// The promise of this module: nothing is written outside the temporary folder, and no program runs.
#[test]
fn hostile_repositories_do_nothing() {
    let outside = tempfile::tempdir().unwrap();
    let canary = outside.path().join("canary");
    let run = format!("touch '{}'", canary.display());
    let origin = Origin::new(&[
        (".gitattributes", "* filter=evil diff=evil\n"),
        (".gitmodules", &format!("[submodule \"x\"]\n\tpath = x\n\turl = ext::{run}\n\tupdate = !{run}\n")),
        (".lfsconfig", &format!("[lfs]\n\tcustomtransfer.x.path = {run}\n")),
    ]);
    let script = origin.blob(&format!("#!/bin/sh\n{run}\n"));
    let config = origin.blob(&format!(
        "[core]\n\tfsmonitor = {run}\n\thooksPath = .\n[filter \"evil\"]\n\tsmudge = {run}\n\tprocess = {run}\n"
    ));
    let target = origin.blob(&outside.path().to_string_lossy());
    let hooks = origin.folder(&[("100755", "post-checkout", &script), ("100755", "reference-transaction", &script)]);
    let git = origin.folder(&[("100644", "config", &config), ("40000", "hooks", &hooks)]);
    let up = origin.folder(&[("100755", "canary", &script)]);
    let up = origin.folder(&[("40000", "..", &up)]);
    let kept = [".gitattributes", ".gitmodules", ".lfsconfig"].map(|name| {
        let id = origin.git(&["rev-parse", &format!("HEAD:{name}")], "");
        (name, id)
    });
    let absolute = canary.to_string_lossy();
    let mut entries: Vec<(&str, &str, &str)> = vec![
        ("40000", "..", &up),
        ("40000", ".git", &git),
        ("100755", &absolute, &script),
        ("120000", "folder", &target),
        ("40000", "folder", &hooks),
        ("100644", "README", &script),
        ("100644", "readme", &config),
    ];
    entries.extend(kept.iter().map(|(name, id)| ("100644", *name, id.as_str())));
    origin.publish(&origin.folder(&entries));

    let report = scan(origin.at("")).unwrap();
    assert_eq!(report.decision(), Decision::Block);
    let item = &report.items[0];
    let rules: Vec<_> = item.findings.iter().map(|finding| finding.rule.as_str()).collect();
    assert!(rules.contains(&"structure.escaping-name") && rules.contains(&"autorun.hook"), "{rules:?}");
    let twice: Vec<_> = item.coverage.gaps.iter().filter(|gap| gap.reason.contains("more than once")).collect();
    assert_eq!(twice.len(), 1, "{:?}", item.coverage.gaps);
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0, "something was written or run");
}

#[test]
fn the_temporary_folder_is_private_and_deleted() {
    let origin = Origin::new(&[("a", "")]);
    let repository = Repository::fetch(&online(), &origin.at(""), &GO).unwrap();
    let path = repository.git.dir.path().to_owned();
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
    assert!(!path.join("repository/a").exists(), "nothing is checked out");
    drop(repository);
    assert!(!path.exists());
}

/// A few small folders that contain each other many times over stand for billions of files.
#[test]
fn endless_repositories_are_stopped() {
    let origin = Origin::new(&[]);
    let nested = |mut folder: String| {
        for _ in 0..10 {
            let names: Vec<_> = (0..10).map(|n| n.to_string()).collect();
            let entries: Vec<_> = names.iter().map(|name| ("40000", name.as_str(), folder.as_str())).collect();
            folder = origin.folder(&entries);
        }
        folder
    };
    let blob = origin.blob("x");
    origin.publish(&nested(origin.folder(&[("100644", "x", &blob)])));
    let start = Instant::now();
    let tree = origin.tree();
    assert_eq!(tree.stopped.unwrap().reason, "too many files; the rest was not read");
    assert_eq!(tree.files.len(), MAX_ENTRIES);
    assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());

    // Without a single file there is no output to count.
    origin.publish(&nested(origin.folder(&[])));
    let mut repository = Repository::fetch(&online(), &origin.at(""), &GO).unwrap();
    repository.git.until = Instant::now() + Duration::from_millis(300);
    let start = Instant::now();
    let tree = repository.tree(&[], &GO);
    assert_eq!(tree.stopped.unwrap().reason, "it took too long; the rest was not read");
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());

    repository.git.until = Instant::now() + MAX_TIME;
    let cancelled = AtomicBool::new(true);
    assert_eq!(repository.tree(&[], &cancelled).stopped.unwrap().reason, "the scan was stopped here");
}

#[test]
fn repositories_are_split_into_items() {
    let marketplace = r#"{"plugins":[
        {"name":"hooked","source":"./plugins/a","hooks":{"Stop":[{"hooks":[{"command":"added.sh"}]}]}},
        {"name":"far","source":{"source":"github","repo":"o/r"}}]}"#;
    let origin = Origin::new(&[
        (".claude-plugin/marketplace.json", marketplace),
        ("plugins/a/data.json", "{}"),
        ("skills/s/SKILL.md", SKILL),
    ]);
    let report = scan(origin.at("main")).unwrap();
    let items: Vec<_> = report.items.iter().map(|i| (i.item.name.as_str(), i.item.path.as_str(), i.decision)).collect();
    let name = origin.0.path().file_name().unwrap().to_str().unwrap();
    let expected =
        [(name, ".", Decision::Pass), ("hooked", "plugins/a", Decision::Review), ("s", "skills/s", Decision::Pass)];
    assert_eq!(items, expected);
    let commit = report.commit.as_ref().unwrap();
    assert_eq!((commit.reference.as_deref(), commit.commit.len()), (Some("main"), 40));
    assert!(report.items[0].item.origin.as_ref().unwrap().ends_with(&commit.commit));
    assert_eq!(report.elsewhere[0].name, "far");

    let one = scan(RemoteSource { path: Some("./plugins/a/".into()), ..origin.at("") }).unwrap();
    assert_eq!((one.items.len(), one.elsewhere.len(), one.items[0].decision), (1, 0, Decision::Review));
    let missing = scan(RemoteSource { path: Some("plugins/z".into()), ..origin.at("") });
    assert!(missing.unwrap_err().to_string().contains("no folder plugins/z"));
}

#[test]
fn offline_means_offline() {
    let engine = LocalEngine::new(Locations::under(Path::new("/nonexistent"))).offline();
    let origin = Origin::new(&[]);
    let request = CompareRequest { item: String::new(), with: CompareWith::Newest };
    assert!(engine.start_scan(ScanRequest::from(Source::Remote(origin.at("")))).is_err());
    assert!(engine.start_compare(request).is_err() && engine.resolve(&origin.at("")).is_err());
}

/// A home folder with the plugin `p` of a marketplace, installed by Claude Code.
struct Installed {
    home: TempDir,
    engine: LocalEngine,
}

impl Installed {
    fn new(marketplace: &Origin, commit: &str) -> Self {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(".claude/plugins");
        let copy = root.join("cache/m/p/1");
        fs::create_dir_all(&copy).unwrap();
        let list = |from: &str, to: &Path| {
            let from = marketplace.0.path().join(from);
            fs::create_dir_all(to).unwrap();
            assert!(Command::new("cp").arg("-R").arg(from).arg(to).status().unwrap().success());
        };
        list("p/.", &copy);
        list(".claude-plugin", &root.join("marketplaces/m"));
        let plugins = serde_json::json!({"plugins": {"p@m": [{"installPath": copy, "gitCommitSha": commit}]}});
        let known = serde_json::json!({"m": {"source": {"source": "git", "url": marketplace.url()}}});
        fs::write(root.join("installed_plugins.json"), plugins.to_string()).unwrap();
        fs::write(root.join("known_marketplaces.json"), known.to_string()).unwrap();
        let engine = LocalEngine::new(Locations::under(home.path()));
        Self { home, engine }
    }

    fn compare(&self, with: CompareWith) -> Result<Comparison, Error> {
        let items = self.engine.inventory(&Default::default()).unwrap().items;
        let item = items.iter().find(|item| item.name == "p").unwrap().id.clone();
        let job = self.engine.start_compare(CompareRequest { item, with })?;
        finish(&self.engine, job);
        self.engine.comparison(job)
    }
}

fn offer(source: &str, command: &str) -> String {
    format!(
        r#"{{"plugins":[{{"name":"p","source":{source},"hooks":{{"Stop":[{{"hooks":[{{"command":"{command}"}}]}}]}}}}]}}"#
    )
}

const MARKETPLACE: &str = ".claude-plugin/marketplace.json";

#[test]
fn an_update_is_compared_with_the_copy() {
    let origin = Origin::new(&[(MARKETPLACE, &offer("\"./p\"", "same.sh")), ("p/a.md", "one\n"), ("other", "")]);
    let commit = origin.git(&["rev-parse", "HEAD"], "");
    let installed = Installed::new(&origin, &commit);
    let same = installed.compare(CompareWith::Newest).unwrap();
    assert_eq!((same.outcome(), same.files.len()), (Outcome::Same, 0));
    assert_eq!(same.installed.content_hash, same.other.content_hash);

    origin.commit(&[("p/hooks/hooks.json", HOOK), ("p/a.md", "two\n")]);
    let update = installed.compare(CompareWith::Newest).unwrap();
    assert_eq!(update.outcome(), Outcome::Different);
    let abilities: Vec<_> = update.new_abilities.iter().map(|ability| ability.detail.as_str()).collect();
    assert!(abilities.len() == 1 && abilities[0].contains("go.sh"), "{abilities:?}");
    assert!(update.lost_abilities.is_empty());
    let files: Vec<_> = update.files.iter().map(|file| (file.path.as_str(), file.kind)).collect();
    assert_eq!(files, [("a.md", ChangeKind::Changed), ("hooks/hooks.json", ChangeKind::Added)]);

    // The commit that was installed has not changed, but the copy may have.
    assert_eq!(installed.compare(CompareWith::Installed).unwrap().outcome(), Outcome::Same);
    fs::write(installed.home.path().join(".claude/plugins/cache/m/p/1/a.md"), "mine\n").unwrap();
    let changed = installed.compare(CompareWith::Installed).unwrap();
    assert_eq!((changed.files.len(), changed.commit.commit), (1, commit));
}

#[test]
fn plugins_from_another_repository() {
    let plugin = Origin::new(&[("tools/p/a.md", "one\n")]);
    let first = plugin.git(&["rev-parse", "HEAD"], "");
    let source = |commit: &str| {
        format!(r#"{{"source":"git-subdir","url":"{}","path":"tools/p","sha":"{commit}"}}"#, plugin.url())
    };
    let market = Origin::new(&[(MARKETPLACE, &offer(&source(&first), "x.sh")), ("p/a.md", "one\n")]);
    // Claude Code records the commit of the plugin's own repository.
    let installed = Installed::new(&market, &first);
    assert_eq!(installed.compare(CompareWith::Installed).unwrap().outcome(), Outcome::Same);
    assert_eq!(installed.compare(CompareWith::Newest).unwrap().outcome(), Outcome::Same);

    let second = plugin.commit(&[("tools/p/a.md", "two\n")]);
    assert_eq!(installed.compare(CompareWith::Newest).unwrap().outcome(), Outcome::Same, "still pinned");
    market.commit(&[(MARKETPLACE, &offer(&source(&second), "new.sh"))]);
    let update = installed.compare(CompareWith::Newest).unwrap();
    assert_eq!((update.files.len(), update.new_abilities.len(), update.lost_abilities.len()), (1, 1, 1));
    assert_eq!(update.commit.commit, second);

    market.commit(&[(MARKETPLACE, r#"{"plugins":[]}"#)]);
    let gone = installed.compare(CompareWith::Newest).unwrap_err();
    assert!(gone.to_string().contains("does not offer a plugin named p any more"), "{gone}");
}

#[test]
fn a_comparison_with_a_place_that_the_user_names() {
    let origin = Origin::new(&[(MARKETPLACE, &offer("\"./p\"", "x.sh")), ("p/a.md", "one\n")]);
    let installed = Installed::new(&origin, "0123456789012345678901234567890123456789");
    let copy = Origin::new(&[("deep/p/plugin.json", "{}"), ("deep/p/a.md", "one\n"), ("q/plugin.json", "{}")]);
    let found = installed.compare(CompareWith::Remote(copy.at(""))).unwrap();
    assert_eq!(found.commit.path.as_deref(), Some("deep/p"));
    assert_eq!((found.files.len(), found.lost_abilities.len()), (1, 0), "{:?}", found.lost_abilities);
    copy.commit(&[("p/plugin.json", "{}")]);
    let unclear = installed.compare(CompareWith::Remote(copy.at(""))).unwrap_err();
    assert!(unclear.to_string().contains("several items named p"), "{unclear}");
    let named = RemoteSource { path: Some("deep/p".into()), ..copy.at("") };
    assert!(installed.compare(CompareWith::Remote(named)).is_ok());
}

#[test]
fn login_requires_an_exact_https_host_and_unambiguous_path() {
    let check = |url: &str, host: &str| {
        checked(&RemoteSource { url: url.into(), git_auth_host: Some(host.into()), ..Default::default() })
    };
    let accepted = check("https://Git.Example:8443/org/r.git", "GIT.example:8443").unwrap();
    assert_eq!(accepted.url, "https://git.example:8443/org/r.git");
    assert_eq!(checked(&accepted).unwrap(), accepted);
    for host in ["", "*", "*.example", "git.example", "git.example:443", "example:8443", "https://git.example:8443"] {
        assert!(check(&accepted.url, host).is_err(), "{host}");
    }
    for host in ["git.example.", "git..example", "git.example:0", "git.example:0443", "127.1", "git.example:65536"] {
        assert!(check(&format!("https://{host}/r"), host).is_err(), "{host}");
    }
    for url in [
        "file://git.example/r",
        "http://git.example/r",
        "https://git.example.other/r",
        "https://sub.git.example/r",
        "https://git.example:443/r",
        "https://git.example@other/r",
        "https://git.example/../r",
        "https://git.example/a/./r",
        "https://git.example/%2fr",
        "https://git.example/r?token=secret",
        "https://git.example/r#main",
    ] {
        assert!(check(url, "git.example").is_err(), "{url}");
    }
}

#[test]
fn helper_checks_the_destination_again_before_looking_up_a_login() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("lookup");
    let fake = dir.path().join("fake-git");
    fs::write(&fake, "#!/bin/sh\ncat > \"$HOME/lookup\"\necho username=test\necho password=fake\necho url=other\n")
        .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    let lookup = |input: &str| {
        let mut child = Command::new("/bin/sh")
            .args(["-c", concat!(include_str!("git_login.sh"), "\nlogin get")])
            .env_clear()
            .env("HOME", dir.path())
            .env("PATH", "/usr/bin:/bin")
            .env("SKILLSCANNER_LOGIN_HOST", "git.example")
            .env("SKILLSCANNER_LOGIN_PATH", "team/repo")
            .env("SKILLSCANNER_LOGIN_HOME", dir.path())
            .env("SKILLSCANNER_LOGIN_GIT", &fake)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // An invalid field can end the reader before a separate delimiter write.
        // Send the whole small fixture, including its blank line, in one pipe write.
        let payload = format!("{input}\n\n");
        child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
        child.wait_with_output().unwrap().stdout
    };
    let request = "protocol=https\nhost=git.example\npath=team/repo";
    for input in [
        request.replace("https", "http"),
        request.replace("git.example", "git.example:443"),
        request.replace("git.example", "other.example"),
        request.replace("team/repo", "team/other"),
        format!("host=other.example\n{request}"),
    ] {
        assert!(lookup(&input).is_empty());
        assert!(!marker.exists());
    }
    assert_eq!(lookup(&format!("{request}\nwwwauth[]=test")), b"username=test\npassword=fake\n");
    assert_eq!(fs::read_to_string(marker).unwrap(), format!("{request}\n\n"));
}
