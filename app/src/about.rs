//! What this program is: its version, details for a problem report, and who made it.
//!
//! It works without the engine, because the version matters most when something else does not work.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use gpui_kit::{
    component::{
        WindowExt as _,
        button::{Button, ButtonVariants as _},
        clipboard::Clipboard,
        h_flex, v_flex,
    },
    *,
};
use skillscanner_api::{Agent, Capabilities, visible};

use crate::{model::Paths, ui};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const TAGLINE: &str = "Checks skills and plugins for AI agents.";
const COPYRIGHT: &str = "Copyright © 2026 Hendrik Reh";
const TERMS: &str = "Free to use, change and share for noncommercial purposes, without warranty.";
const BUILT_WITH: &str = "Rust, GPUI 0.3.0 and GPUI Kit 1.1.0";
const SCRIPTS: &str = "tree-sitter 0.27.3 for Bash, JavaScript, Python and TypeScript";
const THANKS: &str = "Made with open source: GPUI and GPUI Kit under Apache 2.0, tree-sitter under MIT.";
/// ID, name, text and address.
const LINKS: [(&str, &str, &str, &str); 4] = [
    ("website", "Website", "hendrikreh.github.io/skillscanner", "https://hendrikreh.github.io/skillscanner/"),
    ("source", "Source", "github.com/HendrikReh/skillscanner", "https://github.com/HendrikReh/skillscanner"),
    (
        "license",
        "License",
        "PolyForm Noncommercial 1.0.0",
        "https://github.com/HendrikReh/skillscanner/blob/master/LICENSE",
    ),
    (
        NOTICES,
        "Libraries",
        "Copyright notices and licenses",
        "https://github.com/HendrikReh/skillscanner/blob/master/THIRD_PARTY_NOTICES.txt",
    ),
];
const NOTICES: &str = "notices";
const NOTICES_FILE: &str = "Resources/THIRD_PARTY_NOTICES.txt";

/// A name and its value.
pub type Row = (&'static str, String);

/// What the engine says about itself. It can be another version than the app.
pub fn of_engine(capabilities: &Capabilities) -> Vec<Row> {
    let version = format!("{}, API version {}", visible(&capabilities.engine_version), capabilities.api_version);
    vec![("Engine", version), ("Detection rules", capabilities.rules.len().to_string())]
}

/// Technical details, the ones that matter most in a problem report first.
/// `engine`: from [`of_engine`], or `None` as long as there is no engine.
fn rows(engine: Option<Vec<Row>>, paths: &Paths, window: &Window) -> Vec<Row> {
    let mut rows = vec![("System", system()), ("Graphics", graphics(window))];
    rows.extend(source_commit().map(|commit| ("Source commit", commit)));
    rows.extend(engine.unwrap_or_else(|| vec![("Engine", "Not connected".into())]));
    rows.push(("Agents", Agent::ALL.map(Agent::label).join(", ")));
    rows.push(("Script analysis", SCRIPTS.into()));
    rows.push(("Built with", BUILT_WITH.into()));
    rows.push(("Data folder", paths.data_folder()));
    rows
}

/// A file in the packaged app. The packaging tool writes it there, and the signature protects it.
fn packaged(program: &Path, file: &str) -> Option<PathBuf> {
    let file = program.parent()?.parent()?.join(file);
    file.is_file().then_some(file)
}

/// Only the released app knows it.
fn source_commit() -> Option<String> {
    let commit = value(&packaged(&env::current_exe().ok()?, "Info.plist")?, "SkillscannerSourceCommit")?;
    let is_commit = commit.len() == 40 && commit.bytes().all(|byte| byte.is_ascii_hexdigit());
    is_commit.then(|| commit[..12].to_owned())
}

fn system() -> String {
    let version = value(Path::new("/System/Library/CoreServices/SystemVersion.plist"), "ProductVersion");
    let name = if cfg!(target_os = "macos") { "macOS" } else { env::consts::OS };
    let version = version.map(|version| format!(" {}", visible(&version))).unwrap_or_default();
    let is_apple = cfg!(all(target_os = "macos", target_arch = "aarch64"));
    format!("{name}{version}, {}", if is_apple { "Apple silicon" } else { env::consts::ARCH })
}

/// GPUI names the graphics processor on every system but macOS, where it always draws with Metal.
fn graphics(window: &Window) -> String {
    if cfg!(target_os = "macos") {
        // With Apple silicon, the graphics processor is a part of this chip.
        let chip = Command::new("/usr/sbin/sysctl").args(["-n", "machdep.cpu.brand_string"]).output();
        let chip = chip.ok().map(|output| visible(String::from_utf8_lossy(&output.stdout).trim()));
        return match chip.filter(|chip| chip.starts_with("Apple")) {
            Some(chip) => format!("{chip}, Metal"),
            None => "Metal".into(),
        };
    }
    window.gpu_specs().map_or("Unknown".into(), |graphics| visible(&graphics.device_name))
}

/// A text in a property list in the XML format, which both files above have.
fn value(file: &Path, key: &str) -> Option<String> {
    let text = fs::read_to_string(file).ok()?;
    let rest = text.split_once(&format!("<key>{key}</key>"))?.1.trim_start().strip_prefix("<string>")?;
    Some(rest.split_once("</string>")?.0.to_owned())
}

fn follow(id: &str, address: &str, cx: &App) {
    // The packaged app has the notices that fit its libraries, also without an internet connection.
    let program = env::current_exe().ok().filter(|_| id == NOTICES);
    match program.and_then(|program| packaged(&program, NOTICES_FILE)) {
        Some(file) => cx.open_with_system(&file),
        None => cx.open_url(address),
    }
}

pub fn open(icon: &Arc<Image>, engine: Option<Vec<Row>>, paths: &Paths, window: &mut Window, cx: &mut App) {
    if window.has_active_dialog(cx) {
        return;
    }
    let (icon, rows) = (icon.clone(), rows(engine, paths, window));
    window.open_dialog(cx, move |dialog, _, cx| {
        dialog.title("About Skillscanner").w(px(620.)).child(content(&icon, &rows, cx))
    });
}

fn content(icon: &Arc<Image>, rows: &[Row], cx: &App) -> Div {
    let name = v_flex()
        .flex_1()
        .min_w_0()
        .child(ui::title("Skillscanner"))
        .child(div().font_weight(FontWeight::SEMIBOLD).child(format!("Version {VERSION}")))
        .child(ui::note(TAGLINE, cx));
    let row = |label: &'static str, value: AnyElement| {
        h_flex()
            .items_start()
            .gap_2()
            .child(ui::note(label, cx).w(px(120.)).flex_none())
            .child(div().flex_1().min_w_0().text_sm().child(value))
    };
    let facts = rows.iter().map(|(label, value)| row(label, value.clone().into_any_element()));
    let links = LINKS.map(|(id, label, text, address)| {
        let link = Button::new(id).link().h_auto().p_0().label(text).on_click(move |_, _, cx| follow(id, address, cx));
        // As wide as its text, so that a click next to it does nothing.
        row(label, h_flex().child(link).into_any_element()).items_center()
    });
    let details = rows.iter().map(|(label, value)| format!("{label}: {value}\n")).collect::<String>();
    let copy = Clipboard::new("copy-about")
        .value(format!("Skillscanner {VERSION}\n{details}"))
        .label("Copy details")
        .tooltip("Copy the technical details, for example for a problem report");
    let close = Button::new("close-about")
        .outline()
        .label("Close")
        .on_click(|_, window: &mut Window, cx: &mut App| window.close_dialog(cx));
    v_flex()
        .gap_4()
        .child(h_flex().gap_4().child(img(icon.clone()).size(px(72.)).flex_none()).child(name))
        .child(ui::panel(cx).gap_0p5().children(facts).children(links))
        .child(
            v_flex()
                .gap_1()
                .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(COPYRIGHT))
                .child(ui::note(TERMS, cx))
                .child(ui::note(THANKS, cx)),
        )
        .child(h_flex().justify_between().child(copy).child(close))
}

#[cfg(test)]
mod tests {
    // Named imports: `use gpui_kit::*` would replace the standard `#[test]`.
    use super::{
        BUILT_WITH, COPYRIGHT, LINKS, NOTICES, NOTICES_FILE, SCRIPTS, fs, packaged, source_commit, system, value,
    };

    #[test]
    fn the_copyright_is_the_one_in_the_license() {
        let license = include_str!("../../LICENSE");
        assert!(license.starts_with(&format!("Required Notice: {COPYRIGHT} ")), "{license}");
        let name = LINKS[2].2;
        assert!(license.contains(&name.replace("Noncommercial", "Noncommercial License")), "{name}");
    }

    #[test]
    fn the_named_versions_are_the_ones_we_build_with() {
        let lock = include_str!("../Cargo.lock");
        for (text, name, package) in [
            (BUILT_WITH, "GPUI", "gpui"),
            (BUILT_WITH, "GPUI Kit", "gpui-kit"),
            (SCRIPTS, "tree-sitter", "tree-sitter"),
        ] {
            let rest = lock.split_once(&format!("name = \"{package}\"\nversion = \"")).unwrap().1;
            let version = rest.split_once('"').unwrap().0;
            assert!(text.contains(&format!("{name} {version}")), "{text}, but it is {name} {version}");
        }
    }

    #[test]
    fn the_notices_are_in_the_packaged_app() {
        let folder = tempfile::tempdir().unwrap();
        let contents = folder.path().join("Skillscanner.app/Contents");
        let program = contents.join("MacOS/skillscanner-app");
        assert_eq!(packaged(&program, NOTICES_FILE), None);
        fs::create_dir_all(contents.join("Resources")).unwrap();
        fs::write(contents.join(NOTICES_FILE), "").unwrap();
        assert_eq!(packaged(&program, NOTICES_FILE), Some(contents.join(NOTICES_FILE)));
        // The packaging tool and the website use the same name.
        let name = NOTICES_FILE.strip_prefix("Resources/").unwrap();
        assert!(include_str!("../../tools/macos.py").contains(&format!("\nNOTICES = \"{name}\"\n")));
        assert!(LINKS.iter().any(|link| link.0 == NOTICES && link.3.ends_with(&format!("/{name}"))));
    }

    #[test]
    fn values_come_from_property_lists() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("Info.plist");
        fs::write(&file, "<dict>\n\t<key>A</key>\n\t<string>one</string>\n\t<key>B</key>\n\t<true/>\n</dict>").unwrap();
        assert_eq!(value(&file, "A").as_deref(), Some("one"));
        assert_eq!(value(&file, "B"), None);
        assert_eq!(value(&file, "C"), None);
        assert_eq!(value(&folder.path().join("missing"), "A"), None);
        // This test does not run in a released app.
        assert_eq!(source_commit(), None);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn the_system_has_a_version() {
        let system = system();
        assert!(system.starts_with("macOS 1") || system.starts_with("macOS 2"), "{system}");
    }
}
