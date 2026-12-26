//! The desktop app. It draws what the engine reports and decides nothing itself.
//!
//! The engine runs in a background service, which is this same program started with `--service`.
//! It can also answer Claude Code, with `hook claude`; see `Activity`. Any other arguments are folders
//! or files that the user wants to scan.

mod about;
mod actions;
mod activity;
#[cfg(target_os = "macos")]
mod background;
mod compare;
mod engine;
mod folders;
mod items;
mod model;
mod online;
mod quality;
mod report;
mod scan;
mod trial;
mod ui;
mod views;
mod window;

use std::{
    env,
    ffi::OsString,
    io::Read as _,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use gpui_kit::{assets::Assets, *};
use skillscanner_api::Error;
use skillscanner_client::{Service, socket_file};
use skillscanner_engine::{LocalEngine, Locations};

use crate::{
    engine::Shared,
    model::Paths,
    window::{MainWindow, bind_keys},
};

const SERVICE: &str = "--service";

fn main() -> ExitCode {
    let mut arguments = env::args_os();
    let program = arguments.next().unwrap_or_default();
    let mut arguments = arguments.peekable();
    if arguments.next_if(|first| first == SERVICE).is_some() {
        return skillscannerd::main([program].into_iter().chain(arguments));
    }
    let arguments: Vec<_> = arguments.collect();
    if arguments == ["hook", "claude"] {
        return hook();
    }
    run(arguments.into_iter().map(PathBuf::from).collect())
}

/// Says whether Claude Code may use a skill. With the exit code 2, it may not.
fn hook() -> ExitCode {
    let mut input = String::new();
    if let Err(error) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("Skillscanner could not read the question: {error}");
        return ExitCode::from(2);
    }
    let Some(locations) = Locations::from_env() else {
        eprintln!("Skillscanner could not find your home folder.");
        return ExitCode::from(2);
    };
    if let Some(answer) = skillscanner_client::answer(&LocalEngine::new(locations), &input) {
        println!("{answer}");
    }
    ExitCode::SUCCESS
}

/// Uses the running service, or starts one that ends by itself after the app.
fn connect(home: &Path) -> Result<Shared, Error> {
    let program = env::current_exe().map_err(|error| Error::Service(error.to_string()))?;
    let arguments = [SERVICE, "--exit-when-idle"].map(OsString::from).into();
    Ok(Arc::new(Service::start(socket_file(home), program, arguments)?))
}

fn run(given: Vec<PathBuf>) -> ExitCode {
    let Some(home) = env::home_dir().filter(|home| home.is_absolute()) else {
        eprintln!("error: your home folder could not be found");
        return ExitCode::from(2);
    };
    gpui_kit::application().with_assets(Assets).run(|cx| open(home, given, cx));
    ExitCode::SUCCESS
}

fn open(home: PathBuf, given: Vec<PathBuf>, cx: &mut App) {
    gpui_kit::init(cx);
    bind_keys(cx);
    // There is only one window.
    cx.on_window_closed(|cx, _| cx.quit()).detach();
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, size(px(1240.), px(800.)), cx))),
        window_min_size: Some(size(px(980.), px(560.))),
        titlebar: Some(TitlebarOptions { title: Some("Skillscanner".into()), ..Default::default() }),
        ..Default::default()
    };
    let paths = Paths::new(home.clone());
    gpui_kit::open_window(options, cx, move |window, cx| {
        cx.new(|cx| MainWindow::new(Arc::new(move || connect(&home)), paths, given, window, cx))
    })
    .detach_and_log_err(cx);
    cx.activate(true);
}
