//! Session-only menu bar watch. Activity still owns the single engine job.
//! The menu and notifications never receive names, paths or findings.

use std::time::{Duration, Instant};

use gpui_kit::App;

#[cfg(not(test))]
mod native;
#[cfg(not(test))]
use native::MenuBar;

pub struct Monitor {
    menu: MenuBar,
    last_alert: Option<Instant>,
}

impl Monitor {
    pub fn start() -> Option<Self> {
        Some(Self { menu: MenuBar::install()?, last_alert: None })
    }

    pub fn hide(&self, cx: &App) {
        self.menu.hide(cx);
    }

    pub fn guidance(&self) -> &'static str {
        if self.menu.bundled() {
            "Allow notifications from Skillscanner in System Settings for alerts while hidden."
        } else {
            "For system notifications, run Skillscanner.app instead of the standalone executable."
        }
    }

    pub fn update(&mut self, watching: bool, unseen: usize, changed: bool, now: Instant) {
        self.menu.indicate(watching, unseen > 0);
        // Package managers often change several items in quick succession.
        if changed
            && self.menu.hidden()
            && self.last_alert.is_none_or(|last| now.duration_since(last) >= Duration::from_secs(30))
        {
            self.last_alert = Some(now);
            self.menu.alert();
        }
    }

    #[cfg(test)]
    pub fn alerts(&self) -> usize {
        self.menu.alerts
    }
}

// Keep AppKit, the user's notification preferences and the real desktop out of window tests.
#[cfg(test)]
#[derive(Default)]
struct MenuBar {
    hidden: std::cell::Cell<bool>,
    alerts: usize,
}

#[cfg(test)]
impl MenuBar {
    fn install() -> Option<Self> {
        Some(Self::default())
    }
    fn bundled(&self) -> bool {
        true
    }
    fn hide(&self, _: &App) {
        self.hidden.set(true);
    }
    fn hidden(&self) -> bool {
        self.hidden.get()
    }
    fn indicate(&self, _: bool, _: bool) {}
    fn alert(&mut self) {
        self.alerts += 1;
    }
}

#[test]
fn alerts_require_a_new_change_while_hidden_and_coalesce_bursts() {
    let mut monitor = Monitor::start().unwrap();
    let now = Instant::now();
    monitor.update(true, 1, true, now);
    assert_eq!(monitor.alerts(), 0);
    monitor.menu.hidden.set(true);
    monitor.update(true, 1, false, now);
    monitor.update(false, 1, false, now);
    assert_eq!(monitor.alerts(), 0);
    monitor.update(true, 2, true, now);
    monitor.update(true, 3, true, now + Duration::from_secs(29));
    assert_eq!(monitor.alerts(), 1);
    monitor.update(true, 4, true, now + Duration::from_secs(30));
    assert_eq!(monitor.alerts(), 2);
}
