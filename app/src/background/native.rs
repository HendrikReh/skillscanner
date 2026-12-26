//! AppKit objects stay on the main thread. Removing the item ends menu bar mode.

use block2::RcBlock;
use gpui_kit::App;
use objc2::{MainThreadMarker, rc::Retained, runtime::Bool};
use objc2_app_kit::{NSApplication, NSImage, NSMenu, NSStatusBar, NSStatusItem, NSVariableStatusItemLength};
use objc2_foundation::{NSBundle, NSCopying as _, NSError, NSString, ns_string};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotificationRequest, UNUserNotificationCenter,
};

use crate::window::{ACTIVITY_MENU, QUIT_MENU};

pub(super) struct MenuBar {
    main: MainThreadMarker,
    item: Retained<NSStatusItem>,
    center: Option<Retained<UNUserNotificationCenter>>,
}

impl MenuBar {
    pub fn install() -> Option<Self> {
        let main = MainThreadMarker::new()?;
        let menu = NSMenu::new(main);
        // Reuse GPUI's registered actions and key equivalents. Both work with no key window.
        let bar = NSApplication::sharedApplication(main).mainMenu()?;
        for title in [ACTIVITY_MENU, QUIT_MENU] {
            let item = (0..bar.numberOfItems())
                .find_map(|index| bar.itemAtIndex(index)?.submenu()?.itemWithTitle(&NSString::from_str(title)))?;
            let copy = item.copy();
            if title == ACTIVITY_MENU {
                copy.setTitle(ns_string!("Show Activity"));
            }
            menu.addItem(&copy);
        }
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        item.setMenu(Some(&menu));
        let mut this = Self { main, item, center: None };
        this.item.button(main)?;
        // Asking for the notification center from a bare cargo executable can raise an exception.
        if NSBundle::mainBundle().bundleIdentifier().as_deref() == Some(ns_string!("io.github.hendrikreh.skillscanner"))
        {
            let center = UNUserNotificationCenter::currentNotificationCenter();
            // The shield works even if the user declines alerts. macOS enforces their current choice on delivery.
            let reply = RcBlock::new(|_: Bool, _: *mut NSError| {});
            center.requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert, &reply);
            this.center = Some(center);
        }
        Some(this)
    }

    pub fn bundled(&self) -> bool {
        self.center.is_some()
    }

    pub fn hide(&self, cx: &App) {
        cx.hide();
    }

    pub fn hidden(&self) -> bool {
        NSApplication::sharedApplication(self.main).isHidden()
    }

    pub fn indicate(&self, watching: bool, unseen: bool) {
        let Some(button) = self.item.button(self.main) else { return };
        let (symbol, text) = if !watching {
            ("exclamationmark.shield", "Skillscanner is waiting for the watch")
        } else if unseen {
            ("shield.fill", "Skillscanner has new changes")
        } else {
            ("shield", "Skillscanner is watching installed items")
        };
        let text = NSString::from_str(text);
        button.setToolTip(Some(&text));
        if let Some(image) =
            NSImage::imageWithSystemSymbolName_accessibilityDescription(&NSString::from_str(symbol), Some(&text))
        {
            button.setImage(Some(&image));
        } else {
            button.setTitle(ns_string!("Skillscanner"));
        }
    }

    pub fn alert(&self) {
        let Some(center) = &self.center else { return };
        let content = UNMutableNotificationContent::new();
        content.setTitle(ns_string!("Installed items changed"));
        content.setBody(ns_string!("Open Activity in Skillscanner to review the changes."));
        let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
            ns_string!("skillscanner.watch"),
            &content,
            None,
        );
        center.addNotificationRequest_withCompletionHandler(&request, None);
    }
}

impl Drop for MenuBar {
    fn drop(&mut self) {
        NSStatusBar::systemStatusBar().removeStatusItem(&self.item);
    }
}
