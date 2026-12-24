//! Interface preview for Skillscanner.
//!
//! It draws the planned views with sample data so the design can be judged and
//! documented. There is no scanner behind it: buttons that would act are disabled.

mod sample;

use std::{fmt::Write as _, sync::Arc};

use gpui_kit::{
    assets::Assets,
    component::{
        ActiveTheme as _, Disableable as _, Selectable as _, Theme, ThemeMode,
        button::{Button, ButtonVariants as _},
        h_flex,
        input::{Input, InputState},
        scroll::ScrollableElement as _,
        table::{Column, DataTable, TableDelegate, TableEvent, TableState},
        v_flex,
    },
    prelude::FluentBuilder as _,
    *,
};
use sample::{CHANGES, DIFF, Decision, ITEMS, Item, REMOTE};

const ICON: &[u8] = include_bytes!("../../branding/skillscanner-app-icon.svg");

/// Replaces characters that are invisible or change the display with their code point.
fn make_visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden = matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{e0000}'..='\u{e0fff}');
        if hidden || (c.is_control() && c != '\n') {
            let _ = write!(out, "[U+{:04X}]", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

fn decision_color(decision: Decision, cx: &App) -> Hsla {
    let hex = match (decision, cx.theme().is_dark()) {
        (Decision::Pass, false) => 0x18794e,
        (Decision::Pass, true) => 0x5fd49b,
        (Decision::Review, false) => 0x8f5300,
        (Decision::Review, true) => 0xffb454,
        (Decision::Block, false) => 0xb3261e,
        (Decision::Block, true) => 0xff8f86,
        (Decision::Incomplete, false) => 0x4b5b67,
        (Decision::Incomplete, true) => 0xa9bac6,
    };
    rgb(hex).into()
}

fn decision_tag(decision: Decision, cx: &App) -> Div {
    let color = decision_color(decision, cx);
    div()
        .px_2()
        .rounded_md()
        .bg(color.opacity(0.12))
        .text_color(color)
        .font_weight(FontWeight::SEMIBOLD)
        .child(decision.label())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Installed,
    Remote,
    Report,
    Compare,
}

impl View {
    const ALL: [(Self, &'static str); 4] = [
        (Self::Installed, "Installed"),
        (Self::Remote, "Remote"),
        (Self::Report, "Report"),
        (Self::Compare, "Compare"),
    ];
}

struct Installed;

impl TableDelegate for Installed {
    fn columns_count(&self, _: &App) -> usize {
        6
    }

    fn rows_count(&self, _: &App) -> usize {
        ITEMS.len()
    }

    fn column(&self, col: usize, _: &App) -> Column {
        let (key, name, width) = [
            ("item", "Item", 170.),
            ("kind", "Kind", 80.),
            ("agent", "Agent", 90.),
            ("status", "Status", 90.),
            ("starts", "Starts by itself", 170.),
            ("decision", "Decision", 150.),
        ][col];
        Column::new(key, name).width(px(width))
    }

    fn cell_label(&self, row: usize, col: usize, _: &App) -> Option<SharedString> {
        let item = &ITEMS[row];
        let text = match col {
            0 => item.name,
            1 => item.kind,
            2 => item.agent,
            3 => item.status,
            4 => item.starts_itself,
            _ => item.decision.label(),
        };
        Some(text.into())
    }

    fn render_td(
        &mut self,
        row: usize,
        col: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let text = self.cell_label(row, col, cx).unwrap_or_default();
        match col {
            0 => div().font_weight(FontWeight::SEMIBOLD).child(text),
            5 => h_flex().child(decision_tag(ITEMS[row].decision, cx)),
            _ => div().child(text),
        }
    }
}

struct Preview {
    view: View,
    item: usize,
    icon: Arc<Image>,
    table: Entity<TableState<Installed>>,
    url: Entity<InputState>,
    _events: Subscription,
}

impl Preview {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = cx.new(|cx| TableState::new(Installed, window, cx).col_movable(false));
        let events = cx.subscribe(&table, |this, _, event, cx| {
            if let TableEvent::SelectRow(row) = event {
                this.item = *row;
                this.view = View::Report;
                cx.notify();
            }
        });
        let url = cx.new(|cx| {
            InputState::new(window, cx).default_value("https://git.example.com/acme/agent-plugins")
        });
        Self {
            view: View::Installed,
            item: 0,
            icon: Arc::new(Image::from_bytes(ImageFormat::Svg, ICON.to_vec())),
            table,
            url,
            _events: events,
        }
    }

    fn sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .w(px(188.))
            .h_full()
            .flex_none()
            .p_3()
            .gap_1()
            .bg(cx.theme().sidebar)
            .border_r_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                h_flex()
                    .gap_2()
                    .pb_4()
                    .child(img(self.icon.clone()).size(px(30.)))
                    .child(div().font_weight(FontWeight::BOLD).child("Skillscanner")),
            )
            .children(View::ALL.map(|(view, label)| {
                Button::new(label)
                    .ghost()
                    .w_full()
                    .selected(self.view == view)
                    .accessibility_label(label)
                    .child(div().w_full().child(label))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.view = view;
                        cx.notify();
                    }))
            }))
            .child(div().flex_1())
            .child(
                Button::new("theme")
                    .ghost()
                    .w_full()
                    .accessibility_label("Switch theme")
                    .child(div().w_full().child("Switch theme"))
                    .on_click(|_, window, cx| {
                        let next = if cx.theme().is_dark() {
                            ThemeMode::Light
                        } else {
                            ThemeMode::Dark
                        };
                        Theme::change(next, Some(window), cx);
                    }),
            )
    }

    fn installed(&self, cx: &App) -> Div {
        v_flex()
            .size_full()
            .gap_3()
            .child(heading(
                "Installed",
                "Everything your agents can load. Select an item to open its report.",
                cx,
            ))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .child(DataTable::new(&self.table).stripe(true)),
            )
    }

    fn remote(&self, cx: &App) -> Div {
        v_flex()
            .size_full()
            .gap_3()
            .child(heading("Remote", "Check a git repository before you install anything from it.", cx))
            .child(
                h_flex()
                    .gap_2()
                    .child(Input::new(&self.url).aria_label("Repository address"))
                    .child(Button::new("scan").primary().label("Scan").disabled(true)),
            )
            .child(note("Read at commit 4f1c2aa (branch main). Files are read from git and never checked out.", cx))
            .children(REMOTE.iter().map(|(name, contents, decision, why)| {
                panel(cx)
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .child(
                        v_flex()
                            .flex_1()
                            .child(div().font_weight(FontWeight::SEMIBOLD).child(*name))
                            .child(note(format!("{contents} · {why}"), cx)),
                    )
                    .child(decision_tag(*decision, cx))
                    .child(
                        Button::new(SharedString::from(format!("install-{name}")))
                            .label("Install")
                            .disabled(true),
                    )
            }))
    }

    fn report(&self, cx: &App) -> Div {
        let item: &Item = &ITEMS[self.item];
        v_flex()
            .gap_3()
            .child(
                h_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_2xl()
                            .font_weight(FontWeight::BOLD)
                            .child(item.name),
                    )
                    .child(decision_tag(item.decision, cx)),
            )
            .child(div().child(item.summary))
            .child(note(
                format!("{} for {} · {}", item.kind, item.agent, item.origin),
                cx,
            ))
            .child(
                panel(cx).child(section("What it can do")).children(
                    item.abilities
                        .iter()
                        .map(|(group, detail)| ability(group, detail, cx)),
                ),
            )
            .when(!item.findings.is_empty(), |this| {
                this.child(section("Why it needs attention"))
            })
            .children(item.findings.iter().map(|finding| {
                panel(cx)
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(finding.title))
                    .child(note(finding.place, cx))
                    .child(code(finding.evidence, cx))
                    .child(div().text_sm().child(finding.advice))
            }))
    }

    fn compare(&self, cx: &App) -> Div {
        let (plus, minus) = (
            decision_color(Decision::Pass, cx),
            decision_color(Decision::Block, cx),
        );
        v_flex()
            .gap_3()
            .child(heading(
                "Compare",
                "What an update to pdf-tools would change. Installed 71be0d4, newest e58c913.",
                cx,
            ))
            .child(
                panel(cx)
                    .child(section("Changed abilities"))
                    .children(CHANGES.iter().map(|(added, group, detail)| {
                        h_flex()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(74.))
                                    .flex_none()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(if *added { "+ new" } else { "− removed" }),
                            )
                            .child(ability(group, detail, cx))
                    })),
            )
            .child(
                panel(cx)
                    .child(section("Changed files"))
                    .children(DIFF.iter().map(|line| {
                        let color = match line.as_bytes()[0] {
                            b'+' => plus,
                            b'-' => minus,
                            _ => cx.theme().muted_foreground,
                        };
                        div()
                            .font_family("Menlo")
                            .text_sm()
                            .text_color(color)
                            .child(make_visible(line))
                    })),
            )
    }
}

fn heading(title: &'static str, text: &'static str, cx: &App) -> Div {
    v_flex()
        .gap_1()
        .child(div().text_2xl().font_weight(FontWeight::BOLD).child(title))
        .child(note(text, cx))
}

fn section(title: &'static str) -> Div {
    div()
        .text_lg()
        .font_weight(FontWeight::SEMIBOLD)
        .child(title)
}

fn note(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .text_sm()
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

fn panel(cx: &App) -> Div {
    v_flex()
        .p_3()
        .gap_2()
        .rounded_lg()
        .border_1()
        .border_color(cx.theme().border)
}

fn ability(group: &'static str, detail: &'static str, cx: &App) -> Div {
    h_flex()
        .gap_2()
        .child(
            div()
                .w(px(172.))
                .flex_none()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(group),
        )
        .child(div().text_sm().child(detail))
}

fn code(text: &str, cx: &App) -> Div {
    div()
        .p_2()
        .rounded_md()
        .bg(cx.theme().muted)
        .font_family("Menlo")
        .text_sm()
        .child(make_visible(text))
}

impl Render for Preview {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let body = match self.view {
            View::Installed => self.installed(cx),
            View::Remote => self.remote(cx),
            View::Report => self.report(cx),
            View::Compare => self.compare(cx),
        };
        let fills = matches!(self.view, View::Installed | View::Remote);
        h_flex()
            .size_full()
            .items_start()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.sidebar(cx))
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(
                        div()
                            .px_5()
                            .py_2()
                            .text_sm()
                            .bg(decision_color(Decision::Review, cx).opacity(0.12))
                            .text_color(decision_color(Decision::Review, cx))
                            .child("Interface preview with sample data. Nothing is scanned yet."),
                    )
                    .child(if fills {
                        div()
                            .flex_1()
                            .min_h_0()
                            .p_5()
                            .child(body)
                            .into_any_element()
                    } else {
                        div()
                            .flex_1()
                            .min_h_0()
                            .child(div().size_full().overflow_y_scrollbar().child(body.p_5()))
                            .into_any_element()
                    }),
            )
    }
}

fn main() {
    gpui_kit::application().with_assets(Assets).run(|cx| {
        gpui_kit::init(cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                None,
                size(px(1040.), px(700.)),
                cx,
            ))),
            window_min_size: Some(size(px(860.), px(520.))),
            titlebar: Some(TitlebarOptions {
                title: Some("Skillscanner preview".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        gpui_kit::open_window(options, cx, |window, cx| {
            cx.new(|cx| Preview::new(window, cx))
        })
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}

#[cfg(test)]
mod tests {
    // Named imports: `use gpui_kit::*` would replace the standard `#[test]`.
    use super::{make_visible, sample};

    #[test]
    fn hidden_characters_become_visible() {
        let evidence = sample::ITEMS[0].findings[1].evidence;
        let shown = make_visible(evidence);
        for code in ["[U+200B]", "[U+202E]", "[U+202C]"] {
            assert!(shown.contains(code), "{code} missing from {shown}");
        }
        assert_eq!(make_visible("Grüße, 日本語\n"), "Grüße, 日本語\n");
    }

    #[test]
    fn sample_hosts_are_reserved_names() {
        let texts = sample::ITEMS.iter().flat_map(|item| {
            let findings = item.findings.iter().flat_map(|f| [f.evidence, f.advice]);
            item.abilities
                .iter()
                .map(|(_, detail)| *detail)
                .chain(findings)
        });
        for text in texts.filter(|text| text.contains("https://")) {
            assert!(
                text.contains(".example."),
                "real host in sample data: {text}"
            );
        }
    }
}
