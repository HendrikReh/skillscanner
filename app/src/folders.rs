//! The dialog in which the user picks what to scan.

use std::path::{Path, PathBuf};

use gpui_kit::{
    component::{
        ActiveTheme as _, Disableable as _, Sizable as _, WindowExt as _,
        button::{Button, ButtonVariants as _},
        h_flex,
        scroll::ScrollableElement as _,
        v_flex,
    },
    prelude::FluentBuilder as _,
    *,
};
use skillscanner_api::{Contents, Error, visible};

use crate::{
    engine::{self, Shared},
    model::{Paths, count},
    ui,
};

pub struct FolderDialog {
    engine: Shared,
    paths: Paths,
    picked: Vec<Picked>,
    error: Option<SharedString>,
    /// Looks into the folders.
    looking: Option<Task<()>>,
    _picker: Option<Task<()>>,
}

struct Picked {
    contents: Contents,
    is_folder: bool,
    included: Included,
}

#[derive(Clone, Default)]
enum Included {
    #[default]
    No,
    Yes,
    Failed(SharedString),
}

/// What the user picked, with what is in it.
pub struct ScanFolders(pub Vec<Contents>);

/// A folder is part of every scan now.
pub struct FolderIncluded;

impl EventEmitter<ScanFolders> for FolderDialog {}
impl EventEmitter<FolderIncluded> for FolderDialog {}

impl FolderDialog {
    pub fn new(engine: Shared, paths: Paths) -> Self {
        Self { engine, paths, picked: Vec::new(), error: None, looking: None, _picker: None }
    }

    pub fn open(this: &Entity<Self>, window: &mut Window, cx: &mut App) {
        let content = this.clone();
        window.open_dialog(cx, move |dialog, _, _| dialog.title("Scan folders").w(px(640.)).child(content.clone()));
    }

    /// Shows the system's own dialog.
    pub fn choose(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: true,
            multiple: true,
            prompt: Some("Choose".into()),
        });
        self._picker = Some(cx.spawn(async move |this, cx| {
            let answer = answer.await;
            let _ = this.update(cx, |this, cx| match answer {
                Ok(Ok(Some(paths))) => this.add(&paths, cx),
                Ok(Err(error)) => {
                    this.error = Some(visible(&error.to_string()).into());
                    cx.notify();
                }
                // Cancelled.
                Ok(Ok(None)) | Err(_) => {}
            });
        }));
    }

    pub fn add(&mut self, new: &[PathBuf], cx: &mut Context<Self>) {
        self.error = None;
        let mut paths: Vec<_> = self.picked.iter().map(|picked| picked.contents.path.clone()).collect();
        for path in new {
            match path.to_str() {
                Some(path) => paths.push(path.to_owned()),
                None => {
                    let name = visible(&path.to_string_lossy());
                    self.error = Some(format!("{name} has a name that is not valid text.").into());
                }
            }
        }
        if paths.is_empty() {
            cx.notify();
            return;
        }
        let look = move |engine: &dyn skillscanner_api::Engine| -> Result<Vec<(Contents, bool)>, Error> {
            let found = engine.contents(&paths)?;
            Ok(found
                .into_iter()
                .map(|contents| (Path::new(&contents.path).is_dir(), contents))
                .map(|(a, b)| (b, a))
                .collect())
        };
        self.looking = Some(engine::call(&self.engine, cx, look, |this, found, _| {
            this.looking = None;
            match found {
                Ok(found) => this.show(found),
                Err(error) => this.error = Some(visible(&error.to_string()).into()),
            }
        }));
        cx.notify();
    }

    fn show(&mut self, found: Vec<(Contents, bool)>) {
        let old = std::mem::take(&mut self.picked);
        let included = |path: &str| {
            let known = old.iter().find(|picked| picked.contents.path == path);
            known.map(|picked| picked.included.clone()).unwrap_or_default()
        };
        self.picked = found
            .into_iter()
            .map(|(contents, is_folder)| Picked { included: included(&contents.path), contents, is_folder })
            .collect();
    }

    fn include(&mut self, path: String, cx: &mut Context<Self>) {
        let folder = path.clone();
        let work = move |engine: &dyn skillscanner_api::Engine| engine.include_folder(&folder);
        engine::call(&self.engine, cx, work, move |this, result, cx| {
            let Some(picked) = this.picked.iter_mut().find(|picked| picked.contents.path == path) else { return };
            picked.included = match result {
                Ok(()) => {
                    cx.emit(FolderIncluded);
                    Included::Yes
                }
                Err(error) => Included::Failed(visible(&error.to_string()).into()),
            };
        })
        .detach();
    }

    fn picked(&self, index: usize, picked: &Picked, cx: &mut Context<Self>) -> Div {
        const NAMES: usize = 6;
        let contents = &picked.contents;
        let mut names: Vec<_> = contents.items.iter().take(NAMES).map(|item| visible(&item.name)).collect();
        if contents.items.len() > NAMES {
            names.push(format!("{} more", contents.items.len() - NAMES));
        }
        let text = format!("{}: {}", count(contents.items.len(), "item"), names.join(", "));
        let offered = contents.elsewhere.len();
        let path = contents.path.clone();
        let include = Button::new(("include", index))
            .small()
            .outline()
            .label("Always include")
            .tooltip("Adds the folder to your config file, so that it is part of every scan of installed items")
            .on_click(cx.listener(move |this, _, _, cx| this.include(path.clone(), cx)));
        let remove = Button::new(("remove", index)).small().ghost().label("Remove").on_click(cx.listener(
            move |this, _, _, cx| {
                this.picked.remove(index);
                cx.notify();
            },
        ));
        let name = div().flex_1().min_w_0().font_weight(FontWeight::SEMIBOLD).child(self.paths.short(&contents.path));
        ui::panel(cx)
            .child(
                h_flex()
                    .gap_2()
                    .child(name)
                    .when(picked.is_folder && !matches!(picked.included, Included::Yes), |this| this.child(include))
                    .child(remove),
            )
            .when(!contents.items.is_empty(), |this| this.child(ui::note(text, cx)))
            .when(offered > 0, |this| {
                let text =
                    format!("{} offered from somewhere else are not part of the scan.", count(offered, "plugin"));
                this.child(ui::note(text, cx))
            })
            .children(contents.problem.as_ref().map(|problem| ui::warning(visible(problem), cx)))
            .map(|this| match &picked.included {
                Included::No => this,
                Included::Yes => this.child(ui::note("✓ Part of every scan of installed items from now on.", cx)),
                Included::Failed(error) => this.child(ui::warning(error.clone(), cx)),
            })
    }
}

impl Render for FolderDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let border = cx.theme().border;
        let drop = v_flex()
            .id("drop")
            .items_center()
            .gap_2()
            .p_5()
            .rounded_lg()
            .border_1()
            .border_dashed()
            .border_color(border)
            .drag_over::<ExternalPaths>(|style, _, _, cx| style.border_color(cx.theme().primary))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| this.add(paths.paths(), cx)))
            .child(ui::note("Drop folders, Markdown files or zip archives here, or", cx))
            .child(
                Button::new("choose")
                    .outline()
                    .label("Choose folders and files…")
                    .on_click(cx.listener(|this, _, _, cx| this.choose(cx))),
            );
        let is_looking = self.looking.is_some();
        let list = v_flex().gap_2().children(
            self.picked.iter().enumerate().map(|(index, picked)| self.picked(index, picked, cx)).collect::<Vec<_>>(),
        );
        let scan = Button::new("scan-folders")
            .primary()
            .label("Scan")
            .disabled(self.picked.is_empty() || is_looking)
            .on_click(cx.listener(|this, _, window, cx| {
                window.close_dialog(cx);
                let picked = std::mem::take(&mut this.picked);
                cx.emit(ScanFolders(picked.into_iter().map(|picked| picked.contents).collect()));
                cx.notify();
            }));
        let cancel =
            Button::new("cancel-folders").outline().label("Cancel").on_click(cx.listener(|this, _, window, cx| {
                this.picked.clear();
                this.error = None;
                window.close_dialog(cx);
            }));
        v_flex()
            .gap_3()
            .child(drop)
            .children(self.error.clone().map(|error| ui::warning(error, cx)))
            .when(is_looking, |this| this.child(ui::note("Looking inside…", cx)))
            .when(!self.picked.is_empty(), |this| {
                this.child(div().id("picked").max_h(px(300.)).overflow_y_scrollbar().child(list))
            })
            .child(h_flex().justify_end().gap_2().child(cancel).child(scan))
    }
}
