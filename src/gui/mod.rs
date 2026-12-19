mod charts;
mod icons;
mod theme;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use gpui::{
    Animation, AnimationExt as _, App, Bounds, Context, CursorStyle, Div, Entity, EventEmitter,
    FocusHandle, Focusable, FontWeight, Hsla, KeyBinding, KeyDownEvent, Menu, MenuItem,
    ScrollHandle, SharedString, TitlebarOptions, UniformListScrollHandle, Window,
    WindowBackgroundAppearance, WindowBounds, WindowControlArea, WindowOptions, actions, div,
    ease_out_quint, point, prelude::*, px, relative, size, uniform_list,
};
use gpui_platform::application;

use crate::certificate::EntryKind;
use crate::client::{Client, Entry, TreeHead};
use crate::gui::charts::{
    Segment, StackedBarRow, horizontal_bar_section, metric_cell, segmented_bar_section,
};
use crate::gui::icons::{
    ICON_ACTIVITY, ICON_CHEVRON_DOWN, ICON_CHEVRON_RIGHT, ICON_INSPECTOR, ICON_OVERVIEW,
    ICON_REFRESH, SpoorAssets, icon,
};
use crate::gui::theme::Theme;
use crate::log_list::{Catalog, LogEndpoint, MergedLog, State};

actions!(spoor, [Quit]);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Overview,
    Inspector,
}

enum LoadState<T> {
    Idle,
    Loading,
    Loaded(T),
    Error(SharedString),
}

// --- Precomputed view-model structs (zero per-frame aggregation or sorting) ---

struct OverviewStats {
    total_logs: SharedString,
    total_detail: SharedString,
    both_sources: SharedString,
    overlap_detail: SharedString,
    protocol_segments: Vec<Segment>,
    source_segments: Vec<Segment>,
    state_segments: Vec<Segment>,
    op_rows: Vec<StackedBarRow>,
    max_op_total: usize,
}

struct LoadedCatalog {
    catalog: Catalog,
    meta_text: SharedString,
    stats: OverviewStats,
}

impl LoadedCatalog {
    fn from_catalog(catalog: Catalog, t: Theme) -> Self {
        let meta_text: SharedString = format!(
            "Chrome v{} · Apple v{}",
            catalog.chrome.version, catalog.apple.version
        )
        .into();

        let mut total_logs = 0usize;
        let mut rfc_logs = 0usize;
        let mut tiled_logs = 0usize;
        let mut chrome_only = 0usize;
        let mut apple_only = 0usize;
        let mut both_sources = 0usize;

        let mut usable = 0usize;
        let mut readonly = 0usize;
        let mut qualified = 0usize;
        let mut pending = 0usize;
        let mut retired = 0usize;
        let mut rejected = 0usize;

        let mut op_rows: Vec<StackedBarRow> = Vec::with_capacity(catalog.operators.len());
        for (op_idx, op) in catalog.operators.iter().enumerate() {
            let mut op_rfc = 0;
            let mut op_tiled = 0;
            for log in &op.logs {
                total_logs += 1;
                match log.endpoint {
                    LogEndpoint::Rfc6962 { .. } => {
                        rfc_logs += 1;
                        op_rfc += 1;
                    }
                    LogEndpoint::Tiled { .. } => {
                        tiled_logs += 1;
                        op_tiled += 1;
                    }
                }
                match (&log.chrome, &log.apple) {
                    (Some(_), Some(_)) => both_sources += 1,
                    (Some(_), None) => chrome_only += 1,
                    (None, Some(_)) => apple_only += 1,
                    (None, None) => {}
                }
                match primary_state(log) {
                    Some(State::Usable { .. }) => usable += 1,
                    Some(State::Readonly { .. }) => readonly += 1,
                    Some(State::Qualified { .. }) => qualified += 1,
                    Some(State::Pending { .. }) => pending += 1,
                    Some(State::Retired { .. }) => retired += 1,
                    Some(State::Rejected { .. }) => rejected += 1,
                    None => {}
                }
            }
            op_rows.push(StackedBarRow {
                label: SharedString::from(op.name().to_string()),
                primary: op_rfc,
                secondary: op_tiled,
                total: op_rfc + op_tiled,
                operator_index: Some(op_idx),
            });
        }
        op_rows.sort_by(|a, b| b.total.cmp(&a.total));
        op_rows.truncate(16);
        let max_op_total = op_rows.iter().map(|r| r.total).max().unwrap_or(1).max(1);

        let stats = OverviewStats {
            total_logs: total_logs.to_string().into(),
            total_detail: format!(
                "{} operators · {} usable · {} readonly",
                catalog.operators.len(),
                usable,
                readonly
            )
            .into(),
            both_sources: both_sources.to_string().into(),
            overlap_detail: format!("{chrome_only} chrome-only · {apple_only} apple-only").into(),
            protocol_segments: vec![
                Segment {
                    label: "RFC 6962".into(),
                    count: rfc_logs,
                    color: t.cyan,
                },
                Segment {
                    label: "Tiled".into(),
                    count: tiled_logs,
                    color: t.emerald,
                },
            ],
            source_segments: vec![
                Segment {
                    label: "Both".into(),
                    count: both_sources,
                    color: t.emerald,
                },
                Segment {
                    label: "Chrome".into(),
                    count: chrome_only,
                    color: t.cyan,
                },
                Segment {
                    label: "Apple".into(),
                    count: apple_only,
                    color: t.violet,
                },
            ],
            state_segments: vec![
                Segment {
                    label: "Usable".into(),
                    count: usable,
                    color: t.emerald,
                },
                Segment {
                    label: "Readonly".into(),
                    count: readonly,
                    color: t.amber,
                },
                Segment {
                    label: "Qualified".into(),
                    count: qualified,
                    color: t.cyan,
                },
                Segment {
                    label: "Pending".into(),
                    count: pending,
                    color: t.violet,
                },
                Segment {
                    label: "Retired".into(),
                    count: retired,
                    color: t.slate,
                },
                Segment {
                    label: "Rejected".into(),
                    count: rejected,
                    color: t.crimson,
                },
            ],
            op_rows,
            max_op_total,
        };

        Self {
            catalog,
            meta_text,
            stats,
        }
    }
}

struct EntriesBatch {
    start: u64,
    batch_title: SharedString,
    kind_segments: Vec<Segment>,
    issuer_rows: Vec<StackedBarRow>,
    items: Vec<Result<Entry, SharedString>>,
}

impl EntriesBatch {
    fn new(start: u64, end: u64, items: Vec<Result<Entry, SharedString>>, t: Theme) -> Self {
        let mut x509_count = 0usize;
        let mut precert_count = 0usize;
        let mut err_count = 0usize;
        let mut issuer_counts: HashMap<String, usize> = HashMap::new();

        for item in &items {
            match item {
                Ok(entry) => {
                    match entry.kind {
                        EntryKind::X509 => x509_count += 1,
                        EntryKind::Precert => precert_count += 1,
                    }
                    if let Some(leaf) = entry.certificates.first() {
                        *issuer_counts.entry(short_dn(&leaf.issuer)).or_insert(0) += 1;
                    }
                }
                Err(_) => err_count += 1,
            }
        }

        let mut issuer_rows: Vec<StackedBarRow> = issuer_counts
            .into_iter()
            .map(|(label, count)| StackedBarRow {
                label: SharedString::from(label),
                primary: count,
                secondary: 0,
                total: count,
                operator_index: None,
            })
            .collect();
        issuer_rows.sort_by(|a, b| b.total.cmp(&a.total));
        issuer_rows.truncate(5);

        let batch_title: SharedString =
            format!("BATCH {start}..={end} ({} ENTRIES)", items.len()).into();

        Self {
            start,
            batch_title,
            kind_segments: vec![
                Segment {
                    label: "X.509".into(),
                    count: x509_count,
                    color: t.cyan,
                },
                Segment {
                    label: "Precert".into(),
                    count: precert_count,
                    color: t.amber,
                },
                Segment {
                    label: "Error".into(),
                    count: err_count,
                    color: t.crimson,
                },
            ],
            issuer_rows,
            items,
        }
    }
}

// --- Isolated virtualized Sidebar Entity ---

struct SidebarLogItem {
    short_name: SharedString,
    is_tiled: bool,
    state_color: Hsla,
}

struct SidebarOperatorItem {
    name: SharedString,
    rfc_label: Option<SharedString>,
    tiled_label: Option<SharedString>,
    logs_header: SharedString,
    logs: Vec<SidebarLogItem>,
}

enum SidebarEvent {
    SelectOperator(usize),
    SelectLog(usize),
}

struct SidebarView {
    theme: Theme,
    operators: Vec<SidebarOperatorItem>,
    operators_header: SharedString,
    operator_index: usize,
    log_index: usize,
    inspector_active: bool,
    op_scroll: UniformListScrollHandle,
    log_scroll: UniformListScrollHandle,
}

impl EventEmitter<SidebarEvent> for SidebarView {}

impl SidebarView {
    fn new(theme: Theme) -> Self {
        Self {
            theme,
            operators: Vec::new(),
            operators_header: "OPERATORS".into(),
            operator_index: 0,
            log_index: 0,
            inspector_active: false,
            op_scroll: UniformListScrollHandle::new(),
            log_scroll: UniformListScrollHandle::new(),
        }
    }

    fn set_catalog(&mut self, catalog: &Catalog, selected_op: usize, cx: &mut Context<Self>) {
        let t = self.theme;
        self.operators = catalog
            .operators
            .iter()
            .map(|op| {
                let tiled_count = op
                    .logs
                    .iter()
                    .filter(|l| matches!(l.endpoint, LogEndpoint::Tiled { .. }))
                    .count();
                let rfc_count = op.logs.len() - tiled_count;
                let logs = op
                    .logs
                    .iter()
                    .map(|log| SidebarLogItem {
                        short_name: short_log_name(log.endpoint.url()).into(),
                        is_tiled: matches!(log.endpoint, LogEndpoint::Tiled { .. }),
                        state_color: state_dot_color(t, primary_state(log)),
                    })
                    .collect();

                SidebarOperatorItem {
                    name: op.name().to_string().into(),
                    rfc_label: (rfc_count > 0).then(|| rfc_count.to_string().into()),
                    tiled_label: (tiled_count > 0).then(|| tiled_count.to_string().into()),
                    logs_header: format!("LOGS · {} ({})", op.name(), op.logs.len()).into(),
                    logs,
                }
            })
            .collect();
        self.operators_header = format!("OPERATORS ({})", self.operators.len()).into();
        self.operator_index = selected_op;
        self.log_index = 0;
        cx.notify();
    }

    fn set_selection(
        &mut self,
        operator_index: usize,
        log_index: usize,
        inspector_active: bool,
        cx: &mut Context<Self>,
    ) {
        self.operator_index = operator_index;
        self.log_index = log_index;
        self.inspector_active = inspector_active;
        cx.notify();
    }
}

impl Render for SidebarView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;

        if self.operators.is_empty() {
            return div()
                .w(px(268.0))
                .h_full()
                .flex_shrink_0()
                .bg(t.chrome_bg)
                .border_r_1()
                .border_color(t.hairline)
                .p_4()
                .text_xs()
                .text_color(t.text_muted)
                .child("Syncing CT log lists...");
        }

        let op_count = self.operators.len();
        let (logs_header, log_count) = self
            .operators
            .get(self.operator_index)
            .map(|op| (op.logs_header.clone(), op.logs.len()))
            .unwrap_or_else(|| ("LOGS".into(), 0));

        let op_list = uniform_list(
            "operators-uniform-list",
            op_count,
            cx.processor(|this, range: std::ops::Range<usize>, _window, cx| {
                let t = this.theme;
                let mut rows = Vec::with_capacity(range.len());
                for i in range {
                    let op = &this.operators[i];
                    let selected = i == this.operator_index;
                    let has_both = op.rfc_label.is_some() && op.tiled_label.is_some();

                    rows.push(
                        div()
                            .id(("operator", i))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .h(px(26.0))
                            .min_w_0()
                            .gap_2()
                            .px_3()
                            .border_l_2()
                            .border_color(if selected {
                                t.emerald
                            } else {
                                gpui::transparent_black()
                            })
                            .cursor(CursorStyle::PointingHand)
                            .when(selected, |s| s.bg(t.row_active))
                            .when(!selected, |s| s.hover(|h| h.bg(t.row_hover)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.operator_index = i;
                                this.log_index = 0;
                                cx.emit(SidebarEvent::SelectOperator(i));
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_xs()
                                    .font_weight(if selected {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if selected {
                                        t.text_primary
                                    } else {
                                        t.text_secondary
                                    })
                                    .child(op.name.clone()),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .flex_shrink_0()
                                    .font_family("Menlo")
                                    .when_some(op.rfc_label.clone(), |s, label| {
                                        s.child(div().text_xs().text_color(t.cyan).child(label))
                                    })
                                    .when(has_both, |s| {
                                        s.child(div().text_xs().text_color(t.text_muted).child("/"))
                                    })
                                    .when_some(op.tiled_label.clone(), |s, label| {
                                        s.child(div().text_xs().text_color(t.emerald).child(label))
                                    }),
                            ),
                    );
                }
                rows
            }),
        )
        .track_scroll(&self.op_scroll)
        .flex_1()
        .min_h_0();

        let log_list = uniform_list(
            "logs-uniform-list",
            log_count,
            cx.processor(|this, range: std::ops::Range<usize>, _window, cx| {
                let t = this.theme;
                let Some(op) = this.operators.get(this.operator_index) else {
                    return Vec::new();
                };
                let mut rows = Vec::with_capacity(range.len());
                for i in range {
                    let log = &op.logs[i];
                    let selected = i == this.log_index && this.inspector_active;

                    rows.push(
                        div()
                            .id(("log", i))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .h(px(26.0))
                            .min_w_0()
                            .gap_2()
                            .px_3()
                            .border_l_2()
                            .border_color(if selected {
                                if log.is_tiled { t.emerald } else { t.cyan }
                            } else {
                                gpui::transparent_black()
                            })
                            .cursor(CursorStyle::PointingHand)
                            .when(selected, |s| s.bg(t.row_active))
                            .when(!selected, |s| s.hover(|h| h.bg(t.row_hover)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.log_index = i;
                                this.inspector_active = true;
                                cx.emit(SidebarEvent::SelectLog(i));
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .size(px(6.0))
                                            .rounded_full()
                                            .bg(log.state_color)
                                            .flex_shrink_0(),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .text_ellipsis()
                                            .text_xs()
                                            .text_color(if selected {
                                                t.text_primary
                                            } else {
                                                t.text_secondary
                                            })
                                            .child(log.short_name.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family("Menlo")
                                    .text_xs()
                                    .text_color(if log.is_tiled { t.emerald } else { t.cyan })
                                    .child(if log.is_tiled { "tile" } else { "rfc" }),
                            ),
                    );
                }
                rows
            }),
        )
        .track_scroll(&self.log_scroll)
        .flex_1()
        .min_h_0();

        let state_key = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .gap_x_2p5()
            .gap_y_1()
            .px_3()
            .py_2()
            .border_t_1()
            .border_color(t.hairline)
            .child(state_key_item(t, "usable", t.emerald))
            .child(state_key_item(t, "readonly", t.amber))
            .child(state_key_item(t, "qualified", t.cyan))
            .child(state_key_item(t, "pending", t.violet))
            .child(state_key_item(t, "retired", t.slate))
            .child(state_key_item(t, "rejected", t.crimson));

        div()
            .flex()
            .flex_col()
            .w(px(268.0))
            .h_full()
            .min_h_0()
            .flex_shrink_0()
            .bg(t.chrome_bg)
            .border_r_1()
            .border_color(t.hairline)
            .child(
                div()
                    .px_3()
                    .py_2()
                    .border_b_1()
                    .border_color(t.hairline)
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.text_muted)
                    .child(self.operators_header.clone()),
            )
            .child(op_list)
            .child(
                div()
                    .px_3()
                    .py_2()
                    .border_t_1()
                    .border_b_1()
                    .border_color(t.hairline)
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.text_muted)
                    .child(logs_header),
            )
            .child(log_list)
            .child(state_key)
    }
}

// --- Main App Entity ---

struct SpoorApp {
    theme: Theme,
    focus_handle: FocusHandle,
    runtime: Arc<tokio::runtime::Runtime>,
    client: Arc<Client>,
    sidebar: Entity<SidebarView>,
    main_scroll: ScrollHandle,

    catalog: LoadState<LoadedCatalog>,
    catalog_gen: u64,
    active_tab: ActiveTab,
    operator_index: usize,
    log_index: usize,

    tree_head: LoadState<TreeHead>,
    tree_head_gen: u64,
    entries: LoadState<EntriesBatch>,
    entries_gen: u64,
    range_start: u64,
    range_count: u64,
    expanded_entry: Option<usize>,
    expand_gen: u64,
}

pub fn launch_gui() {
    application().with_assets(SpoorAssets).run(|cx: &mut App| {
        cx.on_action(|_: &Quit, cx| cx.quit());
        cx.bind_keys([KeyBinding::new("cmd-q", Quit, None)]);
        cx.set_menus(vec![Menu {
            name: "Spoor".into(),
            items: vec![MenuItem::action("Quit Spoor", Quit)],
            disabled: false,
        }]);

        let bounds = Bounds::centered(None, size(px(1240.0), px(800.0)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Spoor".into()),
                    appears_transparent: true,
                    traffic_light_position: Some(point(px(14.0), px(13.0))),
                }),
                window_background: WindowBackgroundAppearance::Blurred,
                ..Default::default()
            },
            |window, cx| cx.new(|cx| SpoorApp::new(window, cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}

impl SpoorApp {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);

        let theme = Theme::default();
        let sidebar = cx.new(|_| SidebarView::new(theme));
        cx.subscribe(&sidebar, |this, _sidebar, event, cx| match *event {
            SidebarEvent::SelectOperator(idx) => this.select_operator(idx, cx),
            SidebarEvent::SelectLog(idx) => this.select_log(idx, cx),
        })
        .detach();

        let runtime = Arc::new(
            tokio::runtime::Runtime::new().expect("failed to initialize tokio runtime"),
        );
        let client = Arc::new(Client::new().expect("failed to initialize HTTP client"));

        let mut app = Self {
            theme,
            focus_handle,
            runtime,
            client,
            sidebar,
            main_scroll: ScrollHandle::new(),
            catalog: LoadState::Idle,
            catalog_gen: 0,
            active_tab: ActiveTab::Overview,
            operator_index: 0,
            log_index: 0,
            tree_head: LoadState::Idle,
            tree_head_gen: 0,
            entries: LoadState::Idle,
            entries_gen: 0,
            range_start: 0,
            range_count: 10,
            expanded_entry: Some(0),
            expand_gen: 0,
        };
        app.fetch_catalog(cx);
        app
    }

    fn selected_log(&self) -> Option<&MergedLog> {
        let LoadState::Loaded(loaded) = &self.catalog else {
            return None;
        };
        loaded
            .catalog
            .operators
            .get(self.operator_index)
            .and_then(|op| op.logs.get(self.log_index))
    }

    fn sync_sidebar_selection(&self, cx: &mut Context<Self>) {
        let op = self.operator_index;
        let log = self.log_index;
        let inspector = self.active_tab == ActiveTab::Inspector;
        self.sidebar.update(cx, |sb, cx| {
            sb.set_selection(op, log, inspector, cx);
        });
    }

    fn fetch_catalog(&mut self, cx: &mut Context<Self>) {
        self.catalog = LoadState::Loading;
        cx.notify();

        let runtime = self.runtime.clone();
        cx.spawn(async move |this, cx| {
            let result = runtime.spawn(Catalog::get()).await;
            let _ = this.update(cx, |app, cx| {
                match result {
                    Ok(Ok(catalog)) => {
                        let first_op = catalog
                            .operators
                            .iter()
                            .position(|op| !op.logs.is_empty())
                            .unwrap_or(0);
                        app.sidebar.update(cx, |sb, cx| {
                            sb.set_catalog(&catalog, first_op, cx);
                        });
                        app.operator_index = first_op;
                        app.log_index = 0;
                        app.catalog =
                            LoadState::Loaded(LoadedCatalog::from_catalog(catalog, app.theme));
                        app.catalog_gen = app.catalog_gen.wrapping_add(1);
                    }
                    Ok(Err(err)) => app.catalog = LoadState::Error(err.to_string().into()),
                    Err(err) => app.catalog = LoadState::Error(err.to_string().into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn select_operator(&mut self, index: usize, cx: &mut Context<Self>) {
        if self.operator_index == index {
            return;
        }
        self.operator_index = index;
        self.log_index = 0;
        self.tree_head = LoadState::Idle;
        self.entries = LoadState::Idle;
        self.expanded_entry = Some(0);
        self.sync_sidebar_selection(cx);
        cx.notify();
    }

    fn select_log(&mut self, index: usize, cx: &mut Context<Self>) {
        self.log_index = index;
        self.active_tab = ActiveTab::Inspector;
        self.tree_head = LoadState::Idle;
        self.entries = LoadState::Idle;
        self.range_start = 0;
        self.expanded_entry = Some(0);
        self.sync_sidebar_selection(cx);
        cx.notify();
        self.fetch_tree_head(cx);
    }

    fn fetch_tree_head(&mut self, cx: &mut Context<Self>) {
        let Some(endpoint) = self.selected_log().map(|log| log.endpoint.clone()) else {
            return;
        };
        self.tree_head = LoadState::Loading;
        cx.notify();

        let runtime = self.runtime.clone();
        let client = self.client.clone();
        cx.spawn(async move |this, cx| {
            let result = runtime
                .spawn(async move { client.get_tree_head(&endpoint).await })
                .await;
            let _ = this.update(cx, |app, cx| {
                match result {
                    Ok(Ok(head)) => {
                        app.tree_head = LoadState::Loaded(head);
                        app.tree_head_gen = app.tree_head_gen.wrapping_add(1);
                    }
                    Ok(Err(err)) => app.tree_head = LoadState::Error(err.to_string().into()),
                    Err(err) => app.tree_head = LoadState::Error(err.to_string().into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn fetch_entries(&mut self, start: u64, count: u64, cx: &mut Context<Self>) {
        let Some(endpoint) = self.selected_log().map(|log| log.endpoint.clone()) else {
            return;
        };
        let count = count.max(1);
        let end = start.saturating_add(count - 1);
        self.range_start = start;
        self.range_count = count;
        self.entries = LoadState::Loading;
        self.expanded_entry = Some(0);
        cx.notify();

        let runtime = self.runtime.clone();
        let client = self.client.clone();
        cx.spawn(async move |this, cx| {
            let result = runtime
                .spawn(async move { client.get_entries(&endpoint, start, end).await })
                .await;
            let _ = this.update(cx, |app, cx| {
                match result {
                    Ok(Ok(raw)) => {
                        let items = raw
                            .into_iter()
                            .map(|res| res.map_err(|err| SharedString::from(err.to_string())))
                            .collect();
                        app.entries =
                            LoadState::Loaded(EntriesBatch::new(start, end, items, app.theme));
                        app.entries_gen = app.entries_gen.wrapping_add(1);
                        app.expand_gen = app.expand_gen.wrapping_add(1);
                    }
                    Ok(Err(err)) => app.entries = LoadState::Error(err.to_string().into()),
                    Err(err) => app.entries = LoadState::Error(err.to_string().into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn fetch_latest_entries(&mut self, count: u64, cx: &mut Context<Self>) {
        if let LoadState::Loaded(head) = &self.tree_head {
            let start = head.tree_size.saturating_sub(count);
            self.fetch_entries(start, count, cx);
        } else {
            self.fetch_entries(0, count, cx);
        }
    }

    fn set_tab(&mut self, tab: ActiveTab, cx: &mut Context<Self>) {
        if self.active_tab == tab {
            return;
        }
        self.active_tab = tab;
        self.sync_sidebar_selection(cx);
        cx.notify();
    }

    fn handle_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        match event.keystroke.key.as_str() {
            "1" => self.set_tab(ActiveTab::Overview, cx),
            "2" => self.set_tab(ActiveTab::Inspector, cx),
            "r" => self.fetch_tree_head(cx),
            "e" => self.fetch_entries(self.range_start, self.range_count, cx),
            "f" => {
                window.cycle_debug_frame_overlay_mode();
                cx.notify();
            }
            "x" => {
                window.reset_debug_frame_overlay_stats();
                cx.notify();
            }
            "q" => cx.quit(),
            _ => {}
        }
    }

    fn render_titlebar(&self, cx: &mut Context<Self>) -> Div {
        let t = self.theme;
        let (breadcrumb, meta_text): (SharedString, SharedString) = match &self.catalog {
            LoadState::Loaded(loaded) => {
                let op_name = loaded
                    .catalog
                    .operators
                    .get(self.operator_index)
                    .map(|o| o.name())
                    .unwrap_or("Catalog");
                let log_name = self
                    .selected_log()
                    .map(|l| short_log_name(l.endpoint.url()));
                let crumb = match (self.active_tab, log_name) {
                    (ActiveTab::Overview, _) => "Catalog Overview".into(),
                    (ActiveTab::Inspector, Some(log)) => format!("{op_name}  /  {log}").into(),
                    (ActiveTab::Inspector, None) => op_name.to_string().into(),
                };
                (crumb, loaded.meta_text.clone())
            }
            LoadState::Loading => ("Loading log lists...".into(), "Syncing".into()),
            LoadState::Error(_) => ("Offline".into(), "Load error".into()),
            LoadState::Idle => ("Spoor".into(), "".into()),
        };

        div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(40.0))
            .w_full()
            .flex_shrink_0()
            .window_control_area(WindowControlArea::Drag)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .w(px(268.0))
                    .h_full()
                    .flex_shrink_0()
                    .pl(px(78.0))
                    .pr_3()
                    .bg(t.chrome_bg)
                    .border_r_1()
                    .border_b_1()
                    .border_color(t.hairline)
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_baseline()
                            .gap_1p5()
                            .min_w_0()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.text_primary)
                                    .child("spoor"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(t.text_muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child("CT explorer"),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .px_4()
                    .bg(t.canvas_bg)
                    .border_b_1()
                    .border_color(t.hairline)
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .min_w_0()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_0p5()
                                    .p(px(2.0))
                                    .rounded_md()
                                    .bg(t.subtle_fill)
                                    .border_1()
                                    .border_color(t.hairline)
                                    .flex_shrink_0()
                                    .child(self.tab_button(
                                        "Overview",
                                        ICON_OVERVIEW,
                                        ActiveTab::Overview,
                                        cx,
                                    ))
                                    .child(self.tab_button(
                                        "Inspector",
                                        ICON_INSPECTOR,
                                        ActiveTab::Inspector,
                                        cx,
                                    )),
                            )
                            .child(
                                div()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_xs()
                                    .text_color(t.text_muted)
                                    .child(breadcrumb),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .flex_shrink_0()
                            .child(
                                div()
                                    .text_xs()
                                    .font_family("Menlo")
                                    .text_color(t.text_muted)
                                    .child(meta_text),
                            )
                            .child(
                                div()
                                    .id("perf-hud-toggle")
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1p5()
                                    .px_2p5()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(t.subtle_fill)
                                    .border_1()
                                    .border_color(t.hairline)
                                    .hover(|s| s.bg(t.row_hover))
                                    .cursor(CursorStyle::PointingHand)
                                    .text_xs()
                                    .text_color(t.text_secondary)
                                    .child(icon(ICON_ACTIVITY, px(12.0), t.emerald))
                                    .child("Perf")
                                    .on_click(cx.listener(|_, _, window, cx| {
                                        window.cycle_debug_frame_overlay_mode();
                                        cx.notify();
                                    })),
                            )
                            .child(
                                div()
                                    .id("reload-catalog")
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1p5()
                                    .px_2p5()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(t.subtle_fill)
                                    .border_1()
                                    .border_color(t.hairline)
                                    .hover(|s| s.bg(t.row_hover))
                                    .cursor(CursorStyle::PointingHand)
                                    .text_xs()
                                    .text_color(t.text_secondary)
                                    .child(icon(ICON_REFRESH, px(12.0), t.text_secondary))
                                    .child("Reload")
                                    .on_click(cx.listener(|this, _, _, cx| this.fetch_catalog(cx))),
                            ),
                    ),
            )
    }

    fn tab_button(
        &self,
        label: &'static str,
        icon_path: &'static str,
        tab: ActiveTab,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let t = self.theme;
        let active = self.active_tab == tab;
        let fg = if active { t.text_primary } else { t.text_muted };
        div()
            .id(label)
            .flex()
            .flex_row()
            .items_center()
            .gap_1p5()
            .px_2p5()
            .py(px(3.0))
            .rounded_sm()
            .cursor(CursorStyle::PointingHand)
            .text_xs()
            .font_weight(if active {
                FontWeight::MEDIUM
            } else {
                FontWeight::NORMAL
            })
            .when(active, |s| s.bg(t.row_active).text_color(t.text_primary))
            .when(!active, |s| {
                s.text_color(t.text_muted)
                    .hover(|h| h.text_color(t.text_secondary))
            })
            .child(icon(icon_path, px(12.0), fg))
            .child(label)
            .on_click(cx.listener(move |this, _, _, cx| this.set_tab(tab, cx)))
    }

    fn render_overview(&self, loaded: &LoadedCatalog, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let stats = &loaded.stats;

        let mut op_bars = div().flex().flex_col().gap_1();
        for (idx, row) in stats.op_rows.iter().enumerate() {
            let total_frac = (row.total as f32) / (stats.max_op_total as f32);
            let rfc_inner = if row.total > 0 {
                (row.primary as f32) / (row.total as f32)
            } else {
                0.0
            };
            let tiled_inner = if row.total > 0 {
                (row.secondary as f32) / (row.total as f32)
            } else {
                0.0
            };
            let target_op = row.operator_index.unwrap_or(0);

            let mut filled_pill = div()
                .flex()
                .flex_row()
                .h_full()
                .w(relative(total_frac))
                .rounded_full()
                .overflow_hidden();
            if row.primary > 0 {
                filled_pill = filled_pill.child(div().h_full().w(relative(rfc_inner)).bg(t.cyan));
            }
            if row.secondary > 0 {
                filled_pill =
                    filled_pill.child(div().h_full().w(relative(tiled_inner)).bg(t.emerald));
            }

            let track = div()
                .flex()
                .flex_row()
                .flex_1()
                .min_w_0()
                .h(px(10.0))
                .rounded_full()
                .overflow_hidden()
                .bg(t.subtle_fill)
                .child(filled_pill);

            op_bars = op_bars.child(
                div()
                    .id(("op-bar", idx))
                    .flex()
                    .flex_row()
                    .items_center()
                    .min_w_0()
                    .gap_3()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor(CursorStyle::PointingHand)
                    .hover(|s| s.bg(t.row_hover))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_operator(target_op, cx);
                    }))
                    .child(
                        div()
                            .w(px(180.0))
                            .flex_shrink_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_xs()
                            .text_color(t.text_secondary)
                            .child(row.label.clone()),
                    )
                    .child(track)
                    .child(
                        div()
                            .w(px(36.0))
                            .flex_shrink_0()
                            .text_right()
                            .font_family("Menlo")
                            .text_xs()
                            .text_color(t.text_primary)
                            .child(row.total.to_string()),
                    ),
            );
        }

        div()
            .flex()
            .flex_col()
            .w_full()
            .min_w_0()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .w_full()
                    .min_w_0()
                    .border_b_1()
                    .border_color(t.hairline)
                    .child(metric_cell(
                        t,
                        "UNIQUE LOGS",
                        stats.total_logs.clone(),
                        stats.total_detail.clone(),
                    ))
                    .child(div().w(px(1.0)).bg(t.hairline))
                    .child(metric_cell(
                        t,
                        "CHROME ∩ APPLE",
                        stats.both_sources.clone(),
                        stats.overlap_detail.clone(),
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .w_full()
                    .min_w_0()
                    .border_b_1()
                    .border_color(t.hairline)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .p_5()
                            .child(segmented_bar_section(
                                t,
                                "PROTOCOL DISTRIBUTION",
                                &stats.protocol_segments,
                            )),
                    )
                    .child(div().w(px(1.0)).bg(t.hairline))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .p_5()
                            .child(segmented_bar_section(
                                t,
                                "LIST SOURCE COVERAGE",
                                &stats.source_segments,
                            )),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .p_5()
                    .border_b_1()
                    .border_color(t.hairline)
                    .child(segmented_bar_section(
                        t,
                        "LOG LIFECYCLE STATES",
                        &stats.state_segments,
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .w_full()
                    .min_w_0()
                    .gap_3()
                    .p_5()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.text_secondary)
                                    .child("LOGS BY OPERATOR  (click to focus)"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_3()
                                    .child(legend_pill(t, "RFC 6962", t.cyan))
                                    .child(legend_pill(t, "Tiled", t.emerald)),
                            ),
                    )
                    .child(op_bars),
            )
            .with_animation(
                ("overview-fade", self.catalog_gen),
                Animation::new(Duration::from_millis(240)).with_easing(ease_out_quint()),
                |el, delta| el.opacity(delta),
            )
    }

    fn render_inspector(&self, cx: &mut Context<Self>) -> Div {
        let t = self.theme;
        let Some(log) = self.selected_log() else {
            return div()
                .p_6()
                .text_xs()
                .text_color(t.text_muted)
                .child("Select any log in the sidebar to inspect its tree head and entries.");
        };

        let is_tiled = matches!(log.endpoint, LogEndpoint::Tiled { .. });
        let chrome_state = log
            .chrome
            .as_ref()
            .and_then(|s| s.state.as_ref())
            .map(|s| format!("chrome: {}", s.kind()));
        let apple_state = log
            .apple
            .as_ref()
            .and_then(|s| s.state.as_ref())
            .map(|s| format!("apple: {}", s.kind()));

        let header = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .min_w_0()
            .gap_4()
            .px_5()
            .py_4()
            .border_b_1()
            .border_color(t.hairline)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .min_w_0()
                            .child(
                                div()
                                    .px_1p5()
                                    .py(px(1.0))
                                    .rounded_sm()
                                    .flex_shrink_0()
                                    .font_family("Menlo")
                                    .bg(if is_tiled {
                                        t.emerald_soft
                                    } else {
                                        t.cyan_soft
                                    })
                                    .text_xs()
                                    .text_color(if is_tiled { t.emerald } else { t.cyan })
                                    .child(log.endpoint.kind()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.text_primary)
                                    .child(
                                        log.description()
                                            .unwrap_or(log.endpoint.url())
                                            .to_string(),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .min_w_0()
                            .child(
                                div()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .font_family("Menlo")
                                    .text_xs()
                                    .text_color(t.text_muted)
                                    .child(log.endpoint.url().to_string()),
                            )
                            .when_some(chrome_state, |s, label| {
                                s.child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family("Menlo")
                                        .text_xs()
                                        .text_color(t.text_secondary)
                                        .child(label),
                                )
                            })
                            .when_some(apple_state, |s, label| {
                                s.child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family("Menlo")
                                        .text_xs()
                                        .text_color(t.text_secondary)
                                        .child(label),
                                )
                            }),
                    ),
            )
            .child(
                div()
                    .id("fetch-sth-btn")
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1p5()
                    .flex_shrink_0()
                    .px_3()
                    .py_1p5()
                    .rounded_sm()
                    .bg(t.emerald_soft)
                    .border_1()
                    .border_color(t.emerald.opacity(0.5))
                    .hover(|s| s.bg(t.emerald.opacity(0.24)))
                    .cursor(CursorStyle::PointingHand)
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(t.emerald)
                    .child(icon(ICON_REFRESH, px(12.0), t.emerald))
                    .child("Fetch Tree Head")
                    .on_click(cx.listener(|this, _, _, cx| this.fetch_tree_head(cx))),
            );

        let tree_head_strip = match &self.tree_head {
            LoadState::Idle => div()
                .px_5()
                .py_3()
                .border_b_1()
                .border_color(t.hairline)
                .text_xs()
                .text_color(t.text_muted)
                .child("Press r or click Fetch Tree Head to query the live checkpoint / STH.")
                .into_any_element(),
            LoadState::Loading => div()
                .px_5()
                .py_3()
                .border_b_1()
                .border_color(t.hairline)
                .text_xs()
                .text_color(t.amber)
                .child("Fetching signed tree head...")
                .into_any_element(),
            LoadState::Error(err) => div()
                .px_5()
                .py_3()
                .bg(t.crimson_soft)
                .border_b_1()
                .border_color(t.hairline)
                .text_xs()
                .text_color(t.crimson)
                .child(format!("Tree head error: {err}"))
                .into_any_element(),
            LoadState::Loaded(head) => div()
                .flex()
                .flex_row()
                .w_full()
                .min_w_0()
                .border_b_1()
                .border_color(t.hairline)
                .child(metric_cell(
                    t,
                    "TREE SIZE",
                    format_number(head.tree_size),
                    head.timestamp
                        .map(|ts| format!("Updated {ts}"))
                        .unwrap_or_else(|| "Signed checkpoint".to_string()),
                ))
                .child(div().w(px(1.0)).bg(t.hairline))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .justify_center()
                        .gap_1()
                        .px_5()
                        .py_4()
                        .child(
                            div()
                                .text_xs()
                                .text_color(t.text_muted)
                                .child("ROOT HASH (SHA-256)"),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .font_family("Menlo")
                                .text_xs()
                                .text_color(t.text_primary)
                                .child(head.root_hash.clone()),
                        ),
                )
                .with_animation(
                    ("sth-fade", self.tree_head_gen),
                    Animation::new(Duration::from_millis(220)).with_easing(ease_out_quint()),
                    |el, delta| el.opacity(delta),
                )
                .into_any_element(),
        };

        let range_toolbar = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap_3()
            .px_5()
            .py_2p5()
            .bg(t.subtle_fill)
            .border_b_1()
            .border_color(t.hairline)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1p5()
                    .child(
                        div()
                            .mr_2()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.text_muted)
                            .child("ENTRIES"),
                    )
                    .child(self.range_btn(
                        "0..10",
                        "range-0-10",
                        |this, cx| this.fetch_entries(0, 10, cx),
                        cx,
                    ))
                    .child(self.range_btn(
                        "Latest 10",
                        "range-latest-10",
                        |this, cx| this.fetch_latest_entries(10, cx),
                        cx,
                    ))
                    .child(self.range_btn(
                        "Latest 25",
                        "range-latest-25",
                        |this, cx| this.fetch_latest_entries(25, cx),
                        cx,
                    ))
                    .child(self.range_btn(
                        "Prev 10",
                        "range-prev-10",
                        |this, cx| {
                            let start = this.range_start.saturating_sub(10);
                            this.fetch_entries(start, 10, cx);
                        },
                        cx,
                    ))
                    .child(self.range_btn(
                        "Next 10",
                        "range-next-10",
                        |this, cx| {
                            let start = this.range_start.saturating_add(10);
                            this.fetch_entries(start, 10, cx);
                        },
                        cx,
                    )),
            )
            .child(
                div()
                    .font_family("Menlo")
                    .text_xs()
                    .text_color(t.text_muted)
                    .child(format!(
                        "{}..={}",
                        self.range_start,
                        self.range_start
                            .saturating_add(self.range_count.saturating_sub(1))
                    )),
            );

        div()
            .flex()
            .flex_col()
            .w_full()
            .min_w_0()
            .child(header)
            .child(tree_head_strip)
            .child(range_toolbar)
            .child(self.render_entries_section(cx))
    }

    fn range_btn(
        &self,
        label: &'static str,
        id: &'static str,
        action: impl Fn(&mut Self, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let t = self.theme;
        div()
            .id(id)
            .px_2p5()
            .py(px(3.0))
            .rounded_sm()
            .bg(t.subtle_fill)
            .border_1()
            .border_color(t.hairline)
            .hover(|s| s.bg(t.row_hover).border_color(t.hairline_strong))
            .cursor(CursorStyle::PointingHand)
            .text_xs()
            .text_color(t.text_secondary)
            .child(label)
            .on_click(cx.listener(move |this, _, _, cx| action(this, cx)))
    }

    fn render_entries_section(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        match &self.entries {
            LoadState::Idle => div()
                .p_5()
                .text_xs()
                .text_color(t.text_muted)
                .child("Choose a range above (e.g. 0..10 or Latest 10) to inspect certificates.")
                .into_any_element(),
            LoadState::Loading => div()
                .p_5()
                .text_xs()
                .text_color(t.amber)
                .child("Fetching entries and resolving certificate chains...")
                .into_any_element(),
            LoadState::Error(err) => div()
                .p_5()
                .bg(t.crimson_soft)
                .text_xs()
                .text_color(t.crimson)
                .child(format!("Entries error: {err}"))
                .into_any_element(),
            LoadState::Loaded(batch) => {
                let analytics_strip = div()
                    .flex()
                    .flex_row()
                    .w_full()
                    .min_w_0()
                    .border_b_1()
                    .border_color(t.hairline)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .p_5()
                            .child(segmented_bar_section(
                                t,
                                batch.batch_title.clone(),
                                &batch.kind_segments,
                            )),
                    )
                    .child(div().w(px(1.0)).bg(t.hairline))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .p_5()
                            .child(horizontal_bar_section(
                                t,
                                "TOP ISSUERS IN BATCH",
                                t.emerald,
                                &batch.issuer_rows,
                            )),
                    );

                let mut rows = div().flex().flex_col().w_full().min_w_0();
                for (offset, item) in batch.items.iter().enumerate() {
                    let log_index = batch.start + offset as u64;
                    let expanded = self.expanded_entry == Some(offset);
                    rows = rows.child(self.render_entry_row(offset, log_index, item, expanded, cx));
                }

                div()
                    .flex()
                    .flex_col()
                    .w_full()
                    .min_w_0()
                    .child(analytics_strip)
                    .child(rows)
                    .with_animation(
                        ("entries-fade", self.entries_gen),
                        Animation::new(Duration::from_millis(220)).with_easing(ease_out_quint()),
                        |el, delta| el.opacity(delta),
                    )
                    .into_any_element()
            }
        }
    }

    fn render_entry_row(
        &self,
        offset: usize,
        log_index: u64,
        item: &Result<Entry, SharedString>,
        expanded: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let t = self.theme;
        match item {
            Err(err) => div()
                .px_5()
                .py_2p5()
                .border_b_1()
                .border_color(t.hairline)
                .bg(t.crimson_soft)
                .text_xs()
                .text_color(t.crimson)
                .child(format!("#{log_index} — {err}")),
            Ok(entry) => {
                let is_precert = entry.kind == EntryKind::Precert;
                let leaf = entry.certificates.first();
                let primary_domain = leaf
                    .and_then(|c| c.subject_alt_names.first().cloned())
                    .or_else(|| leaf.map(|c| short_dn(&c.subject)))
                    .unwrap_or_else(|| "(no subject)".to_string());
                let san_count = leaf.map(|c| c.subject_alt_names.len()).unwrap_or(0);

                let chevron = icon(
                    if expanded {
                        ICON_CHEVRON_DOWN
                    } else {
                        ICON_CHEVRON_RIGHT
                    },
                    px(13.0),
                    if expanded {
                        t.text_primary
                    } else {
                        t.text_muted
                    },
                );

                let row_header = div()
                    .id(("entry-row", offset))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .min_w_0()
                    .gap_3()
                    .px_5()
                    .py_2p5()
                    .cursor(CursorStyle::PointingHand)
                    .when(expanded, |s| s.bg(t.row_active))
                    .when(!expanded, |s| s.hover(|h| h.bg(t.row_hover)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.expanded_entry = if this.expanded_entry == Some(offset) {
                            None
                        } else {
                            Some(offset)
                        };
                        this.expand_gen = this.expand_gen.wrapping_add(1);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2p5()
                            .flex_1()
                            .min_w_0()
                            .child(chevron)
                            .child(
                                div()
                                    .w(px(72.0))
                                    .flex_shrink_0()
                                    .font_family("Menlo")
                                    .text_xs()
                                    .text_color(t.text_muted)
                                    .child(format!("#{log_index}")),
                            )
                            .child(
                                div()
                                    .w(px(62.0))
                                    .flex_shrink_0()
                                    .font_family("Menlo")
                                    .text_xs()
                                    .text_color(if is_precert { t.amber } else { t.cyan })
                                    .child(if is_precert { "PRECERT" } else { "X509" }),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.text_primary)
                                    .child(primary_domain),
                            )
                            .when(san_count > 1, |s| {
                                s.child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family("Menlo")
                                        .text_xs()
                                        .text_color(t.text_muted)
                                        .child(format!("+{}", san_count - 1)),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_4()
                            .flex_shrink_0()
                            .font_family("Menlo")
                            .text_xs()
                            .text_color(t.text_muted)
                            .child(format!("{}c", entry.certificates.len()))
                            .child(entry.timestamp.to_string()),
                    );

                let mut wrapper = div()
                    .flex()
                    .flex_col()
                    .w_full()
                    .min_w_0()
                    .border_b_1()
                    .border_color(t.hairline)
                    .child(row_header);

                if expanded {
                    let mut chain = div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .pl(px(40.0))
                        .pr_5()
                        .pb_3p5()
                        .bg(t.subtle_fill)
                        .border_t_1()
                        .border_color(t.hairline);

                    for (ci, cert) in entry.certificates.iter().enumerate() {
                        let role = if ci == 0 {
                            if is_precert {
                                "Precertificate"
                            } else {
                                "Leaf Certificate"
                            }
                        } else {
                            "Issuer Certificate"
                        };

                        let mut sans = div().flex().flex_row().flex_wrap().gap_1p5().mt_1();
                        for san in cert.subject_alt_names.iter().take(12) {
                            sans = sans.child(
                                div()
                                    .px_1p5()
                                    .py(px(1.0))
                                    .rounded_sm()
                                    .bg(t.emerald_soft)
                                    .font_family("Menlo")
                                    .text_xs()
                                    .text_color(t.emerald)
                                    .child(san.clone()),
                            );
                        }
                        if cert.subject_alt_names.len() > 12 {
                            sans = sans.child(
                                div()
                                    .text_xs()
                                    .text_color(t.text_muted)
                                    .child(format!("+{} more", cert.subject_alt_names.len() - 12)),
                            );
                        }

                        chain = chain.child(
                            div()
                                .flex()
                                .flex_col()
                                .min_w_0()
                                .gap_1()
                                .pl_3()
                                .border_l_2()
                                .border_color(if ci == 0 { t.emerald } else { t.hairline_strong })
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap_3()
                                        .min_w_0()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(if ci == 0 {
                                                    t.text_primary
                                                } else {
                                                    t.text_secondary
                                                })
                                                .child(format!("[{ci}] {role}")),
                                        )
                                        .child(
                                            div()
                                                .min_w_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_ellipsis()
                                                .font_family("Menlo")
                                                .text_xs()
                                                .text_color(t.text_muted)
                                                .child(cert.serial.clone()),
                                        ),
                                )
                                .child(detail_line(t, "Issuer", &cert.issuer))
                                .when(!cert.subject.is_empty(), |s| {
                                    s.child(detail_line(t, "Subject", &cert.subject))
                                })
                                .child(detail_line(
                                    t,
                                    "Validity",
                                    &format!("{}  →  {}", cert.not_before, cert.not_after),
                                ))
                                .child(detail_line(t, "Sig Alg", &cert.signature_algorithm))
                                .when(!cert.subject_alt_names.is_empty(), |s| s.child(sans)),
                        );
                    }

                    let animated_chain = chain.with_animation(
                        ("entry-expand", (offset as u64) ^ (self.expand_gen << 16)),
                        Animation::new(Duration::from_millis(200)).with_easing(ease_out_quint()),
                        |el, delta| el.opacity(delta).pt(px(14.0 * delta)),
                    );
                    wrapper = wrapper.child(animated_chain);
                }

                wrapper
            }
        }
    }
}

impl Focusable for SpoorApp {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for SpoorApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let main_content = match &self.catalog {
            LoadState::Idle | LoadState::Loading => div()
                .flex()
                .flex_1()
                .items_center()
                .justify_center()
                .p_8()
                .text_xs()
                .text_color(t.text_secondary)
                .child("Loading Chrome & Apple CT log lists...")
                .into_any_element(),
            LoadState::Error(err) => div()
                .flex()
                .flex_1()
                .items_center()
                .justify_center()
                .p_8()
                .text_xs()
                .text_color(t.crimson)
                .child(format!("Failed to load CT log lists: {err}"))
                .into_any_element(),
            LoadState::Loaded(loaded) => match self.active_tab {
                ActiveTab::Overview => self.render_overview(loaded, cx).into_any_element(),
                ActiveTab::Inspector => self.render_inspector(cx).into_any_element(),
            },
        };

        div()
            .id("spoor-root")
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::handle_key_down))
            .flex()
            .flex_col()
            .size_full()
            .text_color(t.text_primary)
            .child(self.render_titlebar(cx))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .child(self.sidebar.clone())
                    .child(
                        div()
                            .id("main-scroll")
                            .track_scroll(&self.main_scroll)
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .h_full()
                            .bg(t.canvas_bg)
                            .overflow_y_scroll()
                            .child(main_content),
                    ),
            )
    }
}

fn legend_pill(t: Theme, label: &str, color: Hsla) -> Div {
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap_1p5()
        .child(div().w(px(10.0)).h(px(4.0)).rounded_full().bg(color))
        .child(
            div()
                .text_xs()
                .text_color(t.text_muted)
                .child(label.to_string()),
        )
}

fn state_key_item(t: Theme, label: &str, color: Hsla) -> Div {
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap_1()
        .child(div().size(px(5.0)).rounded_full().bg(color))
        .child(
            div()
                .text_xs()
                .text_color(t.text_muted)
                .child(label.to_string()),
        )
}

fn detail_line(t: Theme, key: &str, val: &str) -> Div {
    div()
        .flex()
        .flex_row()
        .min_w_0()
        .gap_2()
        .text_xs()
        .child(
            div()
                .w(px(64.0))
                .flex_shrink_0()
                .text_color(t.text_muted)
                .child(key.to_string()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .font_family("Menlo")
                .text_color(t.text_secondary)
                .child(val.to_string()),
        )
}

fn primary_state(log: &MergedLog) -> Option<&State> {
    log.chrome
        .as_ref()
        .and_then(|s| s.state.as_ref())
        .or_else(|| log.apple.as_ref().and_then(|s| s.state.as_ref()))
}

fn state_dot_color(t: Theme, state: Option<&State>) -> Hsla {
    match state {
        Some(State::Usable { .. }) => t.emerald,
        Some(State::Readonly { .. }) => t.amber,
        Some(State::Qualified { .. }) => t.cyan,
        Some(State::Pending { .. }) => t.violet,
        Some(State::Rejected { .. }) => t.crimson,
        Some(State::Retired { .. }) | None => t.slate,
    }
}

fn short_log_name(url: &str) -> String {
    let trimmed = url.trim_end_matches('/');
    let mut parts = trimmed.rsplit('/');
    let last = parts.next().unwrap_or(trimmed);
    let prev = parts.next();
    match prev {
        Some(p) if !p.contains('.') => format!("{p}/{last}"),
        _ => last.to_string(),
    }
}

fn short_dn(dn: &str) -> String {
    for part in dn.split(", ") {
        if let Some(cn) = part.strip_prefix("CN=") {
            return cn.to_string();
        }
    }
    for part in dn.split(", ") {
        if let Some(o) = part.strip_prefix("O=") {
            return o.to_string();
        }
    }
    dn.to_string()
}

fn format_number(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}
