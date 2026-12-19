use gpui::{Div, FontWeight, Hsla, SharedString, div, prelude::*, px, relative};

use crate::gui::theme::Theme;

pub struct Segment {
    pub label: SharedString,
    pub count: usize,
    pub color: Hsla,
}

pub struct StackedBarRow {
    pub label: SharedString,
    pub primary: usize,
    pub secondary: usize,
    pub total: usize,
    pub operator_index: Option<usize>,
}

/// Clean typographic metric cell (no decorative dot).
pub fn metric_cell(
    theme: Theme,
    label: impl Into<SharedString>,
    value: impl Into<SharedString>,
    detail: impl Into<SharedString>,
) -> Div {
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .gap_1()
        .px_5()
        .py_4()
        .child(
            div()
                .text_xs()
                .text_color(theme.text_muted)
                .truncate()
                .child(label.into()),
        )
        .child(
            div()
                .text_2xl()
                .font_family("Menlo")
                .font_weight(FontWeight::BOLD)
                .text_color(theme.text_primary)
                .truncate()
                .child(value.into()),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme.text_secondary)
                .truncate()
                .child(detail.into()),
        )
}

/// Flat proportional segmented bar with rounded pill ends and inline legend.
pub fn segmented_bar_section(
    theme: Theme,
    title: impl Into<SharedString>,
    segments: &[Segment],
) -> Div {
    let total: usize = segments.iter().map(|s| s.count).sum();

    let bar = if total == 0 {
        div()
            .h(px(8.0))
            .w_full()
            .rounded_full()
            .bg(theme.subtle_fill)
    } else {
        let mut row = div()
            .flex()
            .flex_row()
            .h(px(8.0))
            .w_full()
            .rounded_full()
            .overflow_hidden()
            .bg(theme.subtle_fill);
        for seg in segments {
            if seg.count == 0 {
                continue;
            }
            let frac = (seg.count as f32) / (total as f32);
            row = row.child(div().h_full().w(relative(frac)).bg(seg.color));
        }
        row
    };

    let mut legend = div().flex().flex_row().flex_wrap().gap_x_4().gap_y_1().mt_1();
    for seg in segments {
        let pct = if total > 0 {
            (seg.count as f64 / total as f64) * 100.0
        } else {
            0.0
        };
        legend = legend.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_1p5()
                .child(
                    div()
                        .w(px(10.0))
                        .h(px(4.0))
                        .rounded_full()
                        .bg(seg.color)
                        .flex_shrink_0(),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.text_secondary)
                        .child(seg.label.clone()),
                )
                .child(
                    div()
                        .text_xs()
                        .font_family("Menlo")
                        .text_color(theme.text_primary)
                        .child(format!("{}", seg.count)),
                )
                .child(
                    div()
                        .text_xs()
                        .font_family("Menlo")
                        .text_color(theme.text_muted)
                        .child(format!("{pct:.0}%")),
                ),
        );
    }

    div()
        .flex()
        .flex_col()
        .min_w_0()
        .gap_2()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme.text_secondary)
                .child(title.into()),
        )
        .child(bar)
        .child(legend)
}

/// Horizontal bar chart with pill-rounded ends on every filled bar.
pub fn horizontal_bar_section(
    theme: Theme,
    title: impl Into<SharedString>,
    bar_color: Hsla,
    rows: &[StackedBarRow],
) -> Div {
    let max_total = rows.iter().map(|r| r.total).max().unwrap_or(1).max(1);

    let mut list = div().flex().flex_col().gap_1p5();
    for row in rows {
        let frac = (row.total as f32) / (max_total as f32);
        list = list.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .min_w_0()
                .gap_3()
                .child(
                    div()
                        .w(px(170.0))
                        .flex_shrink_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .text_xs()
                        .text_color(theme.text_secondary)
                        .child(row.label.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h(px(8.0))
                        .rounded_full()
                        .overflow_hidden()
                        .bg(theme.subtle_fill)
                        .child(
                            div()
                                .h_full()
                                .w(relative(frac))
                                .rounded_full()
                                .bg(bar_color),
                        ),
                )
                .child(
                    div()
                        .w(px(36.0))
                        .flex_shrink_0()
                        .text_right()
                        .font_family("Menlo")
                        .text_xs()
                        .text_color(theme.text_primary)
                        .child(row.total.to_string()),
                ),
        );
    }

    div()
        .flex()
        .flex_col()
        .min_w_0()
        .gap_2p5()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme.text_secondary)
                .child(title.into()),
        )
        .child(list)
}
