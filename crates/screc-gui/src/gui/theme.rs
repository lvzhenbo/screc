//! 界面通用视觉组件。
//!
//! 颜色全部取自 gpui-kit 的默认主题（`cx.theme()` 的语义 token，随系统明暗模式切换），
//! 这里不定义任何自定义色板；本模块只负责把 token 组合成页面里反复使用的几个小部件。

use std::time::Duration;

use gpui_kit::component::theme::Theme;
use gpui_kit::component::{ActiveTheme as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

/// 呼吸灯圆点：录制中 / 正在监听的实时指示；`pulsing == false` 时静止。
///
/// 动画通过 gpui 的 `with_animation` 实现，系统开启「减少动态效果」时会自动停在静止帧。
pub fn status_dot(
    id: impl Into<ElementId>,
    color: Hsla,
    diameter: Pixels,
    pulsing: bool,
) -> AnyElement {
    let halo = diameter + px(8.);
    let core = div().size(diameter).rounded_full().bg(color);
    let base = div()
        .flex_none()
        .size(halo)
        .flex()
        .items_center()
        .justify_center()
        .rounded_full()
        .bg(color.opacity(0.16))
        .child(core);
    if !pulsing {
        return base.into_any_element();
    }
    let animation = Animation::new(Duration::from_millis(1600))
        .repeat()
        .with_easing(|t| 0.5 - 0.5 * (t * std::f32::consts::TAU).cos());
    base.with_animation(id, animation, |el, delta| {
        el.opacity(0.45 + 0.55 * delta)
    })
    .into_any_element()
}

/// 软色底状态胶囊：同色系 15% 底 + 同色文字，可带同色圆点。
pub fn pill(label: impl Into<SharedString>, color: Hsla, dot: bool) -> AnyElement {
    h_flex()
        .flex_none()
        .items_center()
        .gap_1p5()
        .h(px(22.))
        .px_2()
        .rounded_full()
        .bg(color.opacity(0.15))
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(color)
        .when(dot, |this| {
            this.child(div().size(px(5.)).rounded_full().bg(color))
        })
        .child(label.into())
        .into_any_element()
}

/// 计数胶囊：小数字徽标（用于小节标题右侧、导航后缀等）。
pub fn count_badge(text: impl Into<SharedString>, color: Hsla, bg: Hsla) -> AnyElement {
    div()
        .flex_none()
        .h(px(20.))
        .min_w(px(20.))
        .px(px(6.))
        .rounded_full()
        .bg(bg)
        .text_color(color)
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .flex()
        .items_center()
        .justify_center()
        .child(text.into())
        .into_any_element()
}

/// 统一的内容卡片容器：细描边 + 大圆角 + 卡片底色（均为主题 token）。
pub fn panel(cx: &App) -> Div {
    let theme = cx.theme();
    v_flex()
        .w_full()
        .min_w_0()
        .rounded(theme.radius_lg)
        .bg(theme.group_box)
        .border_1()
        .border_color(theme.border)
}

/// 带悬停反馈的可点击行（用于最近录制、需要关注等列表项）。
pub fn hover_row(cx: &App, hover_bg: Hsla) -> Div {
    let theme = cx.theme();
    h_flex()
        .w_full()
        .min_w_0()
        .items_center()
        .rounded(theme.radius)
        .hover(move |style| style.bg(hover_bg))
}

/// 模特直播状态对应的语义色
pub fn status_tone(status: &crate::shared_state::ModelStreamStatus, theme: &Theme) -> Hsla {
    use crate::shared_state::ModelStreamStatus as S;
    match status {
        S::Public => theme.success,
        S::Private | S::Restricted => theme.warning,
        S::Error | S::NotExist | S::Blocked => theme.danger,
        _ => theme.muted_foreground,
    }
}

/// 筛选胶囊：选中态用强调底 + 加粗前景，未选中为弱化文字并带悬停底色。
#[allow(clippy::too_many_arguments)]
pub fn filter_pill(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    selected: bool,
    selected_bg: Hsla,
    selected_fg: Hsla,
    idle_fg: Hsla,
    hover_bg: Hsla,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .flex_none()
        .h(px(28.))
        .px(px(12.))
        .flex()
        .items_center()
        .rounded_full()
        .text_xs()
        .font_weight(if selected {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(if selected { selected_fg } else { idle_fg })
        .when(selected, |this| this.bg(selected_bg))
        .when(!selected, |this| {
            this.hover(move |style| style.bg(hover_bg))
        })
        .cursor_pointer()
        .on_click(on_click)
        .child(label.into())
        .into_any_element()
}
