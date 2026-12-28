//! Empty states for Home and Routines.

use rune::{Align, El, Icon, col, icon, text};
use super::surface;

use crate::view::Kit;
use crate::state::{SessionState, Msg, State, dispatch};
use crate::view::controls::pill_action_button;

pub(super) fn medallion(k: &Kit, glyph: &'static Icon) -> El {
    surface::style_card(col(), k.dark, surface::R_INNER)
        .size(44.0, 44.0).mb(8.0).center().a11y_hidden()
        .child(icon(glyph, 22.0).color(k.c.icon_muted))
}

/// Home's body when the hub has reported no devices.
pub(super) fn no_devices(s: &State, k: &Kit, dark: bool) -> El {
    let (title, detail, action) = match s.connection() {
        SessionState::Connecting(_) => (
            "Connecting to your hub",
            "Devices appear here once it answers.",
            false,
        ),
        SessionState::Offline { .. } => (
            "Can't load devices",
            "They show here once the hub can be reached again.",
            false,
        ),
        _ => (
            "No devices yet",
            "Integrations bring in your lights, locks and sensors.",
            true,
        ),
    };

    let mut block = col()
        .key("home-empty")
        .w_full()
        .grow(1.0)
        .py(44.0)
        .center()
        .gap(6.0)
        .child(medallion(k, &surface::ICON_HOME))
        .child(
            text(title)
                .key("home-empty-title")
                .font(super::ty_page_title())
                .color(k.c.text_base),
        )
        .child(
            text(detail)
                .key("home-empty-detail")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .align(Align::Center)
                .w_full()
                .wrap(),
        );
    if action {
        block = block.child(col().pt(12.0).child(pill_action_button(
            k,
            dark,
            "home-empty-integrations".to_owned(),
            "Add an integration",
            Some(&rune_theme_opencode::icons::PLUS),
            false,
            false,
            |s: &mut State, tx| {
                dispatch(s, Msg::Manage(crate::manage::ManageMsg::OpenPicker), tx);
            },
        )));
    }
    block
}

pub(super) fn no_routines(k: &Kit) -> El {
    col()
        .key("routines-empty")
        .w_full()
        .py(56.0)
        .center()
        .gap(6.0)
        .child(medallion(k, &surface::ICON_BOLT))
        .child(
            text("No routines yet")
                .font(super::ty_page_title())
                .color(k.c.text_base),
        )
        .child(
            text("Add a routine and your home will take care of the rest.")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted).w_full().wrap().align(Align::Center),
        )
}
