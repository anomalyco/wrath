//! Geometry and touch arbitration for scales with a thumb at either end.
use super::{Kit, surface};
use rune::{Color, Drag, El, Haptic, ImpactStrength, Phase, Tx, el, row, text};

const PAD: f32 = 3.0;

#[derive(Clone, Copy)]
pub(super) struct Scale {
    half: f32,
    narrow: bool,
}

impl Scale {
    pub fn new(k: &Kit) -> Self {
        Self { half: if k.narrow { 8.0 } else { 7.0 }, narrow: k.narrow }
    }

    fn edge(self) -> f32 {
        self.half + PAD + surface::INSET
    }

    pub fn position(self, x: f32, width: f32) -> f32 {
        ((x - self.edge()) / (width - 2.0 * self.edge()).max(1.0)).clamp(0.0, 1.0)
    }

    pub fn track(self, k: &Kit) -> El {
        let track = el().w_full().h(k.hit_h()).child(surface::style_slider_track(
            k.face(k.ctrl_h()),
            surface::R_TRACK,
            k.dark,
        ));
        if self.narrow { track.touch_drag_axis(true).drag_threshold(8.0) } else { track }
    }

    /// A fractional position in this rail is the center of a thumb, even at the end stops.
    pub fn rail(self) -> El {
        let edge = self.edge();
        el().pin(Some(edge), Some(0.0), Some(edge), Some(0.0))
    }

    pub fn band(self, k: &Kit, start: f32, end: f32, fill: El) -> El {
        let pad = (k.hit_h() - k.ctrl_h()) / 2.0 + surface::INSET;
        let wrap = -(self.half + PAD);
        el().h_full().left_frac(start).right_frac(1.0 - end).child(fill.pin(
            Some(wrap),
            Some(pad),
            Some(wrap),
            Some(pad),
        ))
    }

    pub fn thumb(self, k: &Kit, pos: f32, grip: Option<Color>, target: El) -> El {
        let w = k.target_size(2.0 * self.half);
        let cap = el()
            .size(2.0 * self.half, k.ctrl_h() - (surface::INSET + PAD) * 2.0)
            .center()
            .children(grip.map(|color| el().size(2.0, if self.narrow { 9.0 } else { 7.0 }).radius(1.0).fill(color)));
        el().left_frac(pos).h_full().w(0.0).child(
            target.absolute(-w / 2.0, 0.0).size(w, k.hit_h()).center().child(surface::style_slider_thumb(
                cap,
                surface::R_SEGMENT - PAD,
                k.dark,
            )),
        )
    }

    /// Once claimed, a drag may return to its origin without losing the release.
    pub fn claimed(self, d: &mut Drag, tx: &mut Tx) -> bool {
        if d.phase == Phase::Down {
            d.data_xy[1] = 0.0;
            return false;
        }
        if d.data_xy[1] == 0.0 {
            let threshold = if self.narrow { 8.0 } else { 1.0 };
            if d.dx.abs() < threshold || (self.narrow && d.dx.abs() <= d.dy.abs()) {
                return false;
            }
            d.data_xy[1] = 1.0;
            tx.haptic(Haptic::Impact(ImpactStrength::Light));
        }
        true
    }
}

pub(super) fn ticks(k: &Kit, labels: impl IntoIterator<Item = String>) -> El {
    row().w_full().h(15.0).justify_between().a11y_hidden().children(
        labels
            .into_iter()
            .map(|label| text(label).font(k.ty.small.lh(15.0).features("'tnum' 1")).color(k.c.text_muted)),
    )
}
