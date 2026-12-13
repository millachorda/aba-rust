//! Keeps the window inside the screen's work area (Go: fitWorkArea): on a
//! small or scaled screen it shrinks to fit, then it's centred.

use tao::dpi::{PhysicalPosition, PhysicalSize};
use tao::window::Window;

pub fn fit_work_area(w: &Window) {
    let Some(m) = w.current_monitor().or_else(|| w.primary_monitor()) else {
        return;
    };
    let (area, origin) = (m.size(), m.position());
    let size = w.outer_size();
    let fit = PhysicalSize::new(size.width.min(area.width), size.height.min(area.height));
    if fit != size {
        w.set_inner_size(fit);
    }
    let x = origin.x + (area.width as i32 - fit.width as i32) / 2;
    let y = origin.y + (area.height as i32 - fit.height as i32) / 2;
    w.set_outer_position(PhysicalPosition::new(x.max(origin.x), y.max(origin.y)));
}
