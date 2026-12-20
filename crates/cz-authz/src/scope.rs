//! Windows, scope containment and coverage (Lean `Credenza.Authz.Scope`).

use crate::cond::{cond_within, filter_within, is_prefix};
use cz_model::{Scope, Time, Window};

/// `inWindow`: `t` lies in `[start, stop)`.
// @tg: implements:: [[openspec:authorization-model#Grant validity is judged at node time]]
pub fn in_window(w: &Window, t: Time) -> bool {
    w.start <= t
        && match w.stop {
            None => true,
            Some(s) => t < s,
        }
}

/// `Window.inside`.
pub fn window_inside(a: &Window, b: &Window) -> bool {
    b.start <= a.start
        && match (a.stop, b.stop) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(x), Some(y)) => x <= y,
        }
}

/// `Scope.withinB`: child scope `a` is within parent scope `b`.
// @tg: implements:: [[openspec:authorization-model#Grant chains attenuate]]
pub fn within(a: &Scope, b: &Scope) -> bool {
    a.protocol == b.protocol
        && is_prefix(&b.path, &a.path)
        && a.actions.iter().all(|x| b.actions.contains(x))
        && window_inside(&a.window, &b.window)
        && a.depth < b.depth
        && (!a.history || b.history)
        && cond_within(&a.condition, &b.condition)
        && filter_within(&a.filter, &b.filter)
}

/// `coversB`.
pub fn covers(sc: &Scope, protocol: &str, path: &[alloc::string::String]) -> bool {
    sc.protocol == protocol && is_prefix(&sc.path, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_open_window() {
        let w = Window {
            start: 20,
            stop: Some(30),
        };
        assert!(!in_window(&w, 30));
        assert!(in_window(&w, 29));
        assert!(!in_window(&w, 19));
    }
}
