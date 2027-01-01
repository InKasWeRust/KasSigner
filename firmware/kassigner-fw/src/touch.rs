// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//! Where a touch lands, and which touches are a finger. The regions are a
//! screen's, so they are here, not in [`kassigner_hal::input`].
//!
//! # A report is not a finger
//!
//! The Waveshare's controller reports a touch nobody made every few
//! seconds: one `PressDown` at the same point, gone by the next read, which
//! would turn a page or tap a review on its own. Every real touch measured
//! on the three units either updated (`PressDown` becoming `Contact`, or the
//! point moving) or was first seen already in `Contact` or `LiftUp`, having
//! gone down while the loop was busy.
//!
//! So a [`Tracker`] confirms a touch at once only on `Contact` or `LiftUp`,
//! else on the first report that differs, or once it has lasted
//! [`CONFIRM_US`]. Until then it lights and taps nothing, and if it ends
//! unconfirmed it is [`Action::Ignored`]. Which target a confirmed touch
//! landed and lifted on is the screen's to say.
//!
//! # A finger held still can look like a phantom
//!
//! On the provisioned M5 (read out with `ui_probe`) a held finger turns to
//! `Contact` only tens of milliseconds in, and a quick tap is one
//! `PressDown` repeated for 17 ms, then nothing. A phantom is gone by the
//! next read, a fraction of a millisecond, so a report still there after
//! [`CONFIRM_US`] is a finger. But a loop pass on the M5's home grid can
//! outlast 17 ms, catching a quick tap in a single read that no time rule
//! tells from a phantom. Phantoms were never seen on an M5, so its tracker
//! trusts the first report ([`Tracker::trusting_first_report`]); the
//! Waveshare's and the P4's keep the filter.
//!
//! # A panel that cannot be read
//!
//! A failed read is neither a finger nor its absence, and one alone changes
//! nothing: the caller reports it ([`Tracker::failed`]) and the touch goes
//! on. But a finger can slide or lift while the panel does not answer, and
//! a hold would then finish by the time alone, or a lift land on the last
//! point read, a CONFIRM the finger had left. So once the reads have failed
//! for [`RELEASE_US`] with none good between, the touch is over. The time is
//! from the first failed read to the last: what a slow loop leaves between
//! the last and a good one is not known to be a failure, and does not count.
//! A confirmed one is said once to have moved off the panel ([`OFF_PANEL`]),
//! as a finger that slides away, which ends a hold; its lift is never said.
//! Nothing else counts until the panel has read empty as for any lift, so a
//! finger still down when the panel answers again is not a new touch.
//!
//! # A read with nothing in it is not yet a lift
//!
//! A controller can report no finger for a read or two while one is down,
//! which would break a long hold and make the finger's return a second
//! tap. So a touch ends only once the panel has read empty for
//! [`RELEASE_US`]; a finger back before then is the same touch.
//!
//! # Rows where a panel reports touches nobody made
//!
//! A panel can report touches nobody made that last as long as a finger's and
//! are followed like one, most of them on the same few rows. A tracker given
//! those rows ([`Tracker::set_filter`], values from the board's crate) judges a
//! touch that begins there once it is over: it is a tap ([`Action::Tap`]) only
//! if it stayed within [`Filter::still_px`] of where it landed and was reported
//! for [`Filter::shortest_us`] or more. Until then nothing is said of it, nor
//! ever if it is no tap, so it presses nothing and does not put the idle wipe
//! off. It also cannot hold or drag: no button held or dragged may lie there.
//! The reads a seed takes of a finger do not come through here: it still takes
//! those of a touch that is no tap.
//!
//! The flow, which hears of such a tap only once it is over, cannot tell that
//! the screen changed under it. So the tracker is told what is on the
//! panel ([`Tracker::shows`]), and a touch it changed under is no tap.
//!
//! A touch that begins on any other row is followed as if there were no
//! filter, wherever it goes.
//!
//! # A finger down when the unit wipes itself
//!
//! A wipe ends the flow a finger went down on, and the one that starts then has
//! no record of where it landed: its lift would tap whatever is there, Home's
//! scanner. The tracker outlives the wipe, so it is told ([`Tracker::wiped`])
//! and says nothing more of that touch, up to and with its lift.

use core::mem::{discriminant, Discriminant};

use kassigner_hal::input::{Event, Point, State};

use crate::flow;

/// A rectangle a touch can fall inside: what a confirmation target is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zone {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl Zone {
    pub const fn new(x: u16, y: u16, width: u16, height: u16) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Whether a point is inside. A zone whose edge overflows contains
    /// nothing, rather than wrapping to the screen's other side.
    pub const fn contains(&self, x: u16, y: u16) -> bool {
        match (
            self.x.checked_add(self.width),
            self.y.checked_add(self.height),
        ) {
            (Some(right), Some(bottom)) => x >= self.x && x < right && y >= self.y && y < bottom,
            _ => false,
        }
    }
}

/// Where a touch is said to go when the panel can no longer be read: in no
/// [`Zone`], whatever its size.
pub const OFF_PANEL: (u16, u16) = (u16::MAX, u16::MAX);

/// What the tracker says of a touch the panel can no longer read.
const LOST: Action = Action::Moved {
    x: OFF_PANEL.0,
    y: OFF_PANEL.1,
};

/// What a touch amounts to, as a [`Tracker`] follows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// The touch is confirmed a finger, landed here.
    Down { x: u16, y: u16 },
    /// A confirmed finger moved, to here; to [`OFF_PANEL`] once the panel
    /// could not be read, and then nothing more is said of it.
    Moved { x: u16, y: u16 },
    /// A confirmed finger lifted from here, the last point seen.
    Up { x: u16, y: u16 },
    /// A touch ended unconfirmed, reported here.
    Ignored { x: u16, y: u16 },
    /// A touch that began in the [`Filter`]'s rows is over and was a tap: its
    /// press and its lift in one, where it landed.
    Tap { x: u16, y: u16 },
}

impl Action {
    /// What it means to the flow, in order.
    pub fn events(self) -> impl Iterator<Item = flow::Event<'static>> {
        let (first, second) = match self {
            Action::Down { x, y } => (Some(flow::Event::Press { x, y }), None),
            Action::Moved { x, y } => (Some(flow::Event::Drag { x, y }), None),
            Action::Up { x, y } => (Some(flow::Event::Tap { x, y }), None),
            Action::Tap { x, y } => (
                Some(flow::Event::Press { x, y }),
                Some(flow::Event::Tap { x, y }),
            ),
            Action::Ignored { .. } => (None, None),
        };
        first.into_iter().chain(second)
    }
}

/// How long the panel must read empty before a finger counts as lifted, and
/// how long its reads must fail before the touch is over.
pub const RELEASE_US: u64 = 30_000;

/// How long a touch must be reported to count as a finger when nothing in
/// its reports says so: between a phantom's single read and the
/// provisioned M5's 17 ms quick tap.
pub const CONFIRM_US: u64 = 8_000;

/// The rows where a panel reports touches nobody made, and what a touch that
/// begins there must be to count: its board's to say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filter {
    /// The first row and the last, both in.
    pub top: u16,
    pub bottom: u16,
    /// How far a tap may go from where it landed, across and down.
    pub still_px: u16,
    /// How long a tap is reported, from its first report to its last.
    pub shortest_us: u64,
}

/// A touch being followed.
#[derive(Clone, Copy, Debug)]
struct Following {
    first: Point,
    last: Point,
    confirmed: bool,
    /// When it was first reported.
    since: u64,
    /// When the panel started reading empty, while it does.
    empty_since: Option<u64>,
    /// When its reads started failing, while they do.
    failing_since: Option<u64>,
    /// Nothing more of this touch counts: its reads failed too long, it was
    /// judged by a filter and can no longer be a tap, or the unit wiped itself
    /// under it.
    lost: bool,
    /// The filter it is judged by once it is over, if it is: the one set when
    /// it began.
    judged_by: Option<Filter>,
    /// When it was last reported.
    reported: u64,
}

/// Follows the panel read by read and says what the touches amount to.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tracker {
    touch: Option<Following>,
    /// A first report is a finger whatever it says.
    trust_first: bool,
    /// The filter for the touches that begin from now on, if there is one.
    filter: Option<Filter>,
    /// The kind of screen on the panel; `None` while dark.
    shown: Option<Discriminant<flow::State>>,
}

impl Tracker {
    /// A tracker that confirms a touch only on a change, a `Contact` or
    /// `LiftUp` report, or [`CONFIRM_US`] of the same report.
    pub const fn new() -> Self {
        Self {
            touch: None,
            trust_first: false,
            filter: None,
            shown: None,
        }
    }

    /// A tracker that takes every first report as a finger: for the M5,
    /// which never produced a phantom and whose quick tap can be a single
    /// `PressDown` read.
    pub const fn trusting_first_report() -> Self {
        Self {
            trust_first: true,
            ..Self::new()
        }
    }

    /// The filter for the touches that begin from now on, or none. A touch
    /// under way goes on as it began.
    pub fn set_filter(&mut self, filter: Option<Filter>) {
        self.filter = filter;
    }

    /// What is on the panel, before it is read: the screen, by its kind as the
    /// flow has it for a press and its lift, and whether the unit is dark. A
    /// touch being judged is no tap once either changes under it; one all in
    /// the dark is [`in_sight`]'s to drop.
    pub fn shows(&mut self, state: &flow::State, dark: bool) {
        let shown = (!dark).then(|| discriminant(state));
        let changed = core::mem::replace(&mut self.shown, shown) != shown;
        if let Some(t) = self.touch.as_mut() {
            if t.judged_by.is_some() && changed {
                t.lost = true;
            }
        }
    }

    /// The unit has wiped itself, and another flow is up: a touch that began
    /// before, confirmed or not, judged or just lifted, was not for it, and
    /// nothing more of it is said. [`in_sight`] alone would not do: it lets a
    /// touch in at its press, which one being judged or not yet confirmed
    /// says only later. A finger that landed since the last read is not known
    /// here: it reads as the first touch after the wipe.
    pub fn wiped(&mut self) {
        if let Some(t) = self.touch.as_mut() {
            t.lost = true;
        }
    }

    /// The filter a touch that lands at `p` is judged by, if any: the one place
    /// that decides which touches are.
    fn judge(&self, p: Point) -> Option<Filter> {
        self.filter.filter(|f| p.y >= f.top && p.y <= f.bottom)
    }

    /// Whether `state` is a read of a touch being judged, or of one that begins
    /// and will be. How long it lasts counts, so its reads are to be given
    /// [`Tracker::read`] with the time they were made.
    pub fn judges(&self, state: State) -> bool {
        match self.touch {
            Some(t) => t.judged_by.is_some(),
            None => state.first().is_some_and(|p| self.judge(p).is_some()),
        }
    }

    /// One failed read of the panel, at `now_us` on the board's clock. Says
    /// a confirmed finger moved to [`OFF_PANEL`], once, when the reads have
    /// failed for [`RELEASE_US`].
    pub fn failed(&mut self, now_us: u64) -> Option<Action> {
        let t = self.touch.as_mut()?;
        let since = *t.failing_since.get_or_insert(now_us);
        if now_us.saturating_sub(since) < RELEASE_US {
            return None;
        }
        // An empty read from before says nothing of the panel since.
        t.empty_since = None;
        let first = !core::mem::replace(&mut t.lost, true);
        (first && t.confirmed).then_some(LOST)
    }

    /// One successful read of the panel, at `now_us` on the board's clock.
    pub fn read(&mut self, state: State, now_us: u64) -> Option<Action> {
        if let Some(t) = self.touch.as_mut() {
            t.failing_since = None;
        }
        let Some(p) = state.first() else {
            let t = self.touch.as_mut()?;
            let since = *t.empty_since.get_or_insert(now_us);
            if now_us.saturating_sub(since) < RELEASE_US {
                return None;
            }
            let t = self.touch.take()?;
            if t.lost {
                return None;
            }
            if let Some(filter) = t.judged_by {
                let lasted = t.reported.saturating_sub(t.since);
                return (lasted >= filter.shortest_us).then_some(Action::Tap {
                    x: t.first.x,
                    y: t.first.y,
                });
            }
            return Some(if t.confirmed {
                Action::Up {
                    x: t.last.x,
                    y: t.last.y,
                }
            } else {
                Action::Ignored {
                    x: t.first.x,
                    y: t.first.y,
                }
            });
        };
        let Some(t) = self.touch.as_mut() else {
            // A controller reports `Contact` or `LiftUp` only for a finger it
            // has already followed across a scan. One to be judged is a finger
            // only once it is over.
            let judged_by = self.judge(p);
            let confirmed =
                judged_by.is_none() && (self.trust_first || !matches!(p.event, Event::PressDown));
            self.touch = Some(Following {
                first: p,
                last: p,
                confirmed,
                since: now_us,
                empty_since: None,
                failing_since: None,
                lost: false,
                judged_by,
                reported: now_us,
            });
            return confirmed.then_some(Action::Down { x: p.x, y: p.y });
        };
        // Back before the release: the same touch going on.
        t.empty_since = None;
        if t.lost {
            return None;
        }
        t.reported = now_us;
        if let Some(filter) = t.judged_by {
            let moved = p.x.abs_diff(t.first.x).max(p.y.abs_diff(t.first.y));
            t.lost = moved > filter.still_px;
            return None;
        }
        if p == t.last {
            // Unchanged: a finger once it has stayed long enough, whatever
            // the controller calls it.
            if !t.confirmed && now_us.saturating_sub(t.since) >= CONFIRM_US {
                t.confirmed = true;
                return Some(Action::Down {
                    x: t.first.x,
                    y: t.first.y,
                });
            }
            return None;
        }
        let moved = (p.x, p.y) != (t.last.x, t.last.y);
        t.last = p;
        if !t.confirmed {
            t.confirmed = true;
            return Some(Action::Down {
                x: t.first.x,
                y: t.first.y,
            });
        }
        moved.then_some(Action::Moved { x: p.x, y: p.y })
    }
}

/// Whether a touch event is the flow's to have. Not while dark over a
/// screen the panel would not take: a touch nobody can see the answer to
/// is not a tap, a hold or a confirmation. Nor what is left of a touch
/// that began then: once lit again, the first press starts afresh, and a
/// move or a lift before one belongs to the touch that was not seen.
///
/// `dark` says whether the unit is; `blind`, kept by the caller, whether a
/// touch may have begun unseen.
pub fn in_sight(event: &flow::Event<'_>, dark: bool, blind: &mut bool) -> bool {
    if dark {
        *blind = true;
        return false;
    }
    if !*blind {
        return true;
    }
    match event {
        flow::Event::Press { .. } => {
            *blind = false;
            true
        }
        flow::Event::Tap { .. } => {
            *blind = false;
            false
        }
        _ => false,
    }
}

/// Touch read while a camera frame is on its way, for the flow once the
/// frame is let go. Four places hold a press, a move and a lift with one to
/// spare: a move replaces the move before it, and when full, anything else
/// lands over a move. With no move to give way, a lift takes its press away
/// with it, so a quick tap is lost whole: a press left alone would be a hold
/// with no finger there. A touch the panel lost ([`OFF_PANEL`]) is held whole
/// or not at all, the same way, and so is an [`Action::Tap`], being one.
#[derive(Default)]
pub struct Held {
    actions: [Option<Action>; 4],
    n: usize,
}

impl Held {
    /// One more, after those held.
    pub fn push(&mut self, action: Action) {
        let last = self.n.checked_sub(1);
        match (action, last.and_then(|i| self.actions[i])) {
            (Action::Moved { .. }, Some(Action::Moved { .. })) => {
                self.actions[self.n - 1] = Some(action);
            }
            _ if self.n < self.actions.len() => {
                self.actions[self.n] = Some(action);
                self.n += 1;
            }
            // Full: a lift or a press still has to land, over a move. A touch
            // that has ended is held whole or gives way whole, or nothing
            // would ever end its press.
            _ => {
                if let Some(i) = (0..self.n)
                    .rev()
                    .find(|&i| matches!(self.actions[i], Some(Action::Moved { .. })))
                {
                    // A loss comes right after its press, or first, its press
                    // let go already.
                    let from = if self.actions[i] == Some(LOST) {
                        i.saturating_sub(1)
                    } else {
                        i
                    };
                    self.actions.copy_within(i + 1..self.n, from);
                    self.n -= i - from;
                    self.actions[self.n - 1] = Some(action);
                } else if let (LOST | Action::Up { .. }, Some(Action::Down { .. })) =
                    (action, self.actions[self.n - 1])
                {
                    self.n -= 1;
                }
            }
        }
    }

    /// Everything held, in order, and nothing left.
    pub fn take(&mut self) -> impl Iterator<Item = Action> {
        let actions = core::mem::take(&mut self.actions);
        let n = core::mem::take(&mut self.n);
        actions.into_iter().take(n).flatten()
    }
}
