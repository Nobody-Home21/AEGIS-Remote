//! Shared policy for presentation. A network worker never waits for the
//! renderer, nor can it grow a queue of obsolete desktop images.
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const FRAME_INTERVAL: Duration = Duration::from_millis(135);
pub const FRESH_FOR_INPUT: Duration = Duration::from_millis(1100);

/// Revealing a code is a temporary, local display decision. It never
/// prolongs pairing and is forgotten on focus loss or a claimed invitation.
#[derive(Default)]
pub struct Reveal(Option<Instant>);
impl Reveal {
    pub fn show(&mut self, now: Instant, deadline: Instant) {
        self.0 = Some(deadline.min(now + Duration::from_secs(30)));
    }
    pub fn hide(&mut self) {
        self.0 = None
    }
    pub fn remaining(&mut self, now: Instant, focused: bool) -> Option<u64> {
        if !focused || self.0.is_some_and(|end| now >= end) {
            self.hide()
        }
        self.0.map(|end| {
            end.saturating_duration_since(now)
                .as_millis()
                .div_ceil(1000) as u64
        })
    }
}

pub struct Latest<T>(Arc<Mutex<Option<T>>>);
impl<T> Clone for Latest<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> Latest<T> {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(None)))
    }

    pub fn publish(&self, frame: T) -> Result<(), &'static str> {
        let old = self
            .0
            .lock()
            .map_err(|_| "Screen buffer unavailable")?
            .replace(frame);
        // A multi-megabyte allocation can take time to free. Unlock first.
        drop(old);
        Ok(())
    }

    pub fn take(&self) -> Option<T> {
        self.0.lock().ok()?.take()
    }
}

pub fn fresh_frame(now: Instant, timestamp: Option<Instant>) -> bool {
    timestamp
        .and_then(|then| now.checked_duration_since(then))
        .is_some_and(|age| age <= FRESH_FOR_INPUT)
}

/// Idle view-only sessions reduce polling in two stages. One visible change
/// immediately restores the active interval. Keep all rates within the same
/// 2,400-view session budget and keep pause/transfer traffic independent.
#[derive(Default)]
pub struct Pacing {
    still: u16,
}
impl Pacing {
    pub fn next(
        &mut self,
        same: bool,
        pointer: bool,
        saver: bool,
        paused: bool,
        transfer: bool,
    ) -> Duration {
        self.still = if same && !pointer && !paused {
            self.still.saturating_add(1)
        } else {
            0
        };
        if paused {
            if transfer && !saver {
                return FRAME_INTERVAL;
            }
            return Duration::from_millis(275);
        }
        if saver {
            return Duration::from_millis(350);
        }
        match self.still {
            0..=9 => FRAME_INTERVAL,
            10..=29 => Duration::from_millis(210),
            _ => Duration::from_millis(320),
        }
    }
}

#[derive(Default)]
pub struct Latencies {
    values: std::collections::VecDeque<u32>,
}
impl Latencies {
    pub fn push(&mut self, delta: Duration) {
        if self.values.len() >= 48 {
            self.values.pop_front();
        }
        self.values
            .push_back(delta.as_millis().min(u32::MAX as u128) as u32);
    }
    pub fn samples(&self) -> Vec<u32> {
        self.values.iter().copied().collect()
    }
    pub fn stats(&self) -> Option<(u32, u32)> {
        if self.values.is_empty() {
            return None;
        }
        let mut values = [0u32; 48];
        let n = self.values.len();
        for (v, x) in values.iter_mut().zip(self.values.iter()) {
            *v = *x
        }
        values[..n].sort_unstable();
        Some((values[(n - 1) / 2], values[(95 * n).div_ceil(100) - 1]))
    }
    pub fn draw(&self, ui: &mut eframe::egui::Ui, p: super::Palette) {
        use eframe::egui::*;
        let (r, response) = ui.allocate_exact_size(vec2(96., 18.), Sense::hover());
        let paint = ui.painter();
        paint.line_segment(
            [r.left_bottom(), r.right_bottom()],
            Stroke::new(1., p.border),
        );
        for (i, &ms) in self.values.iter().rev().enumerate() {
            let x = r.right() - 1. - 2. * i as f32;
            let h = ((ms.min(600) as f32 / 600.) * r.height()).max(2.);
            paint.line_segment(
                [pos2(x, r.bottom()), pos2(x, r.bottom() - h)],
                Stroke::new(1.45, if ms > 450 { p.caution } else { p.accent }),
            );
        }
        response.on_hover_text("Request to display time for the last 48 visible updates. The chart tops out at 600 ms.");
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn visible_pairing_code_never_outlasts_focus_or_invitation() {
        let now = Instant::now();
        let mut r = Reveal::default();
        assert_eq!(r.remaining(now, true), None);
        r.show(now, now + Duration::from_secs(120));
        assert_eq!(r.remaining(now, true), Some(30));
        assert_eq!(r.remaining(now + Duration::from_secs(30), true), None);
        r.show(now, now + Duration::from_secs(4));
        assert_eq!(r.remaining(now, true), Some(4));
        assert_eq!(r.remaining(now + Duration::from_secs(4), true), None);
        r.show(now, now + Duration::from_secs(90));
        assert_eq!(r.remaining(now, false), None);
        assert_eq!(r.remaining(now, true), None);
        r.show(now, now + Duration::from_secs(30));
        r.hide();
        assert_eq!(r.remaining(now, true), None);
    }
    #[test]
    fn idle_view_pacing_recovers_across_the_original_five_minute_interval() {
        let mut a = Pacing::default();
        let mut t = Duration::ZERO;
        let mut requests = 0;
        while t < Duration::from_secs(300) {
            t += a.next(true, false, false, false, false);
            requests += 1;
        }
        assert!((935..970).contains(&requests));
        assert_eq!(a.next(false, false, false, false, false), FRAME_INTERVAL);
        for _ in 0..40 {
            assert_eq!(a.next(true, true, false, false, false), FRAME_INTERVAL);
        }
        assert_eq!(a.next(false, false, false, true, true), FRAME_INTERVAL);
        assert_eq!(a.next(false, false, false, true, false).as_millis(), 275);
        assert_eq!(a.next(false, false, true, false, false).as_millis(), 350);
        assert!(
            Duration::from_secs(300)
                .as_millis()
                .div_ceil(FRAME_INTERVAL.as_millis())
                < 2400
        );
    }
    #[test]
    fn timing_summary_is_bounded_and_handles_outliers() {
        let mut s = Latencies::default();
        assert_eq!(s.stats(), None);
        s.push(Duration::MAX);
        assert_eq!(s.stats(), Some((u32::MAX, u32::MAX)));
        for n in 1..=48 {
            s.push(Duration::from_millis(n));
        }
        assert_eq!(s.stats(), Some((24, 46)));
    }
    #[test]
    fn slow_consumer_gets_only_the_last_frame() {
        let slot = Latest::new();
        let producer = slot.clone();
        std::thread::spawn(move || {
            for i in 0..10_000 {
                producer.publish(i).unwrap();
            }
        })
        .join()
        .unwrap();
        assert_eq!(slot.take(), Some(9999));
        assert!(slot.take().is_none());
        slot.publish(10_000).unwrap();
        assert_eq!(slot.take(), Some(10_000));
    }

    #[test]
    fn stale_and_future_frames_cannot_send_input() {
        let now = Instant::now();
        assert!(fresh_frame(now, Some(now)));
        assert!(!fresh_frame(now, None));
        assert!(!fresh_frame(now, Some(now + Duration::from_secs(1))));
        assert!(!fresh_frame(
            now + FRESH_FOR_INPUT + FRAME_INTERVAL,
            Some(now)
        ));
    }
}
