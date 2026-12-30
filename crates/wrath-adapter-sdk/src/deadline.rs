//! How long a Request has left, counted from when it was made rather than from dispatch.

use std::future::Future;
use std::task::Poll;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::time::Instant;
use wrath_core::{monotonic_utc_now, Delivery, Event, EventKind};

/// The budget left at `now`, or `None` when `request` has expired or is not a Request.
///
/// A timestamp ahead of `now` (a skewed clock) counts as no age at all, so skew can never
/// grant more than the deadline the Request carries.
fn budget_at(request: &Event, now: DateTime<Utc>) -> Option<Duration> {
    let EventKind::Request { deadline_ms, .. } = request.kind else {
        return None;
    };
    let age = now
        .signed_duration_since(request.timestamp)
        .to_std()
        .unwrap_or(Duration::ZERO);
    let left = Duration::from_millis(deadline_ms).saturating_sub(age);
    (!left.is_zero()).then_some(left)
}

/// Computes remaining wall-clock budget for a `Request`, or `None` if already expired.
#[cfg(feature = "interpreter")]
pub(crate) fn remaining_request_budget(request: &Event) -> Option<Duration> {
    budget_at(request, monotonic_utc_now())
}

/// A deadline never lies further ahead than this, like tokio's own sleeps, so a huge
/// `deadline_ms` cannot overflow.
const HORIZON: Duration = Duration::from_secs(86_400 * 365 * 30);

/// The moment work on a Request stops, pinned to the monotonic clock before that work starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Deadline(Instant);

impl Deadline {
    /// The deadline `budget` after `now`.
    pub(crate) fn after(now: Instant, budget: Duration) -> Self {
        Self(now + budget.min(HORIZON))
    }

    /// The deadline of `request`, or `None` when it has already expired.
    #[cfg(feature = "interpreter")]
    pub(crate) fn of(request: &Event) -> Option<Self> {
        let now = Instant::now();
        remaining_request_budget(request).map(|left| Self::after(now, left))
    }

    /// Time left at `now`; zero once expired.
    #[cfg(feature = "interpreter")]
    pub(crate) fn remaining(self, now: Instant) -> Duration {
        self.0.saturating_duration_since(now)
    }

    /// Resolves once this deadline has passed.
    #[cfg(feature = "interpreter")]
    pub(crate) fn passed(self) -> tokio::time::Sleep {
        tokio::time::sleep_until(self.0)
    }

    /// Runs `work` until this deadline, returning `None` when the deadline came first.
    ///
    /// Expiry is checked before every poll of `work`, and against the clock itself in case
    /// the timer has yet to fire. Work that became ready together with its expiry is never
    /// resumed, and time spent inside one poll is still charged.
    pub(crate) async fn run<F: Future>(self, work: F) -> Option<F::Output> {
        let mut work = std::pin::pin!(work);
        let mut timer = std::pin::pin!(tokio::time::sleep_until(self.0));
        std::future::poll_fn(|cx| {
            if timer.as_mut().poll(cx).is_ready() || Instant::now() >= self.0 {
                Poll::Ready(None)
            } else {
                work.as_mut().poll(cx).map(Some)
            }
        })
        .await
    }
}

/// How long a dispatched Request may still run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Budget {
    /// A zero deadline: run until done or shut down.
    Unbounded,
    Left(Duration),
    Expired,
}

/// A received Request waiting for dispatch, with the budget it arrived with pinned to the
/// monotonic clock.
pub(crate) struct QueuedRequest {
    pub(crate) delivery: Delivery,
    arrived: Instant,
    budget: Budget,
}

impl QueuedRequest {
    pub(crate) fn new(delivery: Delivery) -> Self {
        Self::arrived_at(delivery, Instant::now(), monotonic_utc_now())
    }

    fn arrived_at(delivery: Delivery, arrived: Instant, wall: DateTime<Utc>) -> Self {
        let budget = match delivery.event.kind {
            EventKind::Request { deadline_ms, .. } if deadline_ms > 0 => {
                budget_at(&delivery.event, wall).map_or(Budget::Expired, Budget::Left)
            }
            _ => Budget::Unbounded,
        };
        Self {
            delivery,
            arrived,
            budget,
        }
    }

    fn budget_at_dispatch(&self, now: Instant, wall: DateTime<Utc>) -> Budget {
        let Budget::Left(budget) = self.budget else {
            return self.budget;
        };
        // The shorter of both clocks: the monotonic one keeps charging time spent queued when
        // the wall clock stands still, and the wall clock charges time the machine slept.
        let waited = now.saturating_duration_since(self.arrived);
        let left = budget
            .saturating_sub(waited)
            .min(budget_at(&self.delivery.event, wall).unwrap_or(Duration::ZERO));
        if left.is_zero() {
            Budget::Expired
        } else {
            Budget::Left(left)
        }
    }

    /// The Request to dispatch and the deadline it must finish by (`None`: no limit). An
    /// expired Request is acknowledged and dropped, so it has no effect.
    pub(crate) fn into_live(self) -> Option<(Delivery, Option<Deadline>)> {
        let now = Instant::now();
        let limit = match self.budget_at_dispatch(now, monotonic_utc_now()) {
            Budget::Unbounded => None,
            Budget::Left(left) => Some(Deadline::after(now, left)),
            Budget::Expired => {
                tracing::warn!(
                    path = %self.delivery.event.path,
                    "A request ran out of time before it could start, so it was skipped"
                );
                if let Some(ack) = self.delivery.ack {
                    ack.ack();
                }
                return None;
            }
        };
        Some((self.delivery, limit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_core::{Origin, Path, PrincipalId, ThingId};

    fn request(deadline_ms: u64) -> Event {
        Event::request(
            ThingId::mint(),
            Path::new("/home/lamp").unwrap(),
            crate::schemas::switch(),
            serde_json::json!({ "on": true }),
            deadline_ms,
            PrincipalId::root(),
            Origin::Human,
        )
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn after(at: DateTime<Utc>, n: i64) -> DateTime<Utc> {
        at + chrono::Duration::milliseconds(n)
    }

    fn queue(event: Event, arrived: Instant, wall: DateTime<Utc>) -> QueuedRequest {
        QueuedRequest::arrived_at(Delivery { event, ack: None }, arrived, wall)
    }

    #[test]
    fn the_budget_is_what_is_left_since_the_request_was_made() {
        let event = request(1_000);
        let made = event.timestamp;
        assert_eq!(budget_at(&event, made), Some(ms(1_000)));
        assert_eq!(budget_at(&event, after(made, 400)), Some(ms(600)));
        assert_eq!(budget_at(&event, after(made, 1_000)), None);
        assert_eq!(budget_at(&event, after(made, 5_000)), None);
    }

    #[test]
    fn a_timestamp_from_the_future_never_extends_the_budget() {
        let event = request(1_000);
        assert_eq!(
            budget_at(&event, after(event.timestamp, -60_000)),
            Some(ms(1_000))
        );
        let huge = request(u64::MAX);
        assert_eq!(budget_at(&huge, huge.timestamp), Some(ms(u64::MAX)));
    }

    #[test]
    fn time_spent_queued_is_charged_on_either_clock() {
        let event = request(1_000);
        let made = event.timestamp;
        let t0 = Instant::now();
        let queued = queue(event, t0, after(made, 300));

        // The wall clock stood still while queued: the monotonic clock still counts.
        assert_eq!(
            queued.budget_at_dispatch(t0 + ms(500), after(made, 300)),
            Budget::Left(ms(200))
        );
        assert_eq!(
            queued.budget_at_dispatch(t0 + ms(700), made),
            Budget::Expired
        );
        // The monotonic clock stood still: the wall clock still counts.
        assert_eq!(
            queued.budget_at_dispatch(t0, after(made, 900)),
            Budget::Left(ms(100))
        );
        assert_eq!(
            queued.budget_at_dispatch(t0, after(made, 1_000)),
            Budget::Expired
        );
    }

    #[test]
    fn a_skewed_request_still_expires_while_queued() {
        let event = request(1_000);
        let behind = after(event.timestamp, -60_000);
        let t0 = Instant::now();
        let queued = queue(event, t0, behind);
        assert_eq!(
            queued.budget_at_dispatch(t0, behind),
            Budget::Left(ms(1_000))
        );
        assert_eq!(
            queued.budget_at_dispatch(t0 + ms(1_000), behind),
            Budget::Expired
        );
    }

    #[test]
    fn expired_arrivals_stay_expired_and_a_zero_deadline_stays_unbounded() {
        let t0 = Instant::now();
        let event = request(1_000);
        let made = event.timestamp;
        let queued = queue(event, t0, after(made, 2_000));
        assert_eq!(queued.budget_at_dispatch(t0, made), Budget::Expired);

        let event = request(0);
        let made = event.timestamp;
        let queued = queue(event, t0, made);
        assert_eq!(
            queued.budget_at_dispatch(t0 + ms(9_000), after(made, 9_000)),
            Budget::Unbounded
        );
    }
}
