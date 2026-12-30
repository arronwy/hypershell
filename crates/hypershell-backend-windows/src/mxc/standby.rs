//! One in-flight refill per serve runtime. A disconnected sender means
//! preparation failed, including a failed thread spawn or worker panic.
use std::{
    sync::mpsc::{sync_channel, Receiver, SyncSender, TryRecvError},
    time::{Duration, Instant},
};

#[derive(Debug, Default)]
pub(super) enum Slot<T> {
    #[default]
    Empty,
    Pending(Receiver<T>),
    Failed(Instant),
}

impl<T> Slot<T> {
    pub(super) fn checkout(&mut self, refill: impl FnOnce(SyncSender<T>)) -> Option<T> {
        let ready = match self {
            Self::Empty => None,
            Self::Failed(at) if at.elapsed() < Duration::from_secs(1) => return None,
            Self::Failed(_) => None,
            Self::Pending(rx) => match rx.try_recv() {
                Ok(value) => Some(value),
                Err(TryRecvError::Empty) => return None,
                Err(TryRecvError::Disconnected) => {
                    *self = Self::Failed(Instant::now());
                    return None;
                }
            },
        };
        // A zero-capacity channel leaves ownership with the worker until
        // checkout or shutdown, even when the receiver times out.
        let (tx, rx) = sync_channel(0);
        *self = Self::Pending(rx);
        refill(tx);
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_refills_are_not_duplicated_and_failure_delays_retry() {
        let mut slot = Slot::<u8>::default();
        let mut sender = None;
        assert_eq!(slot.checkout(|tx| sender = Some(tx)), None);
        assert_eq!(slot.checkout(|_| panic!("duplicate refill")), None);
        drop(sender);
        assert_eq!(slot.checkout(|_| panic!("failed refill")), None);
        assert_eq!(slot.checkout(|_| panic!("too soon")), None);
        slot = Slot::Failed(Instant::now() - Duration::from_secs(2));
        assert_eq!(slot.checkout(drop), None);
        assert!(matches!(slot, Slot::Pending(_)));
    }

    #[test]
    fn checkout_consumes_ready_value_once_and_starts_next_refill() {
        let (tx, rx) = sync_channel(1);
        tx.send(42).unwrap();
        let mut slot = Slot::Pending(rx);
        assert_eq!(slot.checkout(drop), Some(42));
        assert_eq!(slot.checkout(drop), None);
    }
}
