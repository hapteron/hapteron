use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use hapteron::{Domain, Memory, Modules, Nothing, World};

/// The time in seconds, from the clock of the system.
pub fn clock() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Everything that a [`World`] is made of, to be shared between threads.
#[derive(Clone)]
pub struct Place {
    /// The algorithms.
    pub modules: Arc<Modules>,
    /// Where statements count.
    pub domain: Domain,
    /// What was recorded and revoked.
    pub memory: Arc<dyn Memory + Send + Sync>,
    /// Where the time comes from.
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl Place {
    /// With the clock of the system and without a memory.
    pub fn new(modules: Modules, domain: Domain) -> Self {
        Place { modules: Arc::new(modules), domain, memory: Arc::new(Nothing), clock: Arc::new(clock) }
    }

    /// The same with a memory, usually a [`Store`](crate::Store).
    #[must_use]
    pub fn with_memory(self, memory: Arc<dyn Memory + Send + Sync>) -> Self {
        Place { memory, ..self }
    }

    /// The same with another source of time.
    #[must_use]
    pub fn with_clock(self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Place { clock: Arc::new(clock), ..self }
    }

    /// The world at this moment.
    pub fn world(&self) -> World<'_> {
        World { modules: &self.modules, domain: &self.domain, now: (self.clock)(), memory: &*self.memory }
    }
}
