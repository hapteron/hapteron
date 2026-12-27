use std::{
    collections::BTreeMap,
    fmt,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};

use hapteron::{Id, Key, Modules, Refusal, Signer, Statement};

/// A number that only grows. Counting costs one atomic addition.
#[derive(Clone, Default)]
pub struct Counter(Arc<AtomicU64>);

impl Counter {
    /// Count.
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Relaxed);
    }

    /// Remember the largest value.
    pub fn most(&self, n: u64) {
        self.0.fetch_max(n, Relaxed);
    }

    /// The value now.
    pub fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

/// Counters by name, shared between threads. Printed, it is one line for each.
#[derive(Clone, Default)]
pub struct Counters(Arc<Mutex<BTreeMap<String, Counter>>>);

impl Counters {
    /// None yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The counter with this name. It is made when it is asked for the first time.
    pub fn counter(&self, name: &str) -> Counter {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).entry(name.to_owned()).or_default().clone()
    }

    /// Count a refusal under its reason.
    pub fn refused(&self, reason: Refusal) {
        self.counter(&format!("refused: {reason}")).add(1);
    }

    /// All names and values.
    pub fn all(&self) -> Vec<(String, u64)> {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.iter().map(|(name, c)| (name.clone(), c.get())).collect()
    }
}

impl fmt::Display for Counters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.all().iter().try_for_each(|(name, n)| writeln!(f, "{n:>16}  {name}"))
    }
}

/// Counts what something does, and how long it takes: a signature algorithm or a signer.
pub struct Watched<T> {
    inner: T,
    done: Counter,
    failed: Counter,
    nanoseconds: Counter,
}

impl<T> Watched<T> {
    /// The counters are called `NAME`, `NAME, failed` and `NAME, nanoseconds`.
    pub fn new(inner: T, counters: &Counters, name: &str) -> Self {
        Watched {
            inner,
            done: counters.counter(name),
            failed: counters.counter(&format!("{name}, failed")),
            nanoseconds: counters.counter(&format!("{name}, nanoseconds")),
        }
    }

    fn watch<R>(&self, work: impl FnOnce() -> R, fine: impl FnOnce(&R) -> bool) -> R {
        let start = Instant::now();
        let r = work();
        self.nanoseconds.add(start.elapsed().as_nanos() as u64);
        if fine(&r) { &self.done } else { &self.failed }.add(1);
        r
    }
}

impl Key for Watched<Arc<dyn Key>> {
    fn check(&self, params: &[u8], message: &[u8], witness: &[u8]) -> bool {
        self.watch(|| self.inner.check(params, message, witness), |fine| *fine)
    }
}

impl<S: Signer> Signer for Watched<S> {
    fn authority(&self) -> &[u8] {
        self.inner.authority()
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        self.watch(|| self.inner.prove(statement), Result::is_ok)
    }
}

/// The same modules, but the checks of these signature algorithms are counted under the names given.
#[must_use]
pub fn watch_keys(modules: Modules, keys: &[(Id<'_>, &str)], counters: &Counters) -> Modules {
    keys.iter().fold(modules, |m, (id, name)| match m.key(*id).cloned() {
        Ok(k) => m.with_key(*id, Watched::new(k, counters, &format!("{name} checks"))),
        Err(_) => m,
    })
}
