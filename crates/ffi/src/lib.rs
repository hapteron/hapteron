//! `hapteron` for C. `bindings/c/hapteron.h` describes every function.

#![allow(clippy::missing_safety_doc)]

use std::{
    cell::Cell,
    collections::VecDeque,
    ffi::{CStr, c_char, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

use hapteron::*;
use hapteron_engine::{Place, SignLater, Store, Ticket, clock};

const FAILED: i32 = 1000;
const FILE: i32 = 1001;
const ARGUMENT: i32 = 1002;

/// Bytes for the caller.
#[repr(C)]
pub struct HptBytes {
    data: *mut u8,
    length: usize,
}

/// Bytes of the caller.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HptView {
    data: *const u8,
    length: usize,
}

impl HptView {
    unsafe fn get<'a>(self) -> &'a [u8] {
        if self.data.is_null() || self.length == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(self.data, self.length) }
        }
    }

    unsafe fn some<'a>(self) -> Option<&'a [u8]> {
        Some(unsafe { self.get() }).filter(|b| !b.is_empty())
    }
}

unsafe fn list<'a, T>(p: *const T, n: usize) -> &'a [T] {
    if n == 0 { &[] } else { unsafe { slice::from_raw_parts(p, n) } }
}

unsafe fn views<'a>(p: *const HptView, n: usize) -> Vec<&'a [u8]> {
    unsafe { list(p, n) }.iter().map(|v| unsafe { v.get() }).collect()
}

enum Failure {
    Refused(Refusal),
    File,
    Argument,
}

impl From<Refusal> for Failure {
    fn from(r: Refusal) -> Self {
        Failure::Refused(r)
    }
}

type Outcome = Result<(), Failure>;

/// Nothing unwinds into C.
fn guard(f: impl FnOnce() -> Outcome) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(Failure::Refused(r))) => i32::from(r.code()),
        Ok(Err(Failure::File)) => FILE,
        Ok(Err(Failure::Argument)) => ARGUMENT,
        Err(_) => FAILED,
    }
}

unsafe fn give(out: *mut HptBytes, b: Vec<u8>) -> Outcome {
    let out = unsafe { out.as_mut() }.ok_or(Failure::Argument)?;
    let b = b.into_boxed_slice();
    out.length = b.len();
    out.data = if b.is_empty() { ptr::null_mut() } else { Box::into_raw(b).cast() };
    Ok(())
}

/// For a result that the caller may not want.
unsafe fn offer(out: *mut HptBytes, b: &[u8]) {
    if !out.is_null() {
        let _ = unsafe { give(out, b.to_vec()) };
    }
}

unsafe fn give_all(out: *mut HptBytes, all: Vec<Vec<u8>>) -> Outcome {
    all.into_iter().enumerate().try_for_each(|(i, b)| unsafe { give(out.add(i), b) })
}

unsafe fn hand<T>(out: *mut *mut T, value: T) -> Outcome {
    let out = unsafe { out.as_mut() }.ok_or(Failure::Argument)?;
    *out = Box::into_raw(Box::new(value));
    Ok(())
}

unsafe fn at<'a, T>(p: *const T) -> Result<&'a T, Failure> {
    unsafe { p.as_ref() }.ok_or(Failure::Argument)
}

unsafe fn at_mut<'a, T>(p: *mut T) -> Result<&'a mut T, Failure> {
    unsafe { p.as_mut() }.ok_or(Failure::Argument)
}

/// Take a handle over.
unsafe fn own<T>(p: *mut T) -> Option<T> {
    (!p.is_null()).then(|| *unsafe { Box::from_raw(p) })
}

unsafe fn text<'a>(p: *const c_char) -> Result<&'a str, Failure> {
    if p.is_null() {
        return Err(Failure::Argument);
    }
    unsafe { CStr::from_ptr(p) }.to_str().map_err(|_| Failure::Argument)
}

fn kind(n: u8) -> Result<Kind, Failure> {
    Kind::new(n).ok_or(Failure::Argument)
}

/// A time before 1970 would become one that never comes.
fn time(t: u64) -> Result<u64, Failure> {
    if t > i64::MAX as u64 { Err(Failure::Argument) } else { Ok(t) }
}

unsafe fn put<T>(out: *mut T, value: T) {
    if let Some(out) = unsafe { out.as_mut() } {
        *out = value;
    }
}

/// Several byte strings in one, each with its length in front.
fn joined(all: &[Vec<u8>]) -> Vec<u8> {
    all.iter().flat_map(|b| [&(b.len() as u32).to_be_bytes()[1..], b].concat()).collect()
}

#[cfg(feature = "awslc")]
fn modules() -> Modules {
    hapteron_rustcrypto::modules().merge(hapteron_awslc::modules())
}

#[cfg(not(feature = "awslc"))]
fn modules() -> Modules {
    hapteron_rustcrypto::modules()
}

fn native(algorithm: i32, private: &[u8]) -> Option<Native> {
    #[cfg(feature = "awslc")]
    if let Some(n) = hapteron_awslc::signer(algorithm, private) {
        return Some(n);
    }
    hapteron_rustcrypto::signer(algorithm, private)
}

#[unsafe(no_mangle)]
pub extern "C" fn hpt_version() -> u32 {
    2
}

/// Room for arguments, for callers that cannot allocate in the memory of this library: JavaScript with WebAssembly. It is
/// released with `hpt_release`. Null: there is not so much memory.
#[cfg(target_family = "wasm")]
#[unsafe(no_mangle)]
pub extern "C" fn hpt_allocate(length: usize) -> *mut u8 {
    let mut room = Vec::new();
    if room.try_reserve_exact(length).is_err() {
        return ptr::null_mut();
    }
    room.resize(length, 0);
    Box::into_raw(room.into_boxed_slice()).cast()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_release(b: HptBytes) {
    if !b.data.is_null() {
        drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(b.data, b.length)) });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn hpt_reason(code: i32) -> *const c_char {
    macro_rules! texts {
        ($($name:ident $text:literal)*) => {
            match u16::try_from(code).ok().and_then(Refusal::new) {
                $(Some(Refusal::$name) => concat!($text, "\0"),)*
                _ => match code {
                    0 => "fine\0",
                    FILE => "a file or a socket cannot be used\0",
                    ARGUMENT => "an argument is missing or wrong\0",
                    FAILED => "this should not have happened\0",
                    _ => "unknown\0",
                },
            }
        };
    }
    let text: &'static str = texts! {
        Malformed "malformed bytes"
        TooLong "a part is too long"
        TooDeep "nested too deeply"
        UnknownModule "unknown algorithm"
        WrongForm "an authority that anybody or nobody could satisfy"
        BadKey "not a key for this algorithm"
        BadSignature "invalid signature"
        NotAllowed "outside a restriction"
        TooFew "too few members took part"
        NotInList "not in the list"
        UnknownAuthority "unknown authority"
        NotDirect "the authority itself has to do this"
        NotNow "too early or too late"
        Revoked "revoked"
        NotRecorded "not recorded"
        OtherAuthor "opened by somebody else"
        OtherReader "meant for another reader"
        OtherInvitation "answers another invitation"
        OldEpoch "the author has ended all grants and streams of this epoch"
        OtherStream "belongs to another stream"
        NoKey "no key for the tags"
        Anonymous "the reader did not say who it is"
        WindowTooLarge "the window is larger than allowed"
        NotThisKind "not possible with this kind of stream"
        NewEpoch "the author has ended an epoch, and nobody told this place"
        BadTag "invalid tag"
        OutOfOrder "out of order"
        Repeated "already read"
        Ended "the stream has ended"
        OtherHistory "the checkpoint does not match what was read"
        NoCheckpoint "no checkpoint covers this message"
        CheckpointDue "too many messages are waiting for a checkpoint"
        NothingNew "nothing to sign"
        TooLate "too late to tell whether it was read"
        NotSigned "the signer did not sign"
        NoSpace "the buffer is too small"
        Busy "too much is waiting already"
        Gone "whoever should have answered is gone"
        OtherPlace "the signer works for another place"
        OtherKey "not the key that was expected"
    };
    text.as_ptr().cast()
}

/// See `hpt_header`.
#[repr(C)]
#[derive(Default)]
pub struct HptHeader {
    length: u32,
    kind: u16,
    last: u8,
    stream: [u8; 8],
    position: u64,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_frame(bytes: HptView, out: *mut HptHeader) -> i32 {
    guard(|| {
        let (b, out) = unsafe { (bytes.get(), at_mut(out)?) };
        *out = Header::read(b)?.map_or(HptHeader::default(), |h| {
            let of_stream = matches!(h.kind, Type::Data | Type::Checkpoint);
            HptHeader {
                length: h.length,
                kind: h.kind as u16,
                last: u8::from(of_stream && h.last()),
                stream: Header::stream(b).filter(|_| of_stream).unwrap_or_default(),
                position: Header::position(b).filter(|_| of_stream).unwrap_or_default(),
            }
        });
        Ok(())
    })
}

// ---- Where statements count ----

pub struct HptPlace {
    place: Place,
    hash: i32,
    store: Arc<Store>,
    now: Arc<AtomicU64>,
}

impl HptPlace {
    fn change(&self, change: &Change) -> Outcome {
        self.store.apply(change).map_err(|_| Failure::File)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_place_new(
    domain: HptView,
    hash: i32,
    store: *const c_char,
    out: *mut *mut HptPlace,
) -> i32 {
    guard(|| {
        let modules = modules();
        let domain = modules.domain(Id::Number(hash), unsafe { domain.get() })?;
        let store = if store.is_null() {
            Store::new(domain.clone())
        } else {
            Store::open(domain.clone(), unsafe { text(store) }?).map_err(|_| Failure::File)?
        };
        let (store, now) = (Arc::new(store), Arc::new(AtomicU64::new(0)));
        let set = now.clone();
        let time = move || match set.load(Relaxed) {
            0 => clock(),
            t => t,
        };
        let place = Place::new(modules, domain).with_memory(store.clone()).with_clock(time);
        unsafe { hand(out, HptPlace { place, hash, store, now }) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_place_free(p: *mut HptPlace) {
    drop(unsafe { own(p) });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_place_time(p: *const HptPlace) -> u64 {
    unsafe { p.as_ref() }.map_or(0, |p| p.place.world().now)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_place_set_time(p: *mut HptPlace, now: u64) -> i32 {
    guard(|| {
        unsafe { at(p) }?.now.store(time(now)?, Relaxed);
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_place_without(p: *mut HptPlace, algorithm: i32) -> i32 {
    guard(|| {
        let (m, id) = (Arc::make_mut(&mut unsafe { at_mut(p) }?.place.modules), Id::Number(algorithm));
        if m.key(id).is_err() && m.seal(id).is_err() && m.agreement(id).is_err() && m.hash(id).is_err() {
            return Err(Refusal::UnknownModule.into());
        }
        *m = m.clone().without_key(id).without_seal(id).without_agreement(id).without_hash(id);
        Ok(())
    })
}

type HptCheck = unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize, *const u8, usize) -> i32;
type HptRelease = unsafe extern "C" fn(*mut c_void);

/// A signature algorithm of the caller.
struct Outside {
    check: HptCheck,
    context: *mut c_void,
    release: Option<HptRelease>,
}

// SAFETY: the header says that any thread may call the two functions.
unsafe impl Send for Outside {}
unsafe impl Sync for Outside {}

impl Key for Outside {
    fn check(&self, k: &[u8], d: &[u8], s: &[u8]) -> bool {
        unsafe { (self.check)(self.context, k.as_ptr(), k.len(), d.as_ptr(), d.len(), s.as_ptr(), s.len()) == 1 }
    }
}

impl Drop for Outside {
    fn drop(&mut self) {
        if let Some(release) = self.release {
            unsafe { release(self.context) }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_place_with_signature(
    p: *mut HptPlace,
    algorithm: i32,
    check: Option<HptCheck>,
    context: *mut c_void,
    release: Option<HptRelease>,
) -> i32 {
    unsafe extern "C" fn no(
        _: *mut c_void,
        _: *const u8,
        _: usize,
        _: *const u8,
        _: usize,
        _: *const u8,
        _: usize,
    ) -> i32 {
        0
    }
    let outside = Outside { check: check.unwrap_or(no), context, release };
    guard(|| {
        let p = unsafe { at_mut(p) }?;
        if algorithm == 0 || check.is_none() {
            return Err(Failure::Argument);
        }
        let modules = Arc::make_mut(&mut p.place.modules);
        *modules = modules.clone().with_key(Id::Number(algorithm), outside);
        Ok(())
    })
}

// ---- Statements ----

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_verify(
    p: *const HptPlace,
    authority: HptView,
    k: u8,
    content: HptView,
    proof: HptView,
) -> i32 {
    guard(|| unsafe {
        let world = at(p)?.place.world();
        let digest = world.domain.statement(kind(k)?, content.get()).digest;
        Ok(world.verify(authority.get(), &digest, proof.get())?)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_verify_digest(
    p: *const HptPlace,
    authority: HptView,
    digest: HptView,
    proof: HptView,
    signers: *mut HptBytes,
    until: *mut u64,
) -> i32 {
    guard(|| unsafe {
        let found = at(p)?.place.world().signers(authority.get(), digest.get(), proof.get())?;
        offer(signers, &joined(&found.keys));
        put(until, found.until);
        Ok(())
    })
}

pub struct HptDigester(Digester);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_digester_new(p: *const HptPlace, k: u8, out: *mut *mut HptDigester) -> i32 {
    guard(|| unsafe { hand(out, HptDigester(at(p)?.place.domain.digester(kind(k)?))) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_digester_add(d: *mut HptDigester, piece: HptView) -> i32 {
    guard(|| unsafe {
        at_mut(d)?.0.add(piece.get());
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_digester_finish(d: *mut HptDigester, out: *mut HptBytes) -> i32 {
    let d = unsafe { own(d) };
    guard(|| unsafe { give(out, d.ok_or(Failure::Argument)?.0.finish().to_vec()) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_digester_free(d: *mut HptDigester) {
    drop(unsafe { own(d) });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_digest(p: *const HptPlace, k: u8, content: HptView, out: *mut HptBytes) -> i32 {
    guard(|| unsafe { give(out, at(p)?.place.domain.statement(kind(k)?, content.get()).digest.to_vec()) })
}

unsafe fn statements<'a>(
    p: &HptPlace,
    k: u8,
    contents: *const HptView,
    n: usize,
) -> Result<Vec<Statement<'a>>, Failure> {
    let (domain, k) = (&p.place.domain, kind(k)?);
    Ok(unsafe { views(contents, n) }.into_iter().map(|c| domain.statement(k, c)).collect())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_list(
    p: *const HptPlace,
    k: u8,
    contents: *const HptView,
    count: usize,
    out: *mut HptBytes,
) -> i32 {
    guard(|| unsafe {
        let p = at(p)?;
        give(out, Bundle::new(&p.place.domain, &statements(p, k, contents, count)?).statement().content.to_vec())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_list_proofs(
    p: *const HptPlace,
    k: u8,
    contents: *const HptView,
    count: usize,
    proof: HptView,
    out: *mut HptBytes,
) -> i32 {
    guard(|| unsafe {
        let p = at(p)?;
        give_all(out, Bundle::new(&p.place.domain, &statements(p, k, contents, count)?).proofs(proof.get()))
    })
}

// ---- Keys ----

pub enum HptKey {
    Here(Native),
    /// It takes many statements at once.
    Later(Box<dyn SignLater>),
}

impl HptKey {
    fn authority(&self) -> &[u8] {
        match self {
            HptKey::Here(s) => s.authority(),
            HptKey::Later(s) => s.authority(),
        }
    }
}

impl Signer for HptKey {
    fn authority(&self) -> &[u8] {
        self.authority()
    }

    fn prove(&self, s: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        match self {
            HptKey::Here(k) => k.prove(s),
            HptKey::Later(k) => k.submit(s).wait(),
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_keygen(algorithm: i32, out: *mut HptBytes) -> i32 {
    guard(|| {
        let private = hapteron_rustcrypto::generate(algorithm).ok_or(Refusal::UnknownModule)?;
        unsafe { give(out, private.to_vec()) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_key_new(algorithm: i32, private: HptView, out: *mut *mut HptKey) -> i32 {
    guard(|| {
        let signer = signer(algorithm, unsafe { private.get() })?;
        unsafe { hand(out, HptKey::Here(signer)) }
    })
}

/// The reason tells a wrong key from an algorithm that is not known.
fn signer(algorithm: i32, private: &[u8]) -> Result<Native, Refusal> {
    let why = modules().key(Id::Number(algorithm)).map_or(Refusal::UnknownModule, |_| Refusal::BadKey);
    native(algorithm, private).ok_or(why)
}

#[cfg(not(target_family = "wasm"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_key_open(path: *const c_char, out: *mut *mut HptKey) -> i32 {
    guard(|| {
        let (algorithm, private) = hapteron_engine::open_key_file(unsafe { text(path) }?).map_err(|_| Failure::File)?;
        unsafe { hand(out, HptKey::Here(signer(algorithm, &private)?)) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_key_read(content: HptView, out: *mut *mut HptKey) -> i32 {
    guard(|| {
        let file = hapteron_engine::read_key_file(unsafe { content.get() });
        let (algorithm, private) = file.ok_or(Refusal::Malformed)?;
        unsafe { hand(out, HptKey::Here(signer(algorithm, &private)?)) }
    })
}

#[cfg(unix)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_key_remote(
    socket: *const c_char,
    name: *const c_char,
    alone: u8,
    out: *mut *mut HptKey,
) -> i32 {
    guard(|| {
        let (socket, name) = unsafe { (text(socket)?, text(name)?) };
        let mut remote = hapteron_engine::Remote::new(socket, name).map_err(|_| Failure::File)?;
        if alone != 0 {
            remote = remote.alone();
        }
        unsafe { hand(out, HptKey::Later(Box::new(remote))) }
    })
}

#[cfg(not(target_family = "wasm"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_key_shared(
    p: *const HptPlace,
    inner: *mut HptKey,
    most: usize,
    out: *mut *mut HptKey,
) -> i32 {
    let inner = unsafe { own(inner) };
    guard(|| {
        let domain = unsafe { at(p) }?.place.domain.clone();
        let batcher = hapteron_engine::Batcher::new(domain, inner.ok_or(Failure::Argument)?, most);
        unsafe { hand(out, HptKey::Later(Box::new(batcher))) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_key_free(k: *mut HptKey) {
    drop(unsafe { own(k) });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_key_authority(k: *const HptKey, out: *mut HptBytes) -> i32 {
    guard(|| unsafe { give(out, at(k)?.authority().to_vec()) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_key_prove(
    p: *const HptPlace,
    key: *const HptKey,
    k: u8,
    content: HptView,
    out: *mut HptBytes,
) -> i32 {
    guard(|| unsafe {
        let statement = at(p)?.place.domain.statement(kind(k)?, content.get());
        give(out, at(key)?.prove(&statement)?)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_key_prove_all(
    p: *const HptPlace,
    key: *const HptKey,
    k: u8,
    contents: *const HptView,
    count: usize,
    out: *mut HptBytes,
) -> i32 {
    guard(|| unsafe {
        let p = at(p)?;
        let statements = statements(p, k, contents, count)?;
        let proofs = match at(key)? {
            HptKey::Here(s) => prove_all(&p.place.domain, s, &statements)?,
            HptKey::Later(s) => {
                let tickets: Vec<Ticket<_>> = statements.iter().map(|one| s.submit(one)).collect();
                tickets.into_iter().map(Ticket::wait).collect::<Result<_, _>>()?
            }
        };
        give_all(out, proofs)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_key_prove_digest(key: *const HptKey, digest: HptView, out: *mut HptBytes) -> i32 {
    guard(|| unsafe {
        let HptKey::Here(key) = at(key)? else { return Err(Failure::Argument) };
        // The key does not know the hash function, but others than these do not exist here.
        let (32 | 48 | 64) = digest.length else { return Err(Failure::Argument) };
        give(out, key.prove_digest(&Digest::new(digest.get())?)?)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_authority(algorithm: i32, public: HptView, out: *mut HptBytes) -> i32 {
    guard(|| unsafe { give(out, key(Id::Number(algorithm), public.get())?) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_proof(signature: HptView, out: *mut HptBytes) -> i32 {
    guard(|| unsafe { give(out, proofs::key(signature.get())) })
}

// ---- Combined authorities ----

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_id(p: *const HptPlace, authority: HptView, out: *mut HptBytes) -> i32 {
    guard(|| unsafe { give(out, at(p)?.place.domain.id(authority.get()).to_vec()) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_threshold(need: u32, members: *const HptView, count: usize, out: *mut HptBytes) -> i32 {
    guard(|| unsafe {
        let need = u8::try_from(need).map_err(|_| Refusal::WrongForm)?;
        give(out, threshold(need, &views(members, count))?)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_threshold_proof(parts: *const HptView, count: usize, out: *mut HptBytes) -> i32 {
    guard(|| unsafe { give(out, proofs::threshold(&views(parts, count))?) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_limited(p: *const HptPlace, k: u8, authority: HptView, out: *mut HptBytes) -> i32 {
    guard(|| unsafe {
        let p = at(p)?;
        give(out, restrict_to_kind(&p.place.domain, Id::Number(p.hash), kind(k)?, authority.get())?)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_limited_proof(content: HptView, proof: HptView, out: *mut HptBytes) -> i32 {
    guard(|| unsafe { give(out, proofs::restrict(content.get(), proof.get())?) })
}

// ---- Grants and revocations ----

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_grant(
    p: *const HptPlace,
    grantor: HptView,
    grantee: HptView,
    since: u64,
    until: u64,
    grant: *mut HptBytes,
    content: *mut HptBytes,
) -> i32 {
    guard(|| unsafe {
        let world = at(p)?.place.world();
        let g = Grant::unsigned(&world, grantor.get(), grantee.get(), time(since)?, time(until)?)?;
        let frame = g.frame()?;
        give(content, g.content(world.domain))?;
        give(grant, frame)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_signed(frame: HptView, proof: HptView, out: *mut HptBytes) -> i32 {
    guard(|| unsafe {
        let (frame, evidence) = (frame.get(), proof.get().to_vec());
        let signed = match Header::read(frame)?.ok_or(Refusal::Malformed)?.kind {
            Type::Grant => Grant { evidence, ..Grant::read(frame)? }.frame()?,
            _ => Revocation { evidence, ..Revocation::read(frame)? }.frame()?,
        };
        give(out, signed)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_grant_read(
    grant: HptView,
    grantor: *mut HptBytes,
    grantee: *mut HptBytes,
    since: *mut u64,
    until: *mut u64,
    epoch: *mut u64,
) -> i32 {
    guard(|| unsafe {
        let g = Grant::read(grant.get())?;
        offer(grantor, &g.grantor);
        offer(grantee, &g.grantee);
        put(since, g.since);
        put(until, g.until);
        put(epoch, g.epoch);
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_check_grant(p: *const HptPlace, grant: HptView) -> i32 {
    guard(|| unsafe { Ok(at(p)?.place.world().check_grant(&Grant::read(grant.get())?)?) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_granted_proof(
    p: *const HptPlace,
    grant: HptView,
    recorded: u8,
    proof: HptView,
    out: *mut HptBytes,
) -> i32 {
    guard(|| unsafe {
        let (domain, g, proof) = (&at(p)?.place.domain, Grant::read(grant.get())?, proof.get());
        if recorded == 0 {
            give(out, proofs::granted(&g, proof)?)
        } else {
            give(out, proofs::recorded(&domain.id(&g.grantee), g.since, g.until, proof))
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_record(p: *const HptPlace, grant: HptView) -> i32 {
    guard(|| unsafe {
        let p = at(p)?;
        p.change(&p.place.world().record(&Grant::read(grant.get())?)?)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_revocation(
    p: *const HptPlace,
    author: HptView,
    frame: HptView,
    revocation: *mut HptBytes,
    request: *mut HptBytes,
) -> i32 {
    guard(|| unsafe {
        let domain = &at(p)?.place.domain;
        give_revocation(domain, &Revocation::unsigned(domain, author.get(), frame.get())?, revocation, request)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_revocation_of_all(
    p: *const HptPlace,
    author: HptView,
    revocation: *mut HptBytes,
    request: *mut HptBytes,
) -> i32 {
    guard(|| unsafe {
        let world = at(p)?.place.world();
        give_revocation(world.domain, &Revocation::unsigned_all(&world, author.get()), revocation, request)
    })
}

unsafe fn give_revocation(d: &Domain, r: &Revocation, frame: *mut HptBytes, request: *mut HptBytes) -> Outcome {
    let bytes = r.frame()?;
    unsafe {
        give(request, r.request(d).1)?;
        give(frame, bytes)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_revoke(p: *const HptPlace, revocation: HptView) -> i32 {
    guard(|| unsafe {
        let p = at(p)?;
        p.change(&p.place.world().revoke(&Revocation::read(revocation.get())?)?)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_revocation_author(revocation: HptView, author: *mut HptBytes) -> i32 {
    guard(|| unsafe { give(author, Revocation::read(revocation.get())?.author) })
}

// ---- Invitations ----

/// It is empty after it failed to become a frame.
pub struct HptInvitation(Option<Invitation>);

/// See `hpt_offer`.
#[repr(C)]
pub struct HptOffer {
    seal: i32,
    agreement: i32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_invitation_new(
    p: *const HptPlace,
    me: HptView,
    until: u64,
    offers: *const HptOffer,
    count: usize,
    out: *mut *mut HptInvitation,
    content: *mut HptBytes,
) -> i32 {
    guard(|| {
        let world = unsafe { at(p) }?.place.world();
        let pair = |o: &HptOffer| (Id::Number(o.seal), Id::Number(o.agreement));
        let offers: Vec<_> = unsafe { list(offers, count) }.iter().map(pair).collect();
        let nonce = hapteron_rustcrypto::random();
        let i = Invitation::unsigned(&world, unsafe { me.get() }, time(until)?, nonce, &offers)?;
        unsafe {
            give(content, i.statement().content.to_vec())?;
            hand(out, HptInvitation(Some(i)))
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_invitation_frame(i: *mut HptInvitation, proof: HptView, out: *mut HptBytes) -> i32 {
    guard(|| {
        let i = unsafe { at_mut(i) }?;
        let signed = i.0.take().ok_or(Failure::Argument)?.signed(unsafe { proof.get() })?;
        let frame = signed.frame().to_vec();
        i.0 = Some(signed);
        unsafe { give(out, frame) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_invitation_free(i: *mut HptInvitation) {
    drop(unsafe { own(i) });
}

pub struct HptAnswer(Answer);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_accept(
    p: *const HptPlace,
    invitation: HptView,
    out: *mut *mut HptAnswer,
    reader: *mut HptBytes,
) -> i32 {
    guard(|| {
        let world = unsafe { at(p) }?.place.world();
        let asked = Asked::read(world.domain, unsafe { invitation.get() })?;
        let answer = asked.accept(&world)?;
        unsafe {
            offer(reader, asked.reader.unwrap_or_default());
            hand(out, HptAnswer(answer))
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_answer_free(a: *mut HptAnswer) {
    drop(unsafe { own(a) });
}

// ---- Sending ----

/// See `hpt_terms`.
#[repr(C)]
pub struct HptTerms {
    order: u8,
    introduce: u8,
    window: u32,
    audience: HptView,
    label: HptView,
    signer: HptView,
    since: u64,
    until: u64,
}

pub struct HptDraft(Draft, Place);

pub struct HptSource {
    source: Source,
    place: Place,
    /// Waits for its proof.
    cut: Option<Batch>,
    /// For a stream for everybody in any order: messages that wait for a checkpoint, ...
    added: VecDeque<Vec<u8>>,
    /// ... and frames that can be sent because theirs is there.
    ready: VecDeque<Vec<u8>>,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_draft_new(
    p: *const HptPlace,
    author: HptView,
    terms: *const HptTerms,
    answer: *mut HptAnswer,
    out: *mut *mut HptDraft,
    content: *mut HptBytes,
) -> i32 {
    let answer = unsafe { own(answer) }.map(|a| a.0);
    guard(|| {
        let (p, author, t) = unsafe { (at(p)?, author.get(), at(terms)?) };
        let terms = Terms {
            order: match t.order {
                0 => Order::Every,
                1 => Order::Any,
                _ => return Err(Failure::Argument),
            },
            window: t.window,
            audience: unsafe { t.audience.some() },
            label: unsafe { t.label.get() },
            signer: unsafe { t.signer.some() },
            since: time(t.since)?,
            until: time(t.until)?,
            nonce: hapteron_rustcrypto::random(),
            introduce: t.introduce != 0,
        };
        let draft = Draft::new(&p.place.world(), author, &terms, answer)?;
        unsafe {
            give(content, draft.statement().content.to_vec())?;
            hand(out, HptDraft(draft, p.place.clone()))
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_draft_free(d: *mut HptDraft) {
    drop(unsafe { own(d) });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_new(
    draft: *mut HptDraft,
    proof: HptView,
    out: *mut *mut HptSource,
    frame: *mut HptBytes,
) -> i32 {
    let draft = unsafe { own(draft) };
    guard(|| {
        let HptDraft(draft, place) = draft.ok_or(Failure::Argument)?;
        let (source, first) = draft.open(&place.world(), unsafe { proof.get() }.to_vec())?;
        unsafe {
            give(frame, first)?;
            hand(out, HptSource { source, place, cut: None, added: VecDeque::new(), ready: VecDeque::new() })
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_free(s: *mut HptSource) {
    drop(unsafe { own(s) });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_about(
    s: *const HptSource,
    stream: *mut HptBytes,
    until: *mut u64,
    encrypted: *mut u8,
) -> i32 {
    guard(|| unsafe {
        let s = &at(s)?.source;
        offer(stream, s.stream());
        put(until, s.until());
        put(encrypted, u8::from(s.conceals()));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_overhead(s: *const HptSource) -> usize {
    unsafe { s.as_ref() }.map_or(0, |s| s.source.overhead())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_room(s: *const HptSource) -> usize {
    unsafe { s.as_ref() }.and_then(|s| s.source.room()).unwrap_or(usize::MAX)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_data(
    s: *mut HptSource,
    message: HptView,
    out: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    guard(|| unsafe {
        let (s, length, message) = (at_mut(s)?, at_mut(length)?, message.get());
        // First, because the message may be in the same buffer, and nothing is written if this is refused.
        s.source.takes(message.len())?;
        let n = message.len() + s.source.overhead();
        if out.is_null() || capacity < n {
            return Err(Refusal::NoSpace.into());
        }
        // The buffer may never have been written to, so it becomes a slice only after this. The message may be in the
        // same buffer, so it goes to its place before anything else is written.
        let length_of_message = message.len();
        ptr::copy(message.as_ptr(), out.add(BEFORE), length_of_message);
        ptr::write_bytes(out, 0, BEFORE);
        ptr::write_bytes(out.add(BEFORE + length_of_message), 0, n - BEFORE - length_of_message);
        s.source.data_in_place(slice::from_raw_parts_mut(out, n))?;
        *length = n;
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_add(s: *mut HptSource, message: HptView) -> i32 {
    guard(|| {
        let (s, message) = unsafe { (at_mut(s)?, message.get()) };
        s.source.add(message)?;
        s.added.push_back(message.to_vec());
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_cut(s: *mut HptSource, last: u8, content: *mut HptBytes) -> i32 {
    guard(|| {
        let s = unsafe { at_mut(s) }?;
        if s.cut.is_some() {
            return Err(Refusal::Busy.into());
        }
        let batch = s.cut.insert(s.source.cut(last != 0)?);
        unsafe { give(content, batch.statement().content.to_vec()) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_checkpoint(s: *mut HptSource, proof: HptView, out: *mut HptBytes) -> i32 {
    guard(|| {
        let s = unsafe { at_mut(s) }?;
        let batch = s.cut.take().ok_or(Refusal::NothingNew)?;
        let checkpoint = match s.source.checkpoint(&s.place.world(), &batch, unsafe { proof.get() }) {
            Ok(c) => c,
            Err(e) => {
                s.cut = Some(batch);
                return Err(e.into());
            }
        };
        let count = batch.count().min(s.added.len());
        for (i, m) in s.added.drain(..count).enumerate() {
            let mut f = vec![0; m.len() + batch.overhead()];
            let n = batch.data(batch.first() + i as u64, &m, &mut f)?;
            f.truncate(n);
            s.ready.push_back(f);
        }
        unsafe { give(out, checkpoint) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_put_back(s: *mut HptSource) -> i32 {
    guard(|| {
        let s = unsafe { at_mut(s) }?;
        s.source.put_back(s.cut.as_ref().ok_or(Refusal::NothingNew)?)?;
        s.cut = None;
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_next(s: *mut HptSource, out: *mut HptBytes) -> i32 {
    guard(|| unsafe { give(out, at_mut(s)?.ready.pop_front().unwrap_or_default()) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_source_end(s: *mut HptSource, out: *mut HptBytes) -> i32 {
    guard(|| {
        let s = unsafe { &mut at_mut(s)?.source };
        let mut f = vec![0; s.overhead()];
        s.end(&mut f)?;
        unsafe { give(out, f) }
    })
}

// ---- Receiving ----

/// See `hpt_expect`.
#[repr(C)]
pub struct HptExpect {
    author: HptView,
    author_id: HptView,
    me: HptView,
    invitation: *const HptInvitation,
    window: u32,
    keep: u32,
}

pub struct HptReader {
    reader: Reader,
    place: Place,
    waiting: Vec<Claim>,
    /// The newest checkpoints, and whether the signature of each of them is right, if that is known.
    kept: VecDeque<(Claim, Cell<Option<bool>>)>,
    keep: usize,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_reader_new(
    p: *const HptPlace,
    e: *const HptExpect,
    frame: HptView,
    out: *mut *mut HptReader,
) -> i32 {
    guard(|| {
        let (p, e) = unsafe { (at(p)?, at(e)?) };
        let author = unsafe { e.author.some().map(Author::Known).or(e.author_id.some().map(Author::Id)) };
        let invitation = unsafe { e.invitation.as_ref() }.map(|i| i.0.as_ref().ok_or(Failure::Argument)).transpose()?;
        let expect = Expect {
            author: author.ok_or(Failure::Argument)?,
            me: unsafe { e.me.some() },
            invitation,
            window: e.window,
        };
        let reader = Reader::open(&p.place.world(), &expect, unsafe { frame.get() })?;
        let (place, keep) = (p.place.clone(), e.keep as usize);
        unsafe { hand(out, HptReader { reader, place, waiting: Vec::new(), kept: VecDeque::new(), keep }) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_reader_free(r: *mut HptReader) {
    drop(unsafe { own(r) });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_reader_about(
    r: *const HptReader,
    author: *mut HptBytes,
    stream: *mut HptBytes,
    label: *mut HptBytes,
    signers: *mut HptBytes,
    until: *mut u64,
    encrypted: *mut u8,
) -> i32 {
    guard(|| unsafe {
        let r = &at(r)?.reader;
        offer(author, r.author());
        offer(stream, r.stream());
        offer(label, r.opening().label);
        offer(signers, &joined(r.signers()));
        put(until, r.until());
        put(encrypted, u8::from(r.conceals()));
        Ok(())
    })
}

/// See `hpt_event`.
#[repr(C)]
pub struct HptEvent {
    kind: u8,
    position: u64,
    offset: usize,
    length: usize,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_reader_take(r: *mut HptReader, frame: *mut u8, length: usize, out: *mut HptEvent) -> i32 {
    guard(|| {
        let (r, out) = unsafe { (at_mut(r)?, at_mut(out)?) };
        if frame.is_null() {
            return Err(Failure::Argument);
        }
        let start = frame as usize;
        let frame = unsafe { slice::from_raw_parts_mut(frame, length) };
        let message = |kind, position, content: &[u8]| HptEvent {
            kind,
            position,
            offset: content.as_ptr() as usize - start,
            length: content.len(),
        };
        *out = match r.reader.take(&r.place.world(), frame)? {
            Event::Message { position, content } => message(1, position, content),
            Event::Unproven { position, content } => message(2, position, content),
            Event::Checkpoint(claim) => {
                let position = claim.first();
                r.waiting.push(*claim);
                HptEvent { kind: 3, position, offset: 0, length: 0 }
            }
            Event::End => HptEvent { kind: 4, position: 0, offset: 0, length: 0 },
        };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_reader_settle(r: *mut HptReader) -> i32 {
    guard(|| {
        let r = unsafe { at_mut(r) }?;
        let claims = std::mem::take(&mut r.waiting);
        let checked = check(&r.place.world(), &claims);
        let result = r.reader.learn(&checked);
        if r.keep > 0 {
            let results = checked.results().iter().map(|result| Cell::new(*result));
            r.kept.extend(claims.into_iter().zip(results).filter(|(_, result)| result.get() != Some(false)));
            r.kept.drain(..r.kept.len().saturating_sub(r.keep));
        }
        Ok(result?)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_reader_proven(r: *const HptReader) -> u64 {
    unsafe { r.as_ref() }.map_or(0, |r| r.reader.proven())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_reader_ended(r: *const HptReader) -> u8 {
    unsafe { r.as_ref() }.map_or(0, |r| u8::from(r.reader.ended()))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_reader_evidence(
    r: *const HptReader,
    position: u64,
    frame: HptView,
    out: *mut HptBytes,
) -> i32 {
    guard(|| {
        let r = unsafe { at(r) }?;
        let covers = |c: &Claim| position.checked_sub(c.first()).is_some_and(|i| i < c.count() as u64);
        let genuine = |c: &Claim, known: &Cell<Option<bool>>| {
            let fine = known.get().unwrap_or_else(|| c.check(&r.place.world()).is_ok());
            known.set(Some(fine));
            fine
        };
        let claim = r.kept.iter().find(|(c, known)| covers(c) && genuine(c, known));
        let (claim, _) = claim.ok_or(Refusal::NoCheckpoint)?;
        let evidence = match unsafe { frame.some() } {
            Some(f) => claim.evidence_from(f)?,
            None => claim.evidence(position)?,
        };
        unsafe { give(out, evidence) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpt_check_evidence(
    p: *const HptPlace,
    author: HptView,
    message: HptView,
    evidence: HptView,
    position: *mut u64,
    stream: *mut HptBytes,
    label: *mut HptBytes,
) -> i32 {
    guard(|| unsafe {
        let evidence = evidence.get();
        let shown = at(p)?.place.world().check_evidence(author.get(), message.get(), evidence)?;
        *at_mut(position)? = shown.position;
        offer(stream, &shown.stream);
        offer(label, shown.opening.label);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_the_same_as_in_rust() {
        for r in Refusal::ALL {
            let text = unsafe { CStr::from_ptr(hpt_reason(r.code().into())) };
            assert_eq!(text.to_str().unwrap(), r.to_string());
        }
    }
}
