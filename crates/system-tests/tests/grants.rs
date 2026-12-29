//! Grants and revocations as they travel, what a verifier remembers of them, and what they mean for streams.

use hapteron::{numbers::*, *};
use hapteron_system_tests::{Dice, domain, key, terms};

fn number(id: i32) -> Id<'static> {
    Id::Number(id)
}

/// A verifier with a memory.
struct Office {
    modules: Modules,
    domain: Domain,
    registry: Registry,
    now: u64,
}

impl Office {
    fn new() -> Self {
        let modules = hapteron_awslc::modules();
        Office { domain: domain(&modules), modules, registry: Registry::new(), now: 100 }
    }

    fn world(&self) -> World<'_> {
        World { modules: &self.modules, domain: &self.domain, now: self.now, memory: &self.registry }
    }

    /// Learn from a frame.
    fn learn(&mut self, frame: &[u8]) -> Result<bool, Refusal> {
        let change = match Header::read(frame)?.ok_or(Refusal::Malformed)?.kind {
            Type::Grant => self.world().record(&Grant::read(frame)?)?,
            _ => self.world().revoke(&Revocation::read(frame)?)?,
        };
        Ok(self.registry.apply(&self.domain, &change))
    }

    fn verify(&self, authority: &[u8], message: &[u8], proof: &[u8]) -> Result<(), Refusal> {
        self.world().verify(authority, &self.domain.statement(Kind::Message, message).digest, proof)
    }
}

fn say(signer: &dyn Signer, office: &Office, message: &[u8]) -> Vec<u8> {
    signer.prove(&office.domain.statement(Kind::Message, message)).unwrap()
}

#[test]
fn a_grant_travels_as_bytes() {
    let mut o = Office::new();
    let (root, helper) = (key(ML_DSA_65), key(ED25519));
    let grant = Grant::new(&o.world(), &root, helper.authority(), 90, 200).unwrap();
    let frame = grant.frame().unwrap();
    assert_eq!(Grant::read(&frame).unwrap(), grant);
    assert_eq!(Header::read(&frame).unwrap().unwrap().kind, Type::Grant);
    let helper = Delegate::new(&Grant::read(&frame).unwrap(), Box::new(helper)).unwrap();
    assert_eq!(o.verify(root.authority(), b"m", &say(&helper, &o, b"m")), Ok(()));

    // it does not allow the grantee to give another one
    let further = Grant::new(&o.world(), &helper, key(P256).authority(), 90, 200).unwrap();
    assert_eq!(o.world().check_grant(&further), Err(Refusal::NotDirect));
    assert_eq!(o.learn(&further.frame().unwrap()), Err(Refusal::NotDirect));

    // whether it counts now can be asked without remembering anything
    for (now, answer) in [(89, Err(Refusal::NotNow)), (90, Ok(())), (200, Ok(())), (201, Err(Refusal::NotNow))] {
        o.now = now;
        assert_eq!(o.world().check_grant(&grant), answer, "{now}");
    }
    assert_eq!(o.learn(&frame), Err(Refusal::NotNow), "it has ended");
    o.now = 10;
    assert_eq!(o.learn(&frame), Ok(true), "it may be recorded before it begins");
    assert_eq!(o.learn(&frame), Ok(false));

    // nothing in it can be changed
    let mut dice = Dice::new(5);
    o.now = 100;
    for _ in 0..500 {
        let mut changed = frame.clone();
        changed[8 + dice.below(frame.len() - 8)] ^= 1 << dice.below(8);
        assert!(Grant::read(&changed).and_then(|g| o.world().check_grant(&g)).is_err());
        changed.truncate(dice.below(frame.len()));
        let n = changed.len() as u32;
        if let Some(length) = changed.get_mut(..4) {
            length.copy_from_slice(&n.to_be_bytes());
        }
        assert!(Grant::read(&changed).and_then(|g| o.world().check_grant(&g)).is_err());
    }
}

#[test]
fn a_revocation_travels_as_bytes() {
    let mut o = Office::new();
    let (root, helper) = (key(ML_DSA_65), key(ED25519));
    let grant = Grant::new(&o.world(), &root, helper.authority(), 0, 200).unwrap();
    let what = grant.frame().unwrap();
    assert_eq!(Revocation::new(&o.domain, &helper, &what).err(), Some(Refusal::OtherAuthor));
    let mut r = Revocation::unsigned(&o.domain, root.authority(), &what).unwrap();
    let (kind, request) = r.request(&o.domain);
    r.evidence = helper.prove(&o.domain.statement(kind, &request)).unwrap();
    assert_eq!(o.learn(&r.frame().unwrap()), Err(Refusal::BadSignature));
    let by_helper = Revocation { author: helper.authority().to_vec(), ..r };
    assert_eq!(o.learn(&by_helper.frame().unwrap()), Err(Refusal::OtherAuthor));

    // not even with a grant for it
    let delegate = Delegate::new(&grant, Box::new(helper)).unwrap();
    let delegated = Revocation::new(&o.domain, &delegate, &what).unwrap();
    assert_eq!(o.learn(&delegated.frame().unwrap()), Err(Refusal::NotDirect));

    let frame = Revocation::new(&o.domain, &root, &what).unwrap().frame().unwrap();
    for wrong in [&frame[..], &what[..what.len() - 1], &what[..5], b""] {
        assert_eq!(Revocation::new(&o.domain, &root, wrong).err(), Some(Refusal::Malformed));
    }
    assert_eq!(Header::read(&frame).unwrap().unwrap().kind, Type::Revocation);
    assert_eq!((o.learn(&frame), o.learn(&frame)), (Ok(true), Ok(false)));
    assert_eq!(o.world().check_grant(&grant), Err(Refusal::Revoked));
    assert_eq!(o.learn(&grant.frame().unwrap()), Err(Refusal::Revoked));
    assert_eq!(o.verify(root.authority(), b"m", &say(&delegate, &o, b"m")), Err(Refusal::Revoked));
}

/// A request to end everything names the epoch that it ends. It may arrive twice, late, or without those before it.
#[test]
fn epochs() {
    let (mut o, mut late) = (Office::new(), Office::new());
    let root = key(ML_DSA_65);
    let helper = || Box::new(hapteron_awslc::signer(ED25519, &[7; 32]).unwrap());
    let grant = |o: &Office| Grant::new(&o.world(), &root, helper().authority(), 0, 200).unwrap();
    let mut requests = Vec::new();
    let mut grants = vec![grant(&o)];
    for _ in 0..3 {
        let request = Revocation::all(&o.world(), &root).unwrap().frame().unwrap();
        assert_eq!(o.learn(&request), Ok(true));
        assert_eq!(o.learn(&request), Ok(false), "the same request again changes nothing");
        requests.push(request);
        grants.push(grant(&o));
    }
    assert_eq!(o.registry.epoch(&o.domain.id(root.authority())), 3);
    assert_eq!(o.learn(&requests[0]), Ok(false), "an old one as well");

    // the reason tells which side has not heard of it
    for (epoch, g) in grants.iter().enumerate() {
        assert_eq!(g.epoch, epoch as u64);
        assert_eq!(o.world().check_grant(g), if epoch == 3 { Ok(()) } else { Err(Refusal::OldEpoch) });
        assert_eq!(late.world().check_grant(g), if epoch == 0 { Ok(()) } else { Err(Refusal::NewEpoch) });
    }
    let proof = say(&Delegate::new(&grants[0], helper()).unwrap(), &o, b"m");
    assert_eq!(late.verify(root.authority(), b"m", &proof), Ok(()));
    assert_eq!(o.verify(root.authority(), b"m", &proof), Err(Refusal::OldEpoch), "not just a wrong signature");
    let proof = say(&Delegate::new(&grants[1], helper()).unwrap(), &o, b"m");
    assert_eq!(late.verify(root.authority(), b"m", &proof), Err(Refusal::NewEpoch));
    assert_eq!(
        o.verify(root.authority(), b"m", &proof),
        Err(Refusal::BadSignature),
        "neither the last one nor the first"
    );
    let mut damaged = proof.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert_eq!(late.verify(root.authority(), b"m", &damaged), Err(Refusal::NewEpoch), "the grant is looked at first");
    damaged[1000] ^= 1;
    assert_eq!(late.verify(root.authority(), b"m", &damaged), Err(Refusal::BadSignature));

    // the newest one is enough for a verifier that missed the others
    assert_eq!(late.learn(&requests[2]), Ok(true));
    assert_eq!(late.world().check_grant(&grants[3]), Ok(()));

    // a message that the key itself signed goes on to count
    assert_eq!(o.verify(root.authority(), b"m", &say(&root, &o, b"m")), Ok(()));

    // one request cannot use up all epochs that are left
    let id = o.domain.id(root.authority());
    let request = |epoch: u64| {
        let content = [&id[..], &epoch.to_be_bytes()].concat();
        let evidence = root.prove(&o.domain.statement(Kind::RevokeAll, &content)).unwrap();
        Revocation { author: root.authority().to_vec(), kind: Kind::RevokeAll, content, evidence }
    };
    for epoch in [3 + (1 << 32), u64::MAX - 1, u64::MAX] {
        assert_eq!(o.world().revoke(&request(epoch)), Err(Refusal::Malformed), "{epoch}");
    }
    let furthest = Change::Epoch { authority: id, epoch: 3 + (1 << 32) };
    assert_eq!(o.world().revoke(&request(2 + (1 << 32))), Ok(furthest));

    // there is no epoch after the last one
    let last = Change::Epoch { authority: id, epoch: u64::MAX };
    let mut registry = Registry::new();
    registry.apply(&o.domain, &last);
    let w = World { memory: &registry, ..o.world() };
    assert_eq!(w.revoke(&request(u64::MAX)), Err(Refusal::Malformed));
    assert_eq!(w.revoke(&request(u64::MAX - 1)), Ok(last), "an old one is no mistake");
}

/// A grant that was recorded, and then everything is revoked.
#[test]
fn a_recorded_grant_from_an_old_epoch() {
    let mut o = Office::new();
    let (root, helper) = (key(ED25519), key(P256));
    let grant = Grant::new(&o.world(), &root, helper.authority(), 0, 200).unwrap();
    let helper = Delegate::recorded(&o.domain, &grant, Box::new(helper)).unwrap();
    let proof = say(&helper, &o, b"m");
    assert_eq!(o.verify(root.authority(), b"m", &proof), Err(Refusal::NotRecorded));
    o.learn(&grant.frame().unwrap()).unwrap();
    assert_eq!(o.verify(root.authority(), b"m", &proof), Ok(()));
    let all = Revocation::all(&o.world(), &root).unwrap();
    o.learn(&all.frame().unwrap()).unwrap();
    assert_eq!(o.verify(root.authority(), b"m", &proof), Err(Refusal::OldEpoch));
}

#[test]
fn a_registry_can_be_written_down() {
    let mut o = Office::new();
    let (root, shared) = (key(ED25519), key(P256));
    let grant = |to: &[u8], until| Grant::new(&o.world(), &root, to, 0, until).unwrap();
    let (short, long) = (grant(shared.authority(), 150), grant(shared.authority(), 300));
    let gone = grant(key(ED25519).authority(), 150);
    let stream = o.domain.statement(Kind::Open, b"some stream").digest;
    let other = key(ED25519);
    let all = Revocation::all(&o.world(), &other).unwrap();
    let before = o.registry.version();
    for g in [&short, &long, &gone] {
        assert_eq!(o.learn(&g.frame().unwrap()), Ok(true));
    }
    assert_eq!(o.registry.version(), before, "no reader has to look again because of a new grant");
    assert_eq!(o.learn(&all.frame().unwrap()), Ok(true));
    assert!(o.registry.apply(&o.domain, &Change::Revoked { digest: stream }));
    assert!(o.registry.apply(&o.domain, &Change::Known { authority: other.authority().to_vec() }));
    assert_ne!(o.registry.version(), before);

    let copy = |r: &Registry| {
        let mut copy = Registry::new();
        r.changes().for_each(|c| assert!(copy.apply(&o.domain, &c)));
        copy
    };
    let same = |a: &Registry, b: &Registry| a.changes().eq(b.changes());
    assert!(same(&copy(&o.registry), &o.registry) && o.registry.changes().count() == 6);

    // Two grants have ended. The grantee of the third one is still known.
    let mut later = copy(&o.registry);
    assert_eq!((later.drop_ended(150), later.drop_ended(151), later.grants()), (0, 2, 1));
    assert!(later.known(&o.domain.id(shared.authority())).is_some());
    assert!(later.known(&o.domain.id(&gone.grantee)).is_none());
    assert!(later.known(&o.domain.id(other.authority())).is_some());
    assert_eq!(later.status(&stream), Status::Revoked);
    assert!(same(&copy(&later), &later));

    // neither does a revoked one need its room any more
    let r = Revocation::new(&o.domain, &root, &short.frame().unwrap()).unwrap();
    assert_eq!((o.learn(&r.frame().unwrap()), o.registry.grants()), (Ok(true), 2));
}

/// A stream that was opened with a grant does not outlive it.
#[test]
fn a_stream_ends_with_its_grant() {
    #[derive(PartialEq, Clone, Copy, Debug)]
    enum End {
        Time,
        Revoked,
        Everything,
    }
    for recorded in [false, true] {
        for end in [End::Time, End::Revoked, End::Everything] {
            let mut o = Office::new();
            let (root, helper) = (key(ED25519), key(P256));
            let name = helper.authority().to_vec();
            let grant = Grant::new(&o.world(), &root, &name, 0, 200).unwrap();
            let helper: Box<dyn Signer> = Box::new(helper);
            let author = if recorded {
                o.learn(&grant.frame().unwrap()).unwrap();
                Delegate::recorded(&o.domain, &grant, helper).unwrap()
            } else {
                Delegate::new(&grant, helper).unwrap()
            };
            let t = Terms { until: 1_000_000, ..terms(Order::Every, 10) };
            let (mut source, open) = Source::open(&o.world(), &author, &t, None).unwrap();
            let mut reader = Reader::open(&o.world(), &Expect::of(root.authority()), &open).unwrap();
            assert_eq!((source.until(), reader.until(), reader.opening().until), (200, 200, 1_000_000));
            assert_eq!(reader.signers(), std::slice::from_ref(&name), "who opened it, and not only for whom");
            let mut send = |o: &Office, reader: &mut Reader| {
                let mut f = vec![0; source.overhead() + 1];
                source.data(b"m", &mut f)?;
                reader.take(&o.world(), &mut f).map(drop)
            };
            assert_eq!(send(&o, &mut reader), Ok(()));
            o.now = 200;
            assert_eq!(send(&o, &mut reader), Ok(()));
            let why = match end {
                End::Time => {
                    o.now = 201;
                    Refusal::NotNow
                }
                End::Revoked => {
                    let r = Revocation::new(&o.domain, &root, &grant.frame().unwrap()).unwrap();
                    o.learn(&r.frame().unwrap()).unwrap();
                    Refusal::Revoked
                }
                End::Everything => {
                    let r = Revocation::all(&o.world(), &root).unwrap();
                    o.learn(&r.frame().unwrap()).unwrap();
                    Refusal::OldEpoch
                }
            };
            for _ in 0..2 {
                assert_eq!(send(&o, &mut reader), Err(why), "{end:?}, recorded: {recorded}");
            }
        }
    }
}

/// A member of a group has ended all its grants. The group itself has not ended anything.
#[test]
fn a_stream_ends_with_the_grant_of_a_member() {
    let mut o = Office::new();
    let (member, helper) = (key(ED25519), key(P256));
    let grant = Grant::new(&o.world(), &member, helper.authority(), 0, 200).unwrap();
    let helper = Delegate::new(&grant, Box::new(helper)).unwrap();
    let group = Group::threshold(1, vec![Member::Present(Box::new(helper))]).unwrap();
    let (mut source, open) = Source::open(&o.world(), &group, &terms(Order::Every, 10), None).unwrap();
    let mut reader = Reader::open(&o.world(), &Expect::of(group.authority()), &open).unwrap();
    for answer in [Ok(()), Err(Refusal::OldEpoch)] {
        let mut f = vec![0; source.overhead()];
        source.data(b"", &mut f).unwrap();
        assert_eq!(reader.take(&o.world(), &mut f).map(drop), answer);
        let r = Revocation::all(&o.world(), &member).unwrap();
        assert_eq!(o.learn(&r.frame().unwrap()), Ok(true));
    }
}

/// The first frame of a stream is enough to end it, whether it introduces its author or not.
#[test]
fn a_stream_is_revoked() {
    let mut o = Office::new();
    let author = key(ML_DSA_44);
    for introduce in [false, true] {
        let t = Terms { introduce, ..terms(Order::Every, 10) };
        let (mut source, open) = Source::open(&o.world(), &author, &t, None).unwrap();
        let mut reader = Reader::open(&o.world(), &Expect::of(author.authority()), &open).unwrap();
        let r = Revocation::new(&o.domain, &author, &open).unwrap();
        assert_eq!((r.kind, &r.content[..]), (Kind::Open, source.statement().content));
        assert_eq!(o.learn(&r.frame().unwrap()), Ok(true));
        let mut f = vec![0; source.overhead()];
        source.data(b"", &mut f).unwrap();
        assert_eq!(reader.take(&o.world(), &mut f).map(drop), Err(Refusal::Revoked));
        assert_eq!(Reader::open(&o.world(), &Expect::of(author.authority()), &open).err(), Some(Refusal::Revoked));
    }
}

/// The same for an author that may only sign for a certain time.
#[test]
fn a_stream_ends_with_the_time_window_of_its_author() {
    let mut o = Office::new();
    let window = [100u64.to_be_bytes(), 120u64.to_be_bytes()].concat();
    let author = Limited::new(number(TIME_WINDOW), &window, Box::new(key(ED25519)), |_| Some(Vec::new())).unwrap();
    let (mut source, open) = Source::open(&o.world(), &author, &terms(Order::Every, 10), None).unwrap();
    let mut reader = Reader::open(&o.world(), &Expect::of(author.authority()), &open).unwrap();
    for (now, answer) in [(100, Ok(())), (120, Ok(())), (121, Err(Refusal::NotAllowed))] {
        o.now = now;
        let mut f = vec![0; source.overhead()];
        source.data(b"", &mut f).unwrap();
        assert_eq!(reader.take(&o.world(), &mut f).map(drop), answer, "{now}");
    }
}

/// Nothing is made that could never count.
#[test]
fn what_would_never_count_is_not_made() {
    let o = Office::new();
    let me = key(ED25519);
    let w = o.world();
    let late = Some(Refusal::NotNow);
    for (since, until, fine) in [(0, 99, false), (0, 100, true), (150, 149, false), (150, 150, true)] {
        assert_eq!(Grant::new(&w, &me, b"x", since, until).err(), late.filter(|_| !fine));
        let t = Terms { since, until, ..terms(Order::Every, 9) };
        assert_eq!(Source::open(&w, &me, &t, None).err(), late.filter(|_| !fine));
        assert_eq!(Draft::new(&w, me.authority(), &t, None).err(), late.filter(|_| !fine), "before anybody signs it");
    }
    assert_eq!(Invitation::new(&w, Some(&me), 99, [0; 32], &[]).err(), late);

    // a grant for the author that has ended, or an opening that somebody else signed
    let grant = Grant::new(&World { now: 0, ..w }, &key(P256), me.authority(), 0, 50).unwrap();
    let author = Delegate::new(&grant, Box::new(key(ED25519)));
    assert_eq!(author.err(), Some(Refusal::OtherKey));
    let author = Delegate::new(&grant, Box::new(me)).unwrap();
    assert_eq!(Source::open(&w, &author, &terms(Order::Every, 9), None).err(), late);
    let t = terms(Order::Every, 9);
    let draft = Draft::new(&w, key(ED25519).authority(), &t, None).unwrap();
    let proof = key(ED25519).prove(&draft.statement()).unwrap();
    assert_eq!(draft.open(&w, proof).err(), Some(Refusal::BadSignature));
}

/// Who signed, through everything that an authority can be made of.
#[test]
fn signers() {
    let o = Office::new();
    let w = o.world();
    let keys: Vec<Native> = [ED25519, P256, ED25519, P256, ML_DSA_44].map(key).into();
    let names: Vec<Vec<u8>> = keys.iter().map(|k| k.authority().to_vec()).collect();
    let mut keys = keys.into_iter();
    let mut next = || Box::new(keys.next().unwrap()) as Box<dyn Signer>;
    let (root, a, b, listed) = (next(), next(), next(), next());
    let group = Group::threshold(2, vec![Member::Present(a), Member::Absent(names[4].clone()), Member::Present(b)]);
    let group = group.unwrap();
    let hash = o.modules.hash(number(SHA_256)).unwrap().clone();
    let entries: Vec<&[u8]> = names.iter().map(|n| &n[..]).collect();
    let listed = Listed::new(&*hash, number(SHA_256), &entries, listed).unwrap();

    let s = o.domain.statement(Kind::Message, b"m");
    let ask = |signer: &dyn Signer| {
        let found = w.signers(signer.authority(), &s.digest, &signer.prove(&s).unwrap()).unwrap();
        (found.keys, found.until)
    };
    assert_eq!(ask(&*root), (vec![names[0].clone()], u64::MAX));
    assert_eq!(ask(&group), (vec![names[1].clone(), names[2].clone()], u64::MAX), "in the order of the members");
    assert_eq!(ask(&listed), (vec![names[3].clone()], u64::MAX));

    // from the root to the group, and from the group to the one in the list
    let first = Grant::new(&w, &*root, group.authority(), 0, 500).unwrap();
    let second = Grant::new(&w, &group, listed.authority(), 0, 300).unwrap();
    let chain = Delegate::new(&second, Box::new(listed)).unwrap();
    let chain = Delegate::new(&first, Box::new(chain)).unwrap();
    assert_eq!(chain.authority(), names[0]);
    assert_eq!(ask(&chain), (vec![names[3].clone()], 300), "only who signed this, until the first grant ends");
    let proofs = prove_all(&o.domain, &chain, &[s, o.domain.statement(Kind::Message, b"n")]).unwrap();
    assert_eq!(w.signers(&names[0], &s.digest, &proofs[0]).unwrap().keys, [names[3].clone()]);
    assert!(w.signers(&names[1], &s.digest, &proofs[0]).is_err());

    // the grant that ends first decides, wherever it is
    for ends in [[300, 200], [200, 300]] {
        let members = ends.map(|until| {
            let (from, to) = (key(ED25519), key(P256));
            let grant = Grant::new(&w, &from, to.authority(), 0, until).unwrap();
            Member::Present(Box::new(Delegate::new(&grant, Box::new(to)).unwrap()))
        });
        assert_eq!(ask(&Group::threshold(2, members.into()).unwrap()).1, 200);
    }
}

#[test]
fn a_digest_in_pieces() {
    let mut dice = Dice::new(77);
    let content = dice.bytes(1 << 20);
    for modules in [hapteron_awslc::modules(), hapteron_rustcrypto::modules()] {
        for hash in [SHA_256, SHA_384, SHA_512] {
            let d = modules.domain(number(hash), b"files").unwrap();
            let mut digester = d.digester(Kind::Message);
            let mut rest = &content[..];
            while !rest.is_empty() {
                let (piece, more) = rest.split_at((dice.below(5000)).min(rest.len()));
                digester.add(piece);
                rest = more;
            }
            let digest = digester.finish();
            assert_eq!(digest, d.statement(Kind::Message, &content).digest);
            let signer = key(ED25519);
            let w = World { modules: &modules, domain: &d, now: 0, memory: &Nothing };
            assert_eq!(w.verify(signer.authority(), &digest, &signer.prove_digest(&digest).unwrap()), Ok(()));
            assert_eq!(d.digester(Kind::Open).finish(), d.statement(Kind::Open, b"").digest);
        }
    }
}
