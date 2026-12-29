use alloc::{boxed::Box, sync::Arc, vec::Vec};

use crate::{Digest, Domain, Grant, Id, Kind, Refusal, Statement, Tree, authority, proofs};

/// Something that can speak for an authority: a key in memory, in another process, in a security module, or several of
/// these together.
///
/// It gets the whole statement and not just a digest, so that it can see what it signs.
pub trait Signer: Send + Sync {
    /// The authority that the proofs are for.
    fn authority(&self) -> &[u8];
    /// A proof that the authority authorised this statement.
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal>;
}

impl<S: Signer + ?Sized> Signer for Arc<S> {
    fn authority(&self) -> &[u8] {
        (**self).authority()
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        (**self).prove(statement)
    }
}

impl<S: Signer + ?Sized> Signer for Box<S> {
    fn authority(&self) -> &[u8] {
        (**self).authority()
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        (**self).prove(statement)
    }
}

type SignFn = dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync;
type WitnessFn = dyn Fn(&Statement<'_>) -> Option<Vec<u8>> + Send + Sync;

/// One key. `sign` turns a digest into a signature.
pub struct Native {
    authority: Vec<u8>,
    sign: Box<SignFn>,
}

impl Native {
    /// The holder of the key `public` for the algorithm `id`.
    pub fn new(
        id: Id<'_>,
        public: &[u8],
        sign: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> Result<Self, Refusal> {
        Ok(Native { authority: authority::key(id, public)?, sign: Box::new(sign) })
    }

    /// A proof for a statement of which only the digest is at hand: see [`Domain::digester`]. Other signers do not have
    /// this, because they have to see what they sign.
    pub fn prove_digest(&self, digest: &Digest) -> Result<Vec<u8>, Refusal> {
        (self.sign)(digest).map(|signature| proofs::key(&signature)).ok_or(Refusal::NotSigned)
    }
}

impl Signer for Native {
    fn authority(&self) -> &[u8] {
        &self.authority
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        self.prove_digest(&statement.digest)
    }
}

/// Several members of a threshold.
pub struct Group {
    authority: Vec<u8>,
    members: Vec<Option<Box<dyn Signer>>>,
}

/// One of a [`Group`].
pub enum Member {
    /// It signs.
    Present(Box<dyn Signer>),
    /// It does not take part. This is its authority.
    Absent(Vec<u8>),
}

impl Member {
    fn authority(&self) -> &[u8] {
        match self {
            Member::Present(s) => s.authority(),
            Member::Absent(a) => a,
        }
    }
}

impl Group {
    /// All of these have to sign. This is the usual way to combine a classical and a post-quantum algorithm.
    pub fn all(members: Vec<Box<dyn Signer>>) -> Result<Self, Refusal> {
        let need = u8::try_from(members.len()).map_err(|_| Refusal::TooLong)?;
        Self::threshold(need, members.into_iter().map(Member::Present).collect())
    }

    /// At least `need` of these.
    pub fn threshold(need: u8, members: Vec<Member>) -> Result<Self, Refusal> {
        let names: Vec<&[u8]> = members.iter().map(Member::authority).collect();
        let authority = authority::threshold(need, &names)?;
        let signer = |m| if let Member::Present(s) = m { Some(s) } else { None };
        let members: Vec<_> = members.into_iter().map(signer).collect();
        if members.iter().flatten().count() < usize::from(need) {
            return Err(Refusal::TooFew);
        }
        Ok(Group { authority, members })
    }
}

impl Signer for Group {
    fn authority(&self) -> &[u8] {
        &self.authority
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        let prove = |m: &Option<Box<dyn Signer>>| m.as_ref().map_or(Ok(Vec::new()), |s| s.prove(statement));
        let parts = self.members.iter().map(prove).collect::<Result<Vec<_>, _>>()?;
        proofs::threshold(&parts.iter().map(|p| &p[..]).collect::<Vec<_>>())
    }
}

/// An authority under a limit.
pub struct Limited {
    authority: Vec<u8>,
    inner: Box<dyn Signer>,
    witness: Box<WitnessFn>,
}

impl Limited {
    /// `witness` shows that a statement stays within the limit, or refuses.
    pub fn new(
        id: Id<'_>,
        params: &[u8],
        inner: Box<dyn Signer>,
        witness: impl Fn(&Statement<'_>) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> Result<Self, Refusal> {
        let authority = authority::restrict(id, params, inner.authority())?;
        Ok(Limited { authority, inner, witness: Box::new(witness) })
    }

    /// Only statements of one kind in one domain, for example only checkpoints. `hash` names the hash function of the
    /// domain.
    pub fn to_kind(domain: &Domain, hash: Id<'_>, kind: Kind, inner: Box<dyn Signer>) -> Result<Self, Refusal> {
        let authority = authority::restrict_to_kind(domain, hash, kind, inner.authority())?;
        let witness = move |s: &Statement<'_>| (s.kind == kind).then(|| s.content.to_vec());
        Ok(Limited { authority, inner, witness: Box::new(witness) })
    }
}

impl Signer for Limited {
    fn authority(&self) -> &[u8] {
        &self.authority
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        let witness = (self.witness)(statement).ok_or(Refusal::NotAllowed)?;
        proofs::restrict(&witness, &self.inner.prove(statement)?)
    }
}

/// An authority that may sign for a grantor. Its proofs are proofs of the grantor.
pub struct Delegate {
    grant: Grant,
    grantee: Box<dyn Signer>,
    /// The verifiers have recorded the grant. This is the hash of the grantee.
    recorded: Option<Digest>,
}

impl Delegate {
    /// Every proof shows the grant, so that everybody can check it.
    pub fn new(grant: &Grant, grantee: Box<dyn Signer>) -> Result<Self, Refusal> {
        if grantee.authority() != grant.grantee {
            return Err(Refusal::OtherKey);
        }
        Ok(Delegate { grant: grant.clone(), grantee, recorded: None })
    }

    /// The proofs are much shorter, but count only where the grant was [recorded](crate::World::record).
    pub fn recorded(domain: &Domain, grant: &Grant, grantee: Box<dyn Signer>) -> Result<Self, Refusal> {
        Ok(Delegate { recorded: Some(domain.id(&grant.grantee)), ..Self::new(grant, grantee)? })
    }
}

impl Signer for Delegate {
    fn authority(&self) -> &[u8] {
        &self.grant.grantor
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        let proof = self.grantee.prove(statement)?;
        match &self.recorded {
            None => proofs::granted(&self.grant, &proof),
            Some(grantee) => Ok(proofs::recorded(grantee, self.grant.since, self.grant.until, &proof)),
        }
    }
}

/// One authority out of a list. The proofs are for the list and show only this entry.
pub struct Listed {
    authority: Vec<u8>,
    member: Box<dyn Signer>,
    tree: Tree,
    index: usize,
}

impl Listed {
    /// `hash` is the hash function of the list, `id` its name, and `list` holds all the authorities in it.
    pub fn new(hash: &dyn crate::Hash, id: Id<'_>, list: &[&[u8]], member: Box<dyn Signer>) -> Result<Self, Refusal> {
        let index = list.iter().position(|a| *a == member.authority()).ok_or(Refusal::NotInList)?;
        let tree = Tree::new(hash, list);
        Ok(Listed { authority: authority::list(id, &tree.root())?, member, tree, index })
    }
}

impl Signer for Listed {
    fn authority(&self) -> &[u8] {
        &self.authority
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        proofs::list(&self.tree, self.index, self.member.authority(), &self.member.prove(statement)?)
    }
}

/// Many statements that one signature proves. This is for a signer that is somewhere else: see [`prove_all`] for others.
pub struct Bundle {
    tree: Tree,
    root: Digest,
    digest: Digest,
    count: usize,
}

impl Bundle {
    /// Put these together.
    pub fn new(domain: &Domain, statements: &[Statement<'_>]) -> Self {
        let digests: Vec<&[u8]> = statements.iter().map(|s| &s.digest[..]).collect();
        let tree = Tree::new(domain.hash(), &digests);
        let root = tree.root();
        Bundle { tree, root, digest: domain.statement(Kind::List, &root).digest, count: statements.len() }
    }

    /// What has to be signed instead of the statements themselves.
    pub fn statement(&self) -> Statement<'_> {
        Statement { kind: Kind::List, content: &self.root, digest: self.digest }
    }

    /// The proofs of the statements in their order. `proof` is the one for [`statement`](Bundle::statement).
    pub fn proofs(&self, proof: &[u8]) -> Vec<Vec<u8>> {
        (0..self.count).map(|i| [&proofs::way(3, &self.tree, i), proof].concat()).collect()
    }
}

/// Proofs for many statements with a single signature.
///
/// Give it whatever is waiting at the moment. With one statement this is the same as [`Signer::prove`]. With more, the
/// signer signs their list, and each proof is longer by one hash for each doubling.
pub fn prove_all(domain: &Domain, signer: &dyn Signer, statements: &[Statement<'_>]) -> Result<Vec<Vec<u8>>, Refusal> {
    if let [one] = statements {
        return Ok(alloc::vec![signer.prove(one)?]);
    }
    let bundle = Bundle::new(domain, statements);
    Ok(bundle.proofs(&signer.prove(&bundle.statement())?))
}
