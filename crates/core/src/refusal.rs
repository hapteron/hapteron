use core::fmt;

/// Why something was not accepted. Every refusal has exactly one reason, so that it can be counted and explained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u16)]
pub enum Refusal {
    /// The bytes do not follow the format.
    Malformed = 1,
    /// A part is longer than the format allows.
    TooLong = 2,
    /// More than 16 levels of nesting.
    TooDeep = 3,
    /// No module goes by this number or name.
    UnknownModule = 4,
    /// An authority that anybody or nobody could satisfy, such as three out of two.
    WrongForm = 5,
    /// A key does not have the form that its algorithm needs.
    BadKey = 6,

    /// A signature is not valid: it was made with another key, for another domain or statement, or it was changed.
    BadSignature = 10,
    /// A restriction does not allow this.
    NotAllowed = 12,
    /// Fewer members took part than are needed.
    TooFew = 13,
    /// The hashes do not lead to the root.
    NotInList = 14,
    /// An authority was named by its hash, and nobody here knows it.
    UnknownAuthority = 15,

    /// Only the authority itself can do this, not one that may sign for it.
    NotDirect = 20,
    /// Too early or too late for a grant, a stream or an invitation.
    NotNow = 21,
    /// The grant or the stream was revoked.
    Revoked = 22,
    /// The grant is not recorded here.
    NotRecorded = 23,

    /// The stream was opened by somebody else.
    OtherAuthor = 30,
    /// The stream is meant for another reader.
    OtherReader = 31,
    /// The stream does not answer the invitation of this reader.
    OtherInvitation = 32,
    /// The author has ended all grants and streams of this epoch.
    OldEpoch = 33,
    /// The frame belongs to another stream.
    OtherStream = 34,
    /// There is no key for the tags, or no way to agree on one.
    NoKey = 35,
    /// A source encrypts only for a reader that says who it is.
    Anonymous = 36,
    /// The source wants more messages to wait for a checkpoint than this reader allows.
    WindowTooLarge = 37,
    /// The operation does not fit this kind of stream.
    NotThisKind = 38,
    /// The author has ended an epoch, and nobody told this verifier.
    NewEpoch = 39,

    /// The tag is not valid.
    BadTag = 40,
    /// A message is missing, or this one comes too early.
    OutOfOrder = 41,
    /// This was already read.
    Repeated = 42,
    /// Nothing follows after the end.
    Ended = 43,
    /// The checkpoint does not say what the reader computed.
    OtherHistory = 44,
    /// No checkpoint covers this position.
    NoCheckpoint = 45,
    /// Too many messages are waiting for a checkpoint.
    CheckpointDue = 46,
    /// There is nothing to sign.
    NothingNew = 47,
    /// This came so late that nobody can tell whether it was read before.
    TooLate = 48,

    /// The signer did not sign.
    NotSigned = 50,
    /// The output buffer is too small.
    NoSpace = 51,
    /// Too much is waiting already.
    Busy = 52,
    /// Whoever should have answered is gone.
    Gone = 53,
    /// The signer works for another domain.
    OtherPlace = 54,
    /// This is not the key that was expected.
    OtherKey = 55,
}

impl Refusal {
    /// A number that stays the same between versions.
    pub fn code(self) -> u16 {
        self as u16
    }

    /// From its number.
    pub fn new(code: u16) -> Option<Self> {
        Self::ALL.iter().copied().find(|r| r.code() == code)
    }

    /// All reasons, for counters.
    pub const ALL: &'static [Refusal] = &[
        Refusal::Malformed,
        Refusal::TooLong,
        Refusal::TooDeep,
        Refusal::UnknownModule,
        Refusal::WrongForm,
        Refusal::BadKey,
        Refusal::BadSignature,
        Refusal::NotAllowed,
        Refusal::TooFew,
        Refusal::NotInList,
        Refusal::UnknownAuthority,
        Refusal::NotDirect,
        Refusal::NotNow,
        Refusal::Revoked,
        Refusal::NotRecorded,
        Refusal::OtherAuthor,
        Refusal::OtherReader,
        Refusal::OtherInvitation,
        Refusal::OldEpoch,
        Refusal::OtherStream,
        Refusal::NoKey,
        Refusal::Anonymous,
        Refusal::WindowTooLarge,
        Refusal::NotThisKind,
        Refusal::NewEpoch,
        Refusal::BadTag,
        Refusal::OutOfOrder,
        Refusal::Repeated,
        Refusal::Ended,
        Refusal::OtherHistory,
        Refusal::NoCheckpoint,
        Refusal::CheckpointDue,
        Refusal::NothingNew,
        Refusal::TooLate,
        Refusal::NotSigned,
        Refusal::NoSpace,
        Refusal::Busy,
        Refusal::Gone,
        Refusal::OtherPlace,
        Refusal::OtherKey,
    ];
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refusal::Malformed => "malformed bytes",
            Refusal::TooLong => "a part is too long",
            Refusal::TooDeep => "nested too deeply",
            Refusal::UnknownModule => "unknown algorithm",
            Refusal::WrongForm => "an authority that anybody or nobody could satisfy",
            Refusal::BadKey => "not a key for this algorithm",
            Refusal::BadSignature => "invalid signature",
            Refusal::NotAllowed => "outside a restriction",
            Refusal::TooFew => "too few members took part",
            Refusal::NotInList => "not in the list",
            Refusal::UnknownAuthority => "unknown authority",
            Refusal::NotDirect => "the authority itself has to do this",
            Refusal::NotNow => "too early or too late",
            Refusal::Revoked => "revoked",
            Refusal::NotRecorded => "not recorded",
            Refusal::OtherAuthor => "opened by somebody else",
            Refusal::OtherReader => "meant for another reader",
            Refusal::OtherInvitation => "answers another invitation",
            Refusal::OldEpoch => "the author has ended all grants and streams of this epoch",
            Refusal::OtherStream => "belongs to another stream",
            Refusal::NoKey => "no key for the tags",
            Refusal::Anonymous => "the reader did not say who it is",
            Refusal::WindowTooLarge => "the window is larger than allowed",
            Refusal::NotThisKind => "not possible with this kind of stream",
            Refusal::NewEpoch => "the author has ended an epoch, and nobody told this place",
            Refusal::BadTag => "invalid tag",
            Refusal::OutOfOrder => "out of order",
            Refusal::Repeated => "already read",
            Refusal::Ended => "the stream has ended",
            Refusal::OtherHistory => "the checkpoint does not match what was read",
            Refusal::NoCheckpoint => "no checkpoint covers this message",
            Refusal::CheckpointDue => "too many messages are waiting for a checkpoint",
            Refusal::NothingNew => "nothing to sign",
            Refusal::TooLate => "too late to tell whether it was read",
            Refusal::NotSigned => "the signer did not sign",
            Refusal::NoSpace => "the buffer is too small",
            Refusal::Busy => "too much is waiting already",
            Refusal::Gone => "whoever should have answered is gone",
            Refusal::OtherPlace => "the signer works for another place",
            Refusal::OtherKey => "not the key that was expected",
        })
    }
}

impl core::error::Error for Refusal {}
