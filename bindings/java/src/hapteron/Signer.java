package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;

/**
 * Something that speaks for an authority: a {@link Key}, several signers in a {@link Group}, or a class of your own whose key
 * is somewhere else. See {@link #authorityOf} and {@link #proofOf} for that.
 */
public interface Signer {
    /** Who this signer speaks for. */
    byte[] authority();

    /** The proof that this authority authorises this content. */
    byte[] prove(Place place, int kind, byte[] content);

    /** Proofs for many statements of one kind, with one signature if possible. */
    default List<byte[]> proveAll(Place place, int kind, List<byte[]> contents) {
        if (contents.size() < 2) return contents.stream().map(c -> prove(place, kind, c)).toList();
        byte[] list = Native.call((a, out) -> (int) Native.LIST.invokeExact(
            place.pointer(), (byte) kind, Native.views(a, contents), (long) contents.size(), out), place);
        byte[] proof = prove(place, Kind.LIST, list);
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(Native.BYTES, contents.size());
            Native.check((int) Native.LIST_PROOFS.invokeExact(place.pointer(), (byte) kind, Native.views(a, contents),
                (long) contents.size(), Native.view(a, proof), out));
            return List.of(Native.takeAll(out, contents.size()));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(place);
        }
    }

    /** Give one's word to another authority, from one second to another, both included. */
    default Grant grant(Place place, byte[] grantee, Instant since, Instant until) {
        byte[] content = Native.call((a, out) -> (int) Native.GRANT.invokeExact(place.pointer(),
            Native.view(a, authority()), Native.view(a, grantee), Native.seconds(since), Native.seconds(until), out), place);
        return new Grant(authority(), grantee, since, until, prove(place, Kind.GRANT, content), content);
    }

    /**
     * The evidence for {@link Place#revoke}. The kind and the content are those of the statement that began it: {@link
     * Kind#GRANT} and {@link Grant#content}, or {@link Kind#OPEN} and {@link Source#content}.
     */
    default byte[] revocation(Place place, int kind, byte[] content) {
        return prove(place, Kind.REVOKE, place.digest(kind, content));
    }

    /** The evidence for {@link Place#revokeAll}. */
    default byte[] revocationOfAll(Place place) {
        return prove(place, Kind.REVOKE_ALL, Native.call((a, out) -> (int) Native.REVOKE_ALL_CONTENT.invokeExact(
            place.pointer(), Native.view(a, authority()), out), place));
    }

    /** The authority of a key that something else keeps. */
    static byte[] authorityOf(int algorithm, byte[] publicKey) {
        return Native.call((a, out) -> (int) Native.AUTHORITY.invokeExact(algorithm, Native.view(a, publicKey), out));
    }

    /** The proof that a signature of {@link Place#digest} makes. */
    static byte[] proofOf(byte[] signature) {
        return Native.call((a, out) -> (int) Native.PROOF.invokeExact(Native.view(a, signature), out));
    }

    /** The authority of at least `need` of these authorities. */
    static byte[] threshold(int need, byte[]... members) {
        return Native.call((a, out) -> (int) Native.THRESHOLD.invokeExact(
            (byte) need, Native.views(a, List.of(members)), (long) members.length, out));
    }

    /** A member of a {@link Group} that does not take part. This is its authority. */
    static Signer absent(byte[] authority) {
        return new Signer() {
            @Override
            public byte[] authority() {
                return authority;
            }

            @Override
            public byte[] prove(Place place, int kind, byte[] content) {
                return new byte[0];
            }
        };
    }

    /** At least `need` of these together. */
    static Signer group(int need, Signer... members) {
        byte[] authority = threshold(need, Stream.of(members).map(Signer::authority).toArray(byte[][]::new));
        return new Signer() {
            @Override
            public byte[] authority() {
                return authority;
            }

            @Override
            public byte[] prove(Place place, int kind, byte[] content) {
                List<byte[]> parts = Stream.of(members).map(m -> m.prove(place, kind, content)).toList();
                return Native.call((a, out) -> (int) Native.THRESHOLD_PROOF.invokeExact(
                    Native.views(a, parts), (long) parts.size(), out));
            }
        };
    }

    /** The same signer, but for only one kind of statement in one place. */
    default Signer limited(Place place, int only) {
        Signer inner = this;
        byte[] authority = Native.call((a, out) -> (int) Native.LIMITED.invokeExact(
            place.pointer(), (byte) only, Native.view(a, inner.authority()), out), place);
        return new Signer() {
            @Override
            public byte[] authority() {
                return authority;
            }

            @Override
            public byte[] prove(Place place, int kind, byte[] content) {
                byte[] proof = inner.prove(place, kind, content);
                return Native.call((a, out) -> (int) Native.LIMITED_PROOF.invokeExact(
                    Native.view(a, content), Native.view(a, proof), out));
            }
        };
    }

    /**
     * The same signer after it got a grant: it speaks for the grantor. If the grant is `recorded`, the proofs are short, but
     * they convince only places that have recorded it.
     */
    default Signer with(Grant grant, boolean recorded) {
        Signer inner = this;
        return new Signer() {
            @Override
            public byte[] authority() {
                return grant.grantor();
            }

            @Override
            public byte[] prove(Place place, int kind, byte[] content) {
                byte[] proof = inner.prove(place, kind, content), evidence = recorded ? null : grant.evidence();
                return Native.call((a, out) -> (int) Native.GRANTED_PROOF.invokeExact(place.pointer(),
                    Native.view(a, grant.grantee()), Native.seconds(grant.since()), Native.seconds(grant.until()),
                    Native.view(a, evidence), Native.view(a, proof), out), place);
            }
        };
    }
}
