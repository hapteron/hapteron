package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.time.Instant;
import java.util.Arrays;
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
            place.pointer(), Native.kind(kind), Native.views(a, contents), (long) contents.size(), out), place);
        byte[] proof = prove(place, Kind.LIST, list);
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(Native.BYTES, contents.size());
            Native.check((int) Native.LIST_PROOFS.invokeExact(place.pointer(), Native.kind(kind), Native.views(a, contents),
                (long) contents.size(), Native.view(a, proof), out));
            return List.of(Native.takeAll(out, contents.size()));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(place);
        }
    }

    /**
     * Let another authority sign for this one, from one second to another, both included. Let the grant begin some minutes ago,
     * because clocks differ. The result is a byte string, to be stored and sent. {@link Grant#read} says what it contains.
     */
    default byte[] grant(Place place, byte[] grantee, Instant since, Instant until) {
        long from = Native.seconds(since), to = Native.seconds(until);
        return Native.signed(place, this, Kind.GRANT, (a, grant, content) -> (int) Native.GRANT.invokeExact(
            place.pointer(), Native.view(a, authority()), Native.view(a, grantee), from, to, grant, content));
    }

    /**
     * End a grant that this signer made, or a stream. `frame` is the grant, or the first frame of the stream. The result is for
     * {@link Place#revoke}.
     */
    default byte[] revocation(Place place, byte[] frame) {
        return Native.signed(place, this, Kind.REVOKE, (a, revocation, request) -> (int) Native.REVOCATION.invokeExact(
            place.pointer(), Native.view(a, authority()), Native.view(a, frame), revocation, request));
    }

    /**
     * End every grant and every stream that this signer made so far. The result is for {@link Place#revoke}.
     *
     * <p>Single messages that it signed go on to count: whoever does not want that has to stop trusting the author.
     *
     * <p>Give the result to the place of the author as well, and let that one have a store. Otherwise the author goes on to make
     * grants and streams that all others refuse with {@link Refused#OLD_EPOCH}.
     */
    default byte[] revocationOfAll(Place place) {
        return Native.signed(place, this, Kind.REVOKE_ALL, (a, revocation, request) ->
            (int) Native.REVOCATION_OF_ALL.invokeExact(place.pointer(), Native.view(a, authority()), revocation, request));
    }

    /** Whose revocation this is. This does not check it. */
    static byte[] revocationAuthor(byte[] revocation) {
        return Native.call((a, out) -> (int) Native.REVOCATION_AUTHOR.invokeExact(Native.view(a, revocation), out));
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
            Native.whole(need), Native.views(a, List.of(members)), (long) members.length, out));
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
            place.pointer(), Native.kind(only), Native.view(a, inner.authority()), out), place);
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
     * The proof of the grantee and the grant together are a proof of the grantor. If it is for places that have `recorded` the
     * grant, the result is short, because it does not contain the grant.
     */
    static byte[] grantedProof(Place place, byte[] grant, byte[] proof, boolean recorded) {
        return Native.call((a, out) -> (int) Native.GRANTED_PROOF.invokeExact(place.pointer(),
            Native.view(a, grant), (byte) (recorded ? 1 : 0), Native.view(a, proof), out), place);
    }

    /** The same signer after it got a grant: it signs for the grantor. For `recorded`, see {@link #grantedProof}. */
    default Signer with(byte[] grant, boolean recorded) {
        Signer inner = this;
        Grant what = Grant.read(grant);
        if (!Arrays.equals(what.grantee(), inner.authority())) throw new Refused(Refused.OTHER_KEY);
        return new Signer() {
            @Override
            public byte[] authority() {
                return what.grantor();
            }

            @Override
            public byte[] prove(Place place, int kind, byte[] content) {
                return grantedProof(place, grant, inner.prove(place, kind, content), recorded);
            }
        };
    }
}
