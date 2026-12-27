package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;

/**
 * Where statements count: a name, the algorithms, the time, and what was revoked. What is signed for one domain does not
 * count in another. Many threads can use a place at the same time.
 */
public final class Place extends Handle {
    /** With SHA-256. Grants and revocations are remembered in memory only. */
    public Place(String domain) {
        this(domain, Algorithm.SHA_256, null);
    }

    /** `store` is a file that remembers grants and revocations, or null. */
    public Place(String domain, int hash, Path store) {
        super(Native.PLACE_FREE, make(domain, hash, store));
    }

    private static MemorySegment make(String domain, int hash, Path store) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS), name = Native.view(arena, domain.getBytes(StandardCharsets.UTF_8));
            MemorySegment file = store == null ? MemorySegment.NULL : arena.allocateFrom(store.toString());
            Native.check((int) Native.PLACE_NEW.invokeExact(name, hash, file, out));
            return out.get(ADDRESS, 0);
        } catch (Throwable t) {
            throw Native.unexpected(t);
        }
    }

    /** Use this time instead of the clock. null goes back to the clock. */
    public void setTime(Instant now) {
        try {
            Native.PLACE_SET_TIME.invokeExact(pointer(), Native.seconds(now));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /** This algorithm does not count here any more. Call this before the place is used for anything else. */
    public Place without(int algorithm) {
        Native.call((arena, out) -> (int) Native.PLACE_WITHOUT.invokeExact(pointer(), algorithm), this);
        return this;
    }

    /** Whether a signature is right. Many threads may ask at the same time. An exception counts as a no. */
    @FunctionalInterface
    public interface SignatureCheck {
        boolean isRight(byte[] publicKey, byte[] digest, byte[] signature) throws Exception;
    }

    /**
     * A signature algorithm that the library does not have. The number is up to you: those below -65536 are for private use.
     * Call this before the place is used for anything else.
     */
    public Place withSignature(int algorithm, SignatureCheck check) {
        MemorySegment function = Native.function(check), nothing = MemorySegment.NULL;
        Native.call((a, out) -> (int) Native.PLACE_WITH_SIGNATURE.invokeExact(
            pointer(), algorithm, function, nothing, nothing), this);
        return this;
    }

    /** The hash of an authority, which is always short. */
    public byte[] id(byte[] authority) {
        return Native.call((a, out) -> (int) Native.ID.invokeExact(pointer(), Native.view(a, authority), out), this);
    }

    /** What the signature of a key covers. */
    public byte[] digest(int kind, byte[] content) {
        return Native.call(
            (a, out) -> (int) Native.DIGEST.invokeExact(pointer(), (byte) kind, Native.view(a, content), out), this);
    }

    /** Throws {@link Refused} unless this authority authorised this content. */
    public void verify(byte[] authority, int kind, byte[] content, byte[] proof) {
        Native.call((a, out) -> (int) Native.VERIFY.invokeExact(
            pointer(), Native.view(a, authority), (byte) kind, Native.view(a, content), Native.view(a, proof)), this);
    }

    /** What evidence proves: the message has this position in this stream. */
    public record Shown(long position, byte[] stream, byte[] label) {}

    /** Throws {@link Refused} unless this was a message of a stream of this author. */
    public Shown checkEvidence(byte[] author, byte[] message, byte[] evidence) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment position = a.allocate(JAVA_LONG), stream = a.allocate(Native.BYTES), label = a.allocate(Native.BYTES);
            Native.check((int) Native.CHECK_EVIDENCE.invokeExact(pointer(), Native.view(a, author),
                Native.view(a, message), Native.view(a, evidence), position, stream, label));
            return new Shown(position.get(JAVA_LONG, 0), Native.take(stream), Native.take(label));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /** Remember a grant, so that proofs need not show it any more. */
    public void record(Grant g) {
        Native.call((a, out) -> (int) Native.RECORD.invokeExact(pointer(), Native.view(a, g.grantor()),
            Native.view(a, g.grantee()), Native.seconds(g.since()), Native.seconds(g.until()),
            Native.view(a, g.evidence())), this);
    }

    /** End a grant or a stream for good. See {@link Signer#revocation}. */
    public void revoke(byte[] author, int kind, byte[] content, byte[] evidence) {
        Native.call((a, out) -> (int) Native.REVOKE.invokeExact(pointer(), Native.view(a, author), (byte) kind,
            Native.view(a, content), Native.view(a, evidence)), this);
    }

    /** End everything that this author signed so far. See {@link Signer#revocationOfAll}. */
    public void revokeAll(byte[] author, byte[] evidence) {
        Native.call((a, out) -> (int) Native.REVOKE_ALL.invokeExact(
            pointer(), Native.view(a, author), Native.view(a, evidence)), this);
    }
}
