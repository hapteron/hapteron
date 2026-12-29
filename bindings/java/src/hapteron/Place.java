package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

/**
 * Where statements count: a name, the algorithms, the time, and what was revoked. What is signed for one domain does not
 * count in another. Many threads can use a place at the same time.
 */
public final class Place extends Handle {
    /** With SHA-256. Grants and revocations are remembered in memory only. */
    public Place(String domain) {
        this(domain, Algorithm.SHA_256, null);
    }

    /**
     * `store` is a file that remembers grants and revocations, or null. Several programs can use the same file at the same time.
     * What one of them writes, the others know a tenth of a second later.
     */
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

    /** The time that the place uses: that of the clock, unless another one was set. */
    public Instant time() {
        try {
            return Instant.ofEpochSecond((long) Native.PLACE_TIME.invokeExact(pointer()));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /** Use this time instead of the clock. null goes back to the clock. */
    public void setTime(Instant now) {
        long time = now == null ? 0 : Native.seconds(now); // for the library, 0 is the clock
        if (now != null && time == 0) throw new IllegalArgumentException(now + " is too early");
        Native.call((a, out) -> (int) Native.PLACE_SET_TIME.invokeExact(pointer(), time), this);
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

    /** What the signature of a key covers. For a content that arrives in pieces, see {@link Digester}. */
    public byte[] digest(int kind, byte[] content) {
        return Native.call(
            (a, out) -> (int) Native.DIGEST.invokeExact(pointer(), Native.kind(kind), Native.view(a, content), out), this);
    }

    /** Throws {@link Refused} unless this authority authorised this content. */
    public void verify(byte[] authority, int kind, byte[] content, byte[] proof) {
        Native.call((a, out) -> (int) Native.VERIFY.invokeExact(
            pointer(), Native.view(a, authority), Native.kind(kind), Native.view(a, content), Native.view(a, proof)), this);
    }

    /**
     * Who signed.
     *
     * @param keys  the authorities of the keys. With a grant, these are the keys of the grantee
     * @param until the last second in which all grants in the proof count, or null if there are none
     */
    public record Signers(List<byte[]> keys, Instant until) {}

    /** The same as {@link #verify} for a {@link #digest} of a content, and who signed. */
    public Signers verifyDigest(byte[] authority, byte[] digest, byte[] proof) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment keys = a.allocate(Native.BYTES), until = a.allocate(JAVA_LONG);
            Native.check((int) Native.VERIFY_DIGEST.invokeExact(pointer(), Native.view(a, authority),
                Native.view(a, digest), Native.view(a, proof), keys, until));
            boolean grants = until.get(JAVA_LONG, 0) != -1; // without a sign, this is 2^64 - 1
            return new Signers(Native.split(Native.take(keys)), grants ? Native.instant(until, 0) : null);
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(this);
        }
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

    /** Throws {@link Refused} unless this grant counts now. */
    public void checkGrant(byte[] grant) {
        Native.call((a, out) -> (int) Native.CHECK_GRANT.invokeExact(pointer(), Native.view(a, grant)), this);
    }

    /**
     * Check a grant, and remember it until it ends, so that proofs need not contain it. Anybody can make grants, so look at the
     * grantor first if this one comes from a stranger.
     */
    public void record(byte[] grant) {
        Native.call((a, out) -> (int) Native.RECORD.invokeExact(pointer(), Native.view(a, grant)), this);
    }

    /**
     * Check a revocation, and remember it for good. It counts only where this was called, so every place needs it. It does no
     * harm if it arrives twice or late. See {@link Signer#revocation} and {@link Signer#revocationOfAll}.
     *
     * <p>Anybody can revoke what they signed themselves, so look at the {@link Signer#revocationAuthor} first if this one comes
     * from a stranger.
     */
    public void revoke(byte[] revocation) {
        Native.call((a, out) -> (int) Native.REVOKE.invokeExact(pointer(), Native.view(a, revocation)), this);
    }
}
