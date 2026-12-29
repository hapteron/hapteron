package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.time.Instant;

/** A reader asks for a stream. Send {@link #frame} to the source. */
public final class Invitation extends Handle {
    /** One way to protect the messages of a stream. */
    public record Offer(int seal, int agreement) {}

    private record Made(MemorySegment pointer, byte[] content) {}

    private static final Offer[] USUAL = {new Offer(Algorithm.AES_256_GCM, Algorithm.X_WING)}, NONE = {};

    private final byte[] frame;

    /**
     * An invitation counts until `until`, or for ten minutes if this is null: the clock of the source may be ahead. The best offer
     * comes first. If none is named, it is AES-256-GCM with X-Wing. `me` may be null, but nobody encrypts for a reader that does
     * not say who it is.
     */
    public Invitation(Place place, Signer me, Instant until, Offer... offers) {
        this(place, me, make(place, me, until, offers.length == 0 ? USUAL : offers));
    }

    /** Ask for a stream without a key: nothing is encrypted, the stream is just a new one. */
    public static Invitation withoutKey(Place place, Signer me, Instant until) {
        return new Invitation(place, me, make(place, me, until, NONE));
    }

    private Invitation(Place place, Signer me, Made made) {
        super(Native.INVITATION_FREE, made.pointer);
        byte[] proof = me == null ? null : me.prove(place, Kind.INVITE, made.content);
        frame = Native.call(
            (a, out) -> (int) Native.INVITATION_FRAME.invokeExact(pointer(), Native.view(a, proof), out), this);
    }

    private static Made make(Place place, Signer me, Instant until, Offer[] offers) {
        long end = Native.seconds(until == null ? place.time().plusSeconds(600) : until);
        try (Arena a = Arena.ofConfined()) {
            MemorySegment pairs = a.allocate(8L * offers.length + 8, 4), h = a.allocate(ADDRESS), out = a.allocate(Native.BYTES);
            for (int i = 0; i < offers.length; i++) {
                pairs.setAtIndex(JAVA_INT, 2L * i, offers[i].seal);
                pairs.setAtIndex(JAVA_INT, 2L * i + 1, offers[i].agreement);
            }
            Native.check((int) Native.INVITATION_NEW.invokeExact(place.pointer(),
                Native.view(a, me == null ? null : me.authority()), end, pairs, (long) offers.length, h, out));
            return new Made(h.get(ADDRESS, 0), Native.take(out));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(place);
        }
    }

    /** What to send to the source. */
    public byte[] frame() {
        return frame;
    }
}
