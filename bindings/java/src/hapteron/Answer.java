package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;

/** The source checked an invitation and agreed on a key. An answer is for one stream. */
public final class Answer extends Handle {
    private record Made(MemorySegment pointer, byte[] reader) {}

    private final byte[] reader;

    /** Check an invitation. */
    public Answer(Place place, byte[] invitation) {
        this(make(place, invitation));
    }

    private Answer(Made made) {
        super(Native.ANSWER_FREE, made.pointer);
        reader = made.reader;
    }

    private static Made make(Place place, byte[] invitation) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment h = a.allocate(ADDRESS), out = a.allocate(Native.BYTES);
            Native.check((int) Native.ACCEPT.invokeExact(place.pointer(), Native.view(a, invitation), h, out));
            return new Made(h.get(ADDRESS, 0), Native.take(out));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(place);
        }
    }

    /** Who asked. Look whether it is welcome before you go on. */
    public byte[] reader() {
        return reader;
    }
}
