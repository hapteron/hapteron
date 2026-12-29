package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;

/**
 * {@link Place#digest} for a content that arrives in pieces, for example from a large file: {@link #add} each of them, then
 * {@link #finish}. One thread at a time.
 */
public final class Digester extends Handle {
    public Digester(Place place, int kind) {
        super(Native.DIGESTER_FREE, make(place, kind));
    }

    private static MemorySegment make(Place place, int kind) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(ADDRESS);
            Native.check((int) Native.DIGESTER_NEW.invokeExact(place.pointer(), Native.kind(kind), out));
            return out.get(ADDRESS, 0);
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(place);
        }
    }

    public void add(byte[] piece) {
        Native.call((a, out) -> (int) Native.DIGESTER_ADD.invokeExact(pointer(), Native.view(a, piece)), this);
    }

    /** The digest. */
    public byte[] finish() {
        return Native.call((a, out) -> (int) Native.DIGESTER_FINISH.invokeExact(give(), out), this);
    }
}
