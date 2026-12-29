package hapteron;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.Arrays;

/**
 * What a frame is. Only messages and checkpoints have `last`, `stream` and `position`.
 *
 * @param length   of the whole frame, in bytes
 * @param type     one of the constants
 * @param last     the sender says that nothing follows
 * @param stream   the first bytes of {@link Reader#stream}
 * @param position of the message, or of the first message that the checkpoint covers
 */
public record Header(long length, int type, boolean last, byte[] stream, long position) {
    /** The types of frames. */
    public static final int INVITATION = 1, OPENING = 2, MESSAGE = 3, CHECKPOINT = 4, EVIDENCE = 5, GRANT = 6, REVOCATION = 7;

    /**
     * What the next frame is, or null if fewer than 8 bytes of it are there. `data` may end before the frame does, or go on
     * after it: `length` says how to take the frame out of what arrives over a connection. `stream` and `position` need the
     * first 24 bytes. This checks nothing.
     */
    public static Header read(byte[] data) {
        byte[] begin = Arrays.copyOf(data, Math.min(data.length, 24));
        try (Arena a = Arena.ofConfined()) {
            MemorySegment h = a.allocate(Native.HEADER);
            Native.check((int) Native.FRAME.invokeExact(Native.view(a, begin), h));
            long length = Integer.toUnsignedLong(h.get(JAVA_INT, 0));
            if (length == 0) return null;
            int type = Short.toUnsignedInt(h.get(JAVA_SHORT, 4));
            boolean more = begin.length == 24 && (type == MESSAGE || type == CHECKPOINT);
            byte[] stream = more ? h.asSlice(7, 8).toArray(JAVA_BYTE) : new byte[0];
            return new Header(length, type, h.get(JAVA_BYTE, 6) == 1, stream, h.get(JAVA_LONG, 16));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        }
    }
}
