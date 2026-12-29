package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.time.Instant;
import java.util.List;

/** The receiving side of a stream. One thread at a time. */
public final class Reader extends Handle {
    private final byte[] author, stream, label;
    private final List<byte[]> signers;
    private final Instant until;
    private final boolean encrypted;
    private final MemorySegment event = Arena.ofAuto().allocate(Native.EVENT);

    /** Begin to read a stream with its first frame. */
    public Reader(Place place, Expect expect, byte[] frame) {
        super(Native.READER_FREE, make(place, expect, frame));
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(Native.BYTES, 4), end = a.allocate(JAVA_LONG), sealed = a.allocate(JAVA_BYTE);
            MemorySegment second = out.asSlice(16), third = out.asSlice(32), fourth = out.asSlice(48);
            Native.check((int) Native.READER_ABOUT.invokeExact(pointer(), out, second, third, fourth, end, sealed));
            byte[][] all = Native.takeAll(out, 4);
            author = all[0];
            stream = all[1];
            label = all[2];
            signers = Native.split(all[3]);
            until = Native.instant(end, 0);
            encrypted = sealed.get(JAVA_BYTE, 0) == 1;
        } catch (Throwable t) {
            throw Native.unexpected(t);
        }
    }

    private static MemorySegment make(Place place, Expect e, byte[] frame) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment expect = a.allocate(64, 8), out = a.allocate(ADDRESS);
            Native.view(a, expect, 0, e.author());
            Native.view(a, expect, 16, e.authorId());
            Native.view(a, expect, 32, e.me());
            expect.set(ADDRESS, 48, e.invitation() == null ? MemorySegment.NULL : e.invitation().pointer());
            expect.set(JAVA_INT, 56, Native.whole(e.window()));
            expect.set(JAVA_INT, 60, Native.whole(e.keep()));
            Native.check((int) Native.READER_NEW.invokeExact(place.pointer(), expect, Native.view(a, frame), out));
            return out.get(ADDRESS, 0);
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(place);
            Reference.reachabilityFence(e);
        }
    }

    /** The authority that the stream comes from. */
    public byte[] author() {
        return author;
    }

    /** What the stream is known by. */
    public byte[] stream() {
        return stream;
    }

    /** What the author wrote on the stream for the application. */
    public byte[] label() {
        return label;
    }

    /** The keys that signed the opening. See {@link Place.Signers}. */
    public List<byte[]> signers() {
        return signers;
    }

    /** The last second in which the stream counts, which is not after the end of a grant that was used to open it. */
    public Instant until() {
        return until;
    }

    /** Whether messages are encrypted. */
    public boolean encrypted() {
        return encrypted;
    }

    /** Read a frame. */
    public Event take(byte[] frame) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment copy = a.allocateFrom(JAVA_BYTE, frame), message = take(copy);
            return new Event(kind(), position(), message.toArray(JAVA_BYTE));
        }
    }

    /**
     * The same without any copy: the result is the message, and it lies inside `frame`, which has to be outside of the heap. It
     * is overwritten: an encrypted message is decrypted in place. See {@link #kind} and {@link #position}.
     */
    public MemorySegment take(MemorySegment frame) {
        try {
            Native.check((int) Native.READER_TAKE.invokeExact(pointer(), frame, frame.byteSize(), event));
            return frame.asSlice(event.get(JAVA_LONG, 16), event.get(JAVA_LONG, 24));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /** What the last frame was: see {@link Event}. */
    public int kind() {
        return event.get(JAVA_BYTE, 0);
    }

    /** The position of the last message. */
    public long position() {
        return event.get(JAVA_LONG, 8);
    }

    /**
     * Check the checkpoints that arrived. In a stream in order, one signature covers all of them. If one of them is not genuine,
     * this throws {@link Refused}, but the others count all the same.
     */
    public void settle() {
        Native.call((a, out) -> (int) Native.READER_SETTLE.invokeExact(pointer()), this);
    }

    /** In a stream in order, all messages below this position are proven by a signature. */
    public long proven() {
        try {
            return (long) Native.READER_PROVEN.invokeExact(pointer());
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /** The sender said that nothing follows. If it said so with a checkpoint, {@link #settle} has checked it. */
    public boolean ended() {
        try {
            return (byte) Native.READER_ENDED.invokeExact(pointer()) == 1;
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Something that proves one message to others. The checkpoint that covers it has to be among those that are kept. `frame` is
     * null except for streams for everybody in any order.
     */
    public byte[] evidence(long position, byte[] frame) {
        if (position < 0) throw new IllegalArgumentException(position + " is negative");
        return Native.call((a, out) -> (int) Native.READER_EVIDENCE.invokeExact(
            pointer(), position, Native.view(a, frame), out), this);
    }
}
