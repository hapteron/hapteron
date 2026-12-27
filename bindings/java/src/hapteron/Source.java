package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.util.ArrayList;
import java.util.List;

/** The sending side of a stream. Send {@link #frame} first. One thread at a time. */
public final class Source extends Handle {
    private record Made(MemorySegment pointer, byte[] content, byte[] frame) {}

    private final Place place;
    private final byte[] content, frame;
    private final int overhead;
    /** Room for the arguments of {@link #data(MemorySegment, MemorySegment)}, so that it need not allocate. */
    private final MemorySegment view = Arena.ofAuto().allocate(Native.BYTES), length = Arena.ofAuto().allocate(JAVA_LONG);

    /** Open a stream. */
    public Source(Place place, Signer author, Terms terms) {
        this(place, make(place, author, terms));
    }

    private Source(Place place, Made made) {
        super(Native.SOURCE_FREE, made.pointer);
        this.place = place;
        content = made.content;
        frame = made.frame;
        try {
            overhead = Math.toIntExact((long) Native.SOURCE_OVERHEAD.invokeExact(pointer()));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        }
    }

    private static Made make(Place place, Signer author, Terms t) {
        MemorySegment answer = t.answer() == null ? MemorySegment.NULL : t.answer().give();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment terms = a.allocate(72, 8), h = a.allocate(ADDRESS), out = a.allocate(Native.BYTES);
            terms.set(JAVA_BYTE, 0, (byte) (t.anyOrder() ? 1 : 0));
            terms.set(JAVA_BYTE, 1, (byte) (t.introduce() ? 1 : 0));
            terms.set(JAVA_INT, 4, t.window());
            Native.view(a, terms, 8, t.audience());
            Native.view(a, terms, 24, t.label());
            Native.view(a, terms, 40, t.signer());
            terms.set(JAVA_LONG, 56, Native.seconds(t.since()));
            terms.set(JAVA_LONG, 64, Native.seconds(t.until()));
            Native.check((int) Native.DRAFT_NEW.invokeExact(
                place.pointer(), Native.view(a, author.authority()), terms, answer, h, out));
            MemorySegment draft = h.get(ADDRESS, 0);
            byte[] content = Native.take(out), proof;
            try {
                proof = author.prove(place, Kind.OPEN, content);
            } catch (Throwable e) {
                Native.DRAFT_FREE.invokeExact(draft);
                throw e;
            }
            Native.check((int) Native.SOURCE_NEW.invokeExact(draft, Native.view(a, proof), h, out));
            return new Made(h.get(ADDRESS, 0), content, Native.take(out));
        } catch (Throwable e) {
            throw Native.unexpected(e);
        } finally {
            Reference.reachabilityFence(place);
        }
    }

    /** The first frame to send. */
    public byte[] frame() {
        return frame;
    }

    /** What {@link Signer#revocation} needs to end the stream, together with {@link Kind#OPEN}. */
    public byte[] content() {
        return content;
    }

    /** What the stream is known by. */
    public byte[] stream() {
        return place.digest(Kind.OPEN, content);
    }

    /** The bytes that a frame needs besides the message. */
    public int overhead() {
        return overhead;
    }

    /** How many messages fit before a checkpoint has to be sent. */
    public long room() {
        try {
            long room = (long) Native.SOURCE_ROOM.invokeExact(pointer());
            return room < 0 ? Long.MAX_VALUE : room;
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /** The frame for a message. Not for streams for everybody in any order. */
    public byte[] data(byte[] message) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(message.length + overhead);
            long n = data(a.allocateFrom(JAVA_BYTE, message), out);
            return out.asSlice(0, n).toArray(JAVA_BYTE);
        }
    }

    /**
     * The same without any allocation: write the frame for `message` to `frame`, and say how long it is. Both segments have
     * to be outside of the heap.
     */
    public long data(MemorySegment message, MemorySegment frame) {
        view.set(ADDRESS, 0, message);
        view.set(JAVA_LONG, 8, message.byteSize());
        try {
            Native.check((int) Native.SOURCE_DATA.invokeExact(pointer(), view, frame, frame.byteSize(), length));
            return length.get(JAVA_LONG, 0);
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /** For streams for everybody in any order: the message can be sent after the next checkpoint. */
    public void add(byte[] message) {
        Native.call((a, out) -> (int) Native.SOURCE_ADD.invokeExact(pointer(), Native.view(a, message)), this);
    }

    /**
     * One signature for everything since the last time. The first frame is the checkpoint, the others are the messages that
     * were added. `last`: nothing follows. If this fails, it can be tried again.
     */
    public List<byte[]> checkpoint(Signer signer, boolean last) {
        byte[] content = cut(last);
        try {
            return confirm(signer.prove(place, Kind.CHECKPOINT, content));
        } catch (Throwable t) {
            putBack();
            throw t;
        }
    }

    /**
     * The first half of {@link #checkpoint}: the content of the statement {@link Kind#CHECKPOINT} that has to be signed. The
     * stream can go on in the meantime.
     */
    public byte[] cut(boolean last) {
        return Native.call((a, out) -> (int) Native.SOURCE_CUT.invokeExact(pointer(), (byte) (last ? 1 : 0), out), this);
    }

    /** The second half of {@link #checkpoint}: the frames to send. */
    public List<byte[]> confirm(byte[] proof) {
        List<byte[]> frames = new ArrayList<>();
        byte[] next = Native.call(
            (a, out) -> (int) Native.SOURCE_CHECKPOINT.invokeExact(pointer(), Native.view(a, proof), out), this);
        while (next.length > 0) {
            frames.add(next);
            next = Native.call((a, out) -> (int) Native.SOURCE_NEXT.invokeExact(pointer(), out), this);
        }
        return frames;
    }

    /** Nobody signed what was cut. The messages wait again. */
    public void putBack() {
        Native.call((a, out) -> (int) Native.SOURCE_PUT_BACK.invokeExact(pointer()), this);
    }

    /** For streams with a key and without checkpoints: nothing follows. */
    public byte[] end() {
        return Native.call((a, out) -> (int) Native.SOURCE_END.invokeExact(pointer(), out), this);
    }
}
