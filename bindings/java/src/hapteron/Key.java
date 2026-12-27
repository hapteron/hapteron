package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.nio.file.Path;
import java.util.List;

/** A private key that the library holds. Many threads can use it at the same time. */
public final class Key extends Handle implements Signer {
    private final byte[] authority;

    private interface Make {
        int run(Arena arena, MemorySegment out) throws Throwable;
    }

    private static MemorySegment make(Make make) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(make.run(arena, out));
            return out.get(ADDRESS, 0);
        } catch (Throwable t) {
            throw Native.unexpected(t);
        }
    }

    private Key(MemorySegment pointer) {
        super(Native.KEY_FREE, pointer);
        authority = Native.call((a, out) -> (int) Native.KEY_AUTHORITY.invokeExact(pointer, out), this);
    }

    /** With a private key from {@link #newPrivate}. */
    public Key(int algorithm, byte[] privateKey) {
        this(make((a, out) -> (int) Native.KEY_NEW.invokeExact(algorithm, Native.view(a, privateKey), out)));
    }

    /** A new private key, to keep in a safe place. */
    public static byte[] newPrivate(int algorithm) {
        return Native.call((a, out) -> (int) Native.KEYGEN.invokeExact(algorithm, out));
    }

    /** A new key that is gone when the program ends. */
    public static Key generate(int algorithm) {
        return new Key(algorithm, newPrivate(algorithm));
    }

    /** A key that a hapterond keeps in another process. */
    public static Key remote(Path socket, String name) {
        // Windows has no such function, so it is looked up only here.
        return new Key(make((a, out) -> (int) Remote.KEY_REMOTE.invokeExact(
            a.allocateFrom(socket.toString()), a.allocateFrom(name), out)));
    }

    private static final class Remote {
        static final java.lang.invoke.MethodHandle KEY_REMOTE = Native.function("hpt_key_remote", ADDRESS, ADDRESS, ADDRESS);
    }

    /**
     * For many threads: what they want to have signed at the same time shares a signature. At most `most` statements wait.
     * This takes the key over.
     */
    public Key shared(Place place, long most) {
        MemorySegment inner = give();
        try {
            return new Key(make((a, out) -> (int) Native.KEY_SHARED.invokeExact(place.pointer(), inner, most, out)));
        } finally {
            Reference.reachabilityFence(place);
        }
    }

    @Override
    public byte[] authority() {
        return authority;
    }

    @Override
    public byte[] prove(Place place, int kind, byte[] content) {
        return Native.call((a, out) -> (int) Native.KEY_PROVE.invokeExact(
            place.pointer(), pointer(), (byte) kind, Native.view(a, content), out), this, place);
    }

    @Override
    public List<byte[]> proveAll(Place place, int kind, List<byte[]> contents) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(Native.BYTES, contents.size());
            Native.check((int) Native.KEY_PROVE_ALL.invokeExact(place.pointer(), pointer(), (byte) kind,
                Native.views(a, contents), (long) contents.size(), out));
            return List.of(Native.takeAll(out, contents.size()));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        } finally {
            Reference.reachabilityFence(this);
            Reference.reachabilityFence(place);
        }
    }
}
