package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.ref.Reference;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** The functions of hapteron.h. */
final class Native {
    private Native() {}

    /** hpt_bytes and hpt_view. */
    static final StructLayout BYTES = MemoryLayout.structLayout(ADDRESS, JAVA_LONG);
    /** hpt_event. */
    static final StructLayout EVENT = MemoryLayout.structLayout(
        JAVA_BYTE, MemoryLayout.paddingLayout(7), JAVA_LONG, JAVA_LONG, JAVA_LONG);
    /** hpt_header: the length, the type, last, the stream with 8 bytes, and the position. */
    static final StructLayout HEADER = MemoryLayout.structLayout(
        JAVA_INT, JAVA_SHORT, MemoryLayout.sequenceLayout(9, JAVA_BYTE), MemoryLayout.paddingLayout(1), JAVA_LONG);

    private static final Linker LINKER = Linker.nativeLinker();
    private static final SymbolLookup LIBRARY = load();

    private static SymbolLookup load() {
        String path = System.getProperty("hapteron.library", System.getenv("HAPTERON_LIBRARY"));
        return path == null
            ? SymbolLookup.libraryLookup(System.mapLibraryName("hapteron_c"), Arena.global())
            : SymbolLookup.libraryLookup(Path.of(path), Arena.global());
    }

    private static MethodHandle handle(String name, FunctionDescriptor type) {
        return LINKER.downcallHandle(LIBRARY.find(name).orElseThrow(() -> new UnsatisfiedLinkError(name)), type);
    }

    static MethodHandle function(String name, MemoryLayout... arguments) {
        return handle(name, FunctionDescriptor.of(JAVA_INT, arguments));
    }

    private static MethodHandle procedure(String name, MemoryLayout... arguments) {
        return handle(name, FunctionDescriptor.ofVoid(arguments));
    }

    private static final MethodHandle
        REASON = handle("hpt_reason", FunctionDescriptor.of(ADDRESS, JAVA_INT)),
        RELEASE = procedure("hpt_release", BYTES);

    /** hpt_check. */
    private static final FunctionDescriptor CHECK = FunctionDescriptor.of(
        JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG);

    /** What the library calls for an algorithm from {@link Place#withSignature}. Nothing may be thrown into the library. */
    private static int ask(Place.SignatureCheck check, MemorySegment context, MemorySegment key, long keyLength,
                           MemorySegment digest, long digestLength, MemorySegment signature, long signatureLength) {
        try {
            return check.isRight(copy(key, keyLength), copy(digest, digestLength), copy(signature, signatureLength)) ? 1 : 0;
        } catch (Throwable t) {
            return 0;
        }
    }

    private static byte[] copy(MemorySegment pointer, long length) {
        return pointer.reinterpret(length).toArray(JAVA_BYTE);
    }

    /** A function for the library that asks this one. It stays for ever. */
    static MemorySegment function(Place.SignatureCheck check) {
        try {
            MethodType type = CHECK.toMethodType().insertParameterTypes(0, Place.SignatureCheck.class);
            MethodHandle ask = MethodHandles.lookup().findStatic(Native.class, "ask", type);
            return LINKER.upcallStub(MethodHandles.insertArguments(ask, 0, check), CHECK, Arena.global());
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    static final MethodHandle
        FRAME = function("hpt_frame", BYTES, ADDRESS),
        PLACE_NEW = function("hpt_place_new", BYTES, JAVA_INT, ADDRESS, ADDRESS),
        PLACE_FREE = procedure("hpt_place_free", ADDRESS),
        PLACE_TIME = handle("hpt_place_time", FunctionDescriptor.of(JAVA_LONG, ADDRESS)),
        PLACE_SET_TIME = function("hpt_place_set_time", ADDRESS, JAVA_LONG),
        PLACE_WITHOUT = function("hpt_place_without", ADDRESS, JAVA_INT),
        PLACE_WITH_SIGNATURE = function("hpt_place_with_signature", ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS),
        VERIFY = function("hpt_verify", ADDRESS, BYTES, JAVA_BYTE, BYTES, BYTES),
        DIGEST = function("hpt_digest", ADDRESS, JAVA_BYTE, BYTES, ADDRESS),
        VERIFY_DIGEST = function("hpt_verify_digest", ADDRESS, BYTES, BYTES, BYTES, ADDRESS, ADDRESS),
        DIGESTER_NEW = function("hpt_digester_new", ADDRESS, JAVA_BYTE, ADDRESS),
        DIGESTER_ADD = function("hpt_digester_add", ADDRESS, BYTES),
        DIGESTER_FINISH = function("hpt_digester_finish", ADDRESS, ADDRESS),
        DIGESTER_FREE = procedure("hpt_digester_free", ADDRESS),
        LIST = function("hpt_list", ADDRESS, JAVA_BYTE, ADDRESS, JAVA_LONG, ADDRESS),
        LIST_PROOFS = function("hpt_list_proofs", ADDRESS, JAVA_BYTE, ADDRESS, JAVA_LONG, BYTES, ADDRESS),
        KEYGEN = function("hpt_keygen", JAVA_INT, ADDRESS),
        KEY_NEW = function("hpt_key_new", JAVA_INT, BYTES, ADDRESS),
        KEY_OPEN = function("hpt_key_open", ADDRESS, ADDRESS),
        KEY_SHARED = function("hpt_key_shared", ADDRESS, ADDRESS, JAVA_LONG, ADDRESS),
        KEY_FREE = procedure("hpt_key_free", ADDRESS),
        KEY_AUTHORITY = function("hpt_key_authority", ADDRESS, ADDRESS),
        KEY_PROVE = function("hpt_key_prove", ADDRESS, ADDRESS, JAVA_BYTE, BYTES, ADDRESS),
        KEY_PROVE_DIGEST = function("hpt_key_prove_digest", ADDRESS, BYTES, ADDRESS),
        KEY_PROVE_ALL = function("hpt_key_prove_all", ADDRESS, ADDRESS, JAVA_BYTE, ADDRESS, JAVA_LONG, ADDRESS),
        AUTHORITY = function("hpt_authority", JAVA_INT, BYTES, ADDRESS),
        PROOF = function("hpt_proof", BYTES, ADDRESS),
        ID = function("hpt_id", ADDRESS, BYTES, ADDRESS),
        THRESHOLD = function("hpt_threshold", JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS),
        THRESHOLD_PROOF = function("hpt_threshold_proof", ADDRESS, JAVA_LONG, ADDRESS),
        LIMITED = function("hpt_limited", ADDRESS, JAVA_BYTE, BYTES, ADDRESS),
        LIMITED_PROOF = function("hpt_limited_proof", BYTES, BYTES, ADDRESS),
        GRANT = function("hpt_grant", ADDRESS, BYTES, BYTES, JAVA_LONG, JAVA_LONG, ADDRESS, ADDRESS),
        SIGNED = function("hpt_signed", BYTES, BYTES, ADDRESS),
        GRANT_READ = function("hpt_grant_read", BYTES, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS),
        CHECK_GRANT = function("hpt_check_grant", ADDRESS, BYTES),
        GRANTED_PROOF = function("hpt_granted_proof", ADDRESS, BYTES, JAVA_BYTE, BYTES, ADDRESS),
        RECORD = function("hpt_record", ADDRESS, BYTES),
        REVOCATION = function("hpt_revocation", ADDRESS, BYTES, BYTES, ADDRESS, ADDRESS),
        REVOCATION_OF_ALL = function("hpt_revocation_of_all", ADDRESS, BYTES, ADDRESS, ADDRESS),
        REVOKE = function("hpt_revoke", ADDRESS, BYTES),
        REVOCATION_AUTHOR = function("hpt_revocation_author", BYTES, ADDRESS),
        INVITATION_NEW = function(
            "hpt_invitation_new", ADDRESS, BYTES, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS),
        INVITATION_FRAME = function("hpt_invitation_frame", ADDRESS, BYTES, ADDRESS),
        INVITATION_FREE = procedure("hpt_invitation_free", ADDRESS),
        ACCEPT = function("hpt_accept", ADDRESS, BYTES, ADDRESS, ADDRESS),
        ANSWER_FREE = procedure("hpt_answer_free", ADDRESS),
        DRAFT_NEW = function("hpt_draft_new", ADDRESS, BYTES, ADDRESS, ADDRESS, ADDRESS, ADDRESS),
        DRAFT_FREE = procedure("hpt_draft_free", ADDRESS),
        SOURCE_NEW = function("hpt_source_new", ADDRESS, BYTES, ADDRESS, ADDRESS),
        SOURCE_FREE = procedure("hpt_source_free", ADDRESS),
        SOURCE_ABOUT = function("hpt_source_about", ADDRESS, ADDRESS, ADDRESS, ADDRESS),
        SOURCE_OVERHEAD = handle("hpt_source_overhead", FunctionDescriptor.of(JAVA_LONG, ADDRESS)),
        SOURCE_ROOM = handle("hpt_source_room", FunctionDescriptor.of(JAVA_LONG, ADDRESS)),
        SOURCE_DATA = function("hpt_source_data", ADDRESS, BYTES, ADDRESS, JAVA_LONG, ADDRESS),
        SOURCE_ADD = function("hpt_source_add", ADDRESS, BYTES),
        SOURCE_CUT = function("hpt_source_cut", ADDRESS, JAVA_BYTE, ADDRESS),
        SOURCE_CHECKPOINT = function("hpt_source_checkpoint", ADDRESS, BYTES, ADDRESS),
        SOURCE_PUT_BACK = function("hpt_source_put_back", ADDRESS),
        SOURCE_NEXT = function("hpt_source_next", ADDRESS, ADDRESS),
        SOURCE_END = function("hpt_source_end", ADDRESS, ADDRESS),
        READER_NEW = function("hpt_reader_new", ADDRESS, ADDRESS, BYTES, ADDRESS),
        READER_FREE = procedure("hpt_reader_free", ADDRESS),
        READER_ABOUT = function("hpt_reader_about", ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS),
        READER_TAKE = function("hpt_reader_take", ADDRESS, ADDRESS, JAVA_LONG, ADDRESS),
        READER_SETTLE = function("hpt_reader_settle", ADDRESS),
        READER_PROVEN = handle("hpt_reader_proven", FunctionDescriptor.of(JAVA_LONG, ADDRESS)),
        READER_ENDED = handle("hpt_reader_ended", FunctionDescriptor.of(JAVA_BYTE, ADDRESS)),
        READER_EVIDENCE = function("hpt_reader_evidence", ADDRESS, JAVA_LONG, BYTES, ADDRESS),
        CHECK_EVIDENCE = function("hpt_check_evidence", ADDRESS, BYTES, BYTES, BYTES, ADDRESS, ADDRESS, ADDRESS);

    static {
        try {
            int version = (int) handle("hpt_version", FunctionDescriptor.of(JAVA_INT)).invokeExact();
            if (version != 2) throw new UnsatisfiedLinkError("this library has another version of the interface");
        } catch (Throwable t) {
            throw unexpected(t);
        }
    }

    /** One call. Arguments live in the arena, and the result goes into `out`, an hpt_bytes. */
    interface Call {
        int run(Arena arena, MemorySegment out) throws Throwable;
    }

    /** The result of a call. The objects given stay alive until it is over. */
    static byte[] call(Call call, Object... alive) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(BYTES);
            check(call.run(arena, out));
            return take(out);
        } catch (Throwable t) {
            throw unexpected(t);
        } finally {
            Reference.reachabilityFence(alive);
        }
    }

    /** One call that results in a frame that nobody has signed yet, and what has to be signed for it. */
    interface Unsigned {
        int run(Arena arena, MemorySegment frame, MemorySegment content) throws Throwable;
    }

    /** Let the signer sign the content, and add the proof to the frame. */
    static byte[] signed(Place place, Signer signer, int kind, Unsigned call) {
        byte[][] made;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(BYTES, 2);
            check(call.run(arena, out, out.asSlice(16)));
            made = takeAll(out, 2);
        } catch (Throwable t) {
            throw unexpected(t);
        } finally {
            Reference.reachabilityFence(place);
        }
        byte[] proof = signer.prove(place, kind, made[1]);
        return call((a, out) -> (int) SIGNED.invokeExact(view(a, made[0]), view(a, proof), out));
    }

    static RuntimeException unexpected(Throwable t) {
        if (t instanceof RuntimeException e) return e;
        if (t instanceof Error e) throw e;
        return new IllegalStateException(t);
    }

    static void check(int code) {
        if (code != 0) throw new Refused(code);
    }

    static String reason(int code) {
        try {
            MemorySegment text = (MemorySegment) REASON.invokeExact(code);
            return text.reinterpret(1000).getString(0);
        } catch (Throwable t) {
            throw unexpected(t);
        }
    }

    /** Copy the bytes out of an hpt_bytes, and release it. */
    static byte[] take(MemorySegment bytes) throws Throwable {
        long length = bytes.get(JAVA_LONG, 8);
        if (length == 0) return new byte[0];
        byte[] result = bytes.get(ADDRESS, 0).reinterpret(length).toArray(JAVA_BYTE);
        RELEASE.invokeExact(bytes);
        return result;
    }

    static byte[][] takeAll(MemorySegment all, int count) throws Throwable {
        byte[][] result = new byte[count][];
        for (int i = 0; i < count; i++) result[i] = take(all.asSlice(i * BYTES.byteSize(), BYTES));
        return result;
    }

    private static void put(Arena arena, MemorySegment view, byte[] bytes) {
        if (bytes == null || bytes.length == 0) return;
        view.set(ADDRESS, 0, arena.allocateFrom(JAVA_BYTE, bytes));
        view.set(JAVA_LONG, 8, bytes.length);
    }

    static MemorySegment view(Arena arena, byte[] bytes) {
        MemorySegment view = arena.allocate(BYTES);
        put(arena, view, bytes);
        return view;
    }

    static MemorySegment views(Arena arena, List<byte[]> all) {
        MemorySegment views = arena.allocate(BYTES, all.size());
        for (int i = 0; i < all.size(); i++) put(arena, views.asSlice(i * BYTES.byteSize(), BYTES), all.get(i));
        return views;
    }

    static void view(Arena arena, MemorySegment structure, long offset, byte[] bytes) {
        put(arena, structure.asSlice(offset, BYTES), bytes);
    }

    /** The library has numbers without a sign, so a negative one would become a large one. */
    static int whole(int n) {
        if (n < 0) throw new IllegalArgumentException(n + " is negative");
        return n;
    }

    static byte kind(int kind) {
        if (kind < 0 || kind > 255) throw new IllegalArgumentException(kind + " is not a kind of statement");
        return (byte) kind;
    }

    static long seconds(Instant time) {
        long seconds = time.getEpochSecond();
        if (seconds < 0) throw new IllegalArgumentException(time + " is before 1970");
        return seconds;
    }

    /** The time at this place. Other languages can say later ones than Java. */
    static Instant instant(MemorySegment bytes, long offset) {
        return Instant.ofEpochSecond(Math.min(bytes.get(JAVA_LONG, offset), Instant.MAX.getEpochSecond()));
    }

    /** Authorities one after another, each with its length in three bytes in front. */
    static List<byte[]> split(byte[] joined) {
        List<byte[]> parts = new ArrayList<>();
        for (int at = 0; at < joined.length; ) {
            int length = (joined[at] & 0xff) << 16 | (joined[at + 1] & 0xff) << 8 | joined[at + 2] & 0xff;
            parts.add(Arrays.copyOfRange(joined, at + 3, at + 3 + length));
            at += 3 + length;
        }
        return List.copyOf(parts);
    }
}
