package hapteron;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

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
import java.util.List;

/** The functions of hapteron.h. */
final class Native {
    private Native() {}

    /** hpt_bytes and hpt_view. */
    static final StructLayout BYTES = MemoryLayout.structLayout(ADDRESS, JAVA_LONG);
    /** hpt_event. */
    static final StructLayout EVENT = MemoryLayout.structLayout(
        JAVA_BYTE, MemoryLayout.paddingLayout(7), JAVA_LONG, JAVA_LONG, JAVA_LONG);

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
        PLACE_NEW = function("hpt_place_new", BYTES, JAVA_INT, ADDRESS, ADDRESS),
        PLACE_FREE = procedure("hpt_place_free", ADDRESS),
        PLACE_SET_TIME = procedure("hpt_place_set_time", ADDRESS, JAVA_LONG),
        PLACE_WITHOUT = function("hpt_place_without", ADDRESS, JAVA_INT),
        PLACE_WITH_SIGNATURE = function("hpt_place_with_signature", ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS),
        VERIFY = function("hpt_verify", ADDRESS, BYTES, JAVA_BYTE, BYTES, BYTES),
        DIGEST = function("hpt_digest", ADDRESS, JAVA_BYTE, BYTES, ADDRESS),
        LIST = function("hpt_list", ADDRESS, JAVA_BYTE, ADDRESS, JAVA_LONG, ADDRESS),
        LIST_PROOFS = function("hpt_list_proofs", ADDRESS, JAVA_BYTE, ADDRESS, JAVA_LONG, BYTES, ADDRESS),
        KEYGEN = function("hpt_keygen", JAVA_INT, ADDRESS),
        KEY_NEW = function("hpt_key_new", JAVA_INT, BYTES, ADDRESS),
        KEY_SHARED = function("hpt_key_shared", ADDRESS, ADDRESS, JAVA_LONG, ADDRESS),
        KEY_FREE = procedure("hpt_key_free", ADDRESS),
        KEY_AUTHORITY = function("hpt_key_authority", ADDRESS, ADDRESS),
        KEY_PROVE = function("hpt_key_prove", ADDRESS, ADDRESS, JAVA_BYTE, BYTES, ADDRESS),
        KEY_PROVE_ALL = function("hpt_key_prove_all", ADDRESS, ADDRESS, JAVA_BYTE, ADDRESS, JAVA_LONG, ADDRESS),
        AUTHORITY = function("hpt_authority", JAVA_INT, BYTES, ADDRESS),
        PROOF = function("hpt_proof", BYTES, ADDRESS),
        ID = function("hpt_id", ADDRESS, BYTES, ADDRESS),
        THRESHOLD = function("hpt_threshold", JAVA_BYTE, ADDRESS, JAVA_LONG, ADDRESS),
        THRESHOLD_PROOF = function("hpt_threshold_proof", ADDRESS, JAVA_LONG, ADDRESS),
        LIMITED = function("hpt_limited", ADDRESS, JAVA_BYTE, BYTES, ADDRESS),
        LIMITED_PROOF = function("hpt_limited_proof", BYTES, BYTES, ADDRESS),
        GRANT = function("hpt_grant", ADDRESS, BYTES, BYTES, JAVA_LONG, JAVA_LONG, ADDRESS),
        GRANTED_PROOF = function("hpt_granted_proof", ADDRESS, BYTES, JAVA_LONG, JAVA_LONG, BYTES, BYTES, ADDRESS),
        RECORD = function("hpt_record", ADDRESS, BYTES, BYTES, JAVA_LONG, JAVA_LONG, BYTES),
        REVOKE = function("hpt_revoke", ADDRESS, BYTES, JAVA_BYTE, BYTES, BYTES),
        REVOKE_ALL_CONTENT = function("hpt_revoke_all_content", ADDRESS, BYTES, ADDRESS),
        REVOKE_ALL = function("hpt_revoke_all", ADDRESS, BYTES, BYTES),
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
        READER_ABOUT = function("hpt_reader_about", ADDRESS, ADDRESS, ADDRESS, ADDRESS),
        READER_TAKE = function("hpt_reader_take", ADDRESS, ADDRESS, JAVA_LONG, ADDRESS),
        READER_SETTLE = function("hpt_reader_settle", ADDRESS),
        READER_PROVEN = handle("hpt_reader_proven", FunctionDescriptor.of(JAVA_LONG, ADDRESS)),
        READER_EVIDENCE = function("hpt_reader_evidence", ADDRESS, JAVA_LONG, BYTES, ADDRESS),
        CHECK_EVIDENCE = function("hpt_check_evidence", ADDRESS, BYTES, BYTES, BYTES, ADDRESS, ADDRESS, ADDRESS);

    static {
        try {
            int version = (int) handle("hpt_version", FunctionDescriptor.of(JAVA_INT)).invokeExact();
            if (version != 1) throw new UnsatisfiedLinkError("this library has another version of the interface");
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

    static long seconds(Instant time) {
        return time == null ? 0 : time.getEpochSecond();
    }
}
