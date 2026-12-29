package hapteron;

import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.time.Instant;

/** What a grant says. The grant itself is a byte string, to be stored and sent. See {@link Signer#grant}. */
public record Grant(byte[] grantor, byte[] grantee, Instant since, Instant until, long epoch) {
    /** This does not check the grant. See {@link Place#checkGrant}. */
    public static Grant read(byte[] grant) {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment names = a.allocate(Native.BYTES, 2), n = a.allocate(JAVA_LONG, 3);
            MemorySegment grantee = names.asSlice(16), until = n.asSlice(8), epoch = n.asSlice(16);
            Native.check((int) Native.GRANT_READ.invokeExact(Native.view(a, grant), names, grantee, n, until, epoch));
            byte[][] both = Native.takeAll(names, 2);
            return new Grant(both[0], both[1], Native.instant(n, 0), Native.instant(n, 8), n.get(JAVA_LONG, 16));
        } catch (Throwable t) {
            throw Native.unexpected(t);
        }
    }
}
