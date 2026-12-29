package hapteron;

import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.ref.Cleaner;

/** Something that the library keeps. It is released when nobody has a use for it any more, or with {@link #close}. */
abstract class Handle implements AutoCloseable {
    private static final Cleaner CLEANER = Cleaner.create();

    private static final class Owned implements Runnable {
        private final MethodHandle free;
        private MemorySegment pointer;

        Owned(MethodHandle free, MemorySegment pointer) {
            this.free = free;
            this.pointer = pointer;
        }

        synchronized MemorySegment take() {
            MemorySegment p = pointer;
            pointer = MemorySegment.NULL;
            return p;
        }

        @Override
        public void run() {
            MemorySegment p = take();
            try {
                if (p.address() != 0) free.invokeExact(p);
            } catch (Throwable t) {
                throw Native.unexpected(t);
            }
        }
    }

    private final Owned owned;
    private final Cleaner.Cleanable cleanable;

    Handle(MethodHandle free, MemorySegment pointer) {
        owned = new Owned(free, pointer);
        cleanable = CLEANER.register(this, owned);
    }

    final MemorySegment pointer() {
        MemorySegment p = owned.pointer;
        if (p.address() == 0) throw new IllegalStateException("this was closed or used up");
        return p;
    }

    /** The library takes it over. Only one thread gets it. */
    final MemorySegment give() {
        MemorySegment p = owned.take();
        if (p.address() == 0) throw new IllegalStateException("this was closed or used up");
        return p;
    }

    /** Release it now. Nobody may be using it at this moment. */
    @Override
    public final void close() {
        cleanable.clean();
    }
}
