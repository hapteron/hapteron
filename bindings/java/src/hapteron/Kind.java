package hapteron;

/** What a statement is about. An application signs {@link #MESSAGE}, the other kinds belong to this package. */
public final class Kind {
    private Kind() {}

    public static final int GRANT = 1, REVOKE = 2, REVOKE_ALL = 3, MESSAGE = 4, INVITE = 5, OPEN = 6, CHECKPOINT = 7, LIST = 8;
}
