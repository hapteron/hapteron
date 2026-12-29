package hapteron;

/** The answer is no. The numbers never change. */
public final class Refused extends RuntimeException {
    private static final long serialVersionUID = 1;

    public static final int
        MALFORMED = 1, TOO_LONG = 2, TOO_DEEP = 3, UNKNOWN_MODULE = 4, WRONG_FORM = 5, BAD_KEY = 6, BAD_SIGNATURE = 10,
        NOT_ALLOWED = 12, TOO_FEW = 13, NOT_IN_LIST = 14, UNKNOWN_AUTHORITY = 15, NOT_DIRECT = 20, NOT_NOW = 21,
        REVOKED = 22, NOT_RECORDED = 23, OTHER_AUTHOR = 30, OTHER_READER = 31, OTHER_INVITATION = 32,
        OLD_EPOCH = 33, OTHER_STREAM = 34, NO_KEY = 35, ANONYMOUS = 36, WINDOW_TOO_LARGE = 37, NOT_THIS_KIND = 38,
        NEW_EPOCH = 39, BAD_TAG = 40, OUT_OF_ORDER = 41, REPEATED = 42, ENDED = 43, OTHER_HISTORY = 44,
        NO_CHECKPOINT = 45, CHECKPOINT_DUE = 46, NOTHING_NEW = 47, TOO_LATE = 48, NOT_SIGNED = 50, NO_SPACE = 51,
        BUSY = 52, GONE = 53, OTHER_PLACE = 54, OTHER_KEY = 55, UNEXPECTED = 1000, FILE = 1001, ARGUMENT = 1002;

    private final int code;

    Refused(int code) {
        super(Native.reason(code), null, false, true);
        this.code = code;
    }

    /** The reason as a number. */
    public int code() {
        return code;
    }
}
