package hapteron;

/** What a frame brought. */
public record Event(int kind, long position, byte[] message) {
    /** A genuine message. */
    public static final int MESSAGE = 1;
    /** A message that counts only once {@link Reader#proven} is above its position. */
    public static final int UNPROVEN = 2;
    /** A checkpoint. It is checked with the next {@link Reader#settle}. */
    public static final int CHECKPOINT = 3;
    /** Nothing follows. */
    public static final int END = 4;
}
