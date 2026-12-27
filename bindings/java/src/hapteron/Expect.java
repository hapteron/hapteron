package hapteron;

/**
 * What a reader wants from a stream.
 *
 * @param author     who the stream has to come from, or null
 * @param authorId   only the hash of it, if `author` is null and the stream introduces its author
 * @param me         the authority of this reader, or null
 * @param invitation the invitation that the stream answers, or null
 * @param window     the most messages that may wait for a checkpoint
 * @param keep       how many checkpoints to keep, the newest ones, so that messages can be proven to others
 */
public record Expect(byte[] author, byte[] authorId, byte[] me, Invitation invitation, int window, int keep) {
    /** A stream from this author, with a window of up to 1,048,576 messages. */
    public static Expect from(byte[] author) {
        return new Expect(author, null, null, null, 1 << 20, 0);
    }

    /** The same if only the hash of the author is known. */
    public static Expect fromId(byte[] authorId) {
        return new Expect(null, authorId, null, null, 1 << 20, 0);
    }

    /** The answer to an invitation of this reader. */
    public Expect answering(Invitation invitation, byte[] me) {
        return new Expect(author, authorId, me, invitation, window, keep);
    }

    public Expect withMe(byte[] me) {
        return new Expect(author, authorId, me, invitation, window, keep);
    }

    public Expect withWindow(int window) {
        return new Expect(author, authorId, me, invitation, window, keep);
    }

    public Expect keeping(int checkpoints) {
        return new Expect(author, authorId, me, invitation, window, checkpoints);
    }
}
