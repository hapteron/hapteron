package hapteron;

import java.time.Instant;

/**
 * How a stream works.
 *
 * @param anyOrder  messages may be lost or arrive in any order. Otherwise all of them arrive in order
 * @param window    how many messages may wait for a checkpoint. 0: there are no checkpoints
 * @param audience  the only authority that may read, or null. An invitation decides this if there is one
 * @param label     for the application
 * @param signer    another authority that signs the checkpoints, or null
 * @param since     the first second in which the stream counts
 * @param until     the last one
 * @param introduce send the author's authority along, for readers that know only its hash
 * @param answer    for the reader that asked for the stream, or null. The stream uses it up, also if it cannot be opened
 */
public record Terms(boolean anyOrder, int window, byte[] audience, byte[] label, byte[] signer, Instant since,
                    Instant until, boolean introduce, Answer answer) {
    /** In order, with a window of 1,000 messages. */
    public static Terms until(Instant until) {
        return new Terms(false, 1000, null, null, null, Instant.EPOCH, until, false, null);
    }

    public Terms withAnyOrder() {
        return new Terms(true, window, audience, label, signer, since, until, introduce, answer);
    }

    public Terms withWindow(int window) {
        return new Terms(anyOrder, window, audience, label, signer, since, until, introduce, answer);
    }

    public Terms withAudience(byte[] audience) {
        return new Terms(anyOrder, window, audience, label, signer, since, until, introduce, answer);
    }

    public Terms withLabel(byte[] label) {
        return new Terms(anyOrder, window, audience, label, signer, since, until, introduce, answer);
    }

    public Terms withSigner(byte[] signer) {
        return new Terms(anyOrder, window, audience, label, signer, since, until, introduce, answer);
    }

    public Terms withSince(Instant since) {
        return new Terms(anyOrder, window, audience, label, signer, since, until, introduce, answer);
    }

    public Terms withIntroduction() {
        return new Terms(anyOrder, window, audience, label, signer, since, until, true, answer);
    }

    public Terms withAnswer(Answer answer) {
        return new Terms(anyOrder, window, audience, label, signer, since, until, introduce, answer);
    }
}
