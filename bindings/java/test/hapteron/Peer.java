package hapteron;

import static hapteron.Algorithm.*;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.time.Instant;
import java.util.HexFormat;

/** One side of a stream, for bindings/interop.py. The programs of all languages do the same. */
final class Peer {
    private static final int COUNT = 100;
    private static final BufferedReader IN = new BufferedReader(new InputStreamReader(System.in));

    private static void say(byte[] b) {
        System.out.println(HexFormat.of().formatHex(b));
    }

    private static byte[] hear() throws IOException {
        String line = IN.readLine();
        return line == null ? new byte[0] : HexFormat.of().parseHex(line.trim());
    }

    private static void write(Place place, boolean anyOrder, int seal, int window) throws IOException {
        Answer answer = new Answer(place, hear());
        Key author = Key.generate(ML_DSA_65);
        Terms terms = Terms.until(Instant.now().plusSeconds(600)).withWindow(window).withLabel("peer".getBytes()).withAnswer(answer);
        Source source = new Source(place, author, anyOrder ? terms.withAnyOrder() : terms);
        say(author.authority());
        say(source.frame());
        for (int i = 0; i < COUNT; i++) {
            if (source.room() == 0) source.checkpoint(author, false).forEach(Peer::say);
            byte[] message = ("message " + i).getBytes();
            if (anyOrder && seal == 0) source.add(message);
            else say(source.data(message));
        }
        if (window > 0) source.checkpoint(author, true).forEach(Peer::say);
        else say(source.end());
    }

    private static void read(Place place, boolean anyOrder, int seal, int window) throws IOException {
        Key me = Key.generate(ED25519);
        Instant until = Instant.now().plusSeconds(60);
        Invitation invitation = seal == 0
            ? Invitation.withoutKey(place, me, until)
            : new Invitation(place, me, until, new Invitation.Offer(seal, X_WING));
        say(invitation.frame());
        Expect expect = Expect.from(hear()).answering(invitation, me.authority()).withWindow(window).keeping(10);
        Reader reader = new Reader(place, expect, hear());
        int count = 0;
        byte[] kept = null;
        for (byte[] frame = hear(); frame.length > 0; frame = hear()) {
            Event e = reader.take(frame);
            if (e.kind() == Event.CHECKPOINT) reader.settle();
            if (e.message().length == 0) continue;
            if (!new String(e.message()).equals("message " + e.position())) throw new IOException("another message");
            count++;
            if (e.position() == 17 && anyOrder) kept = frame;
        }
        System.out.printf("%d messages, %d proven, label %s%n", count, reader.proven(), new String(reader.label()));
        say(window > 0 ? reader.evidence(17, kept) : new byte[0]);
    }

    public static void main(String[] args) throws IOException {
        Place place = new Place("peer");
        switch (args[0]) {
            case "write" -> write(place, args[1].equals("1"), Integer.parseInt(args[2]), Integer.parseInt(args[3]));
            case "read" -> read(place, args[1].equals("1"), Integer.parseInt(args[2]), Integer.parseInt(args[3]));
            default -> {
                byte[] author = hear(), evidence = hear();
                System.out.println("position " + place.checkEvidence(author, "message 17".getBytes(), evidence).position());
            }
        }
    }
}
