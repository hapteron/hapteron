package hapteron;

import static hapteron.Algorithm.*;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.IntStream;

/** The same tests as in the other languages. Run it with: java -ea hapteron.HapteronTest */
final class HapteronTest {
    private static final byte[] X = "x".getBytes(), Y = "y".getBytes();

    private interface Action {
        void run() throws Exception;
    }

    private static void refuses(int why, Action action) throws Exception {
        try {
            action.run();
        } catch (Refused e) {
            assert why == 0 || e.code() == why : e.getMessage();
            return;
        }
        throw new AssertionError("this was not refused");
    }

    private static byte[] text(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static Instant at(long seconds) {
        return Instant.ofEpochSecond(seconds);
    }

    private static Place place() {
        Place place = new Place("test");
        place.setTime(at(100));
        return place;
    }

    /** The key is in Java's own ML-DSA. The library never sees it. */
    private static final class Elsewhere implements Signer {
        private final KeyPair keys;
        final List<Integer> signed = new ArrayList<>();
        boolean broken;

        Elsewhere() throws Exception {
            keys = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        }

        @Override
        public byte[] authority() {
            byte[] encoded = keys.getPublic().getEncoded();
            return Signer.authorityOf(ML_DSA_65, Arrays.copyOfRange(encoded, encoded.length - 1952, encoded.length));
        }

        @Override
        public byte[] prove(Place place, int kind, byte[] content) {
            if (broken) throw new IllegalStateException("the security module does not answer");
            signed.add(kind);
            try {
                Signature s = Signature.getInstance("ML-DSA-65");
                s.initSign(keys.getPrivate());
                s.update(place.digest(kind, content));
                return Signer.proofOf(s.sign());
            } catch (java.security.GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    private static void keys() throws Exception {
        Place place = place();
        for (int algorithm : new int[] {ML_DSA_44, ML_DSA_65, ML_DSA_87, ED25519, P256}) {
            byte[] secret = Key.newPrivate(algorithm);
            Key key = new Key(algorithm, secret);
            assert Arrays.equals(key.authority(), new Key(algorithm, secret).authority());
            byte[] proof = key.prove(place, Kind.MESSAGE, X), who = key.authority();
            place.verify(who, Kind.MESSAGE, X, proof);
            refuses(Refused.BAD_SIGNATURE, () -> place.verify(who, Kind.MESSAGE, Y, proof));
            refuses(Refused.BAD_SIGNATURE, () -> place.verify(who, Kind.OPEN, X, proof));
            refuses(Refused.BAD_SIGNATURE, () -> new Place("elsewhere").verify(who, Kind.MESSAGE, X, proof));
            refuses(Refused.UNKNOWN_MODULE, () -> new Place("test").without(algorithm).verify(who, Kind.MESSAGE, X, proof));
            key.close();
            key.close();
            try {
                key.prove(place, Kind.MESSAGE, X);
                throw new AssertionError("this key was closed");
            } catch (IllegalStateException e) {
                // as it should be
            }
        }
        refuses(Refused.UNKNOWN_MODULE, () -> new Key(1, X));
    }

    /** An algorithm that the library does not have. */
    private static final class P384 implements Signer {
        static final int NUMBER = -70999;
        private static final String NAME = "SHA384withECDSA";
        private final KeyPair keys;

        P384() throws Exception {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new java.security.spec.ECGenParameterSpec("secp384r1"));
            keys = g.generateKeyPair();
        }

        @Override
        public byte[] authority() {
            return Signer.authorityOf(NUMBER, keys.getPublic().getEncoded());
        }

        @Override
        public byte[] prove(Place place, int kind, byte[] content) {
            try {
                Signature s = Signature.getInstance(NAME);
                s.initSign(keys.getPrivate());
                s.update(place.digest(kind, content));
                return Signer.proofOf(s.sign());
            } catch (java.security.GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        }

        static boolean check(byte[] publicKey, byte[] digest, byte[] signature) throws Exception {
            Signature s = Signature.getInstance(NAME);
            s.initVerify(java.security.KeyFactory.getInstance("EC")
                .generatePublic(new java.security.spec.X509EncodedKeySpec(publicKey)));
            s.update(digest);
            return s.verify(signature);
        }
    }

    private static void outside() throws Exception {
        Place place = place().withSignature(P384.NUMBER, P384::check);
        Signer both = Signer.group(2, new P384(), Key.generate(ML_DSA_65));
        byte[] proof = both.prove(place, Kind.MESSAGE, X);
        place.verify(both.authority(), Kind.MESSAGE, X, proof);
        refuses(Refused.BAD_SIGNATURE, () -> place.verify(both.authority(), Kind.MESSAGE, Y, proof));
        refuses(Refused.UNKNOWN_MODULE, () -> place().verify(both.authority(), Kind.MESSAGE, X, proof));
        Place broken = place().withSignature(P384.NUMBER, (k, d, s) -> { throw new IllegalStateException("out of order"); });
        refuses(Refused.BAD_SIGNATURE, () -> broken.verify(both.authority(), Kind.MESSAGE, X, proof));
        refuses(Refused.ARGUMENT, () -> place().withSignature(0, P384::check));
    }

    private static void many() throws Exception {
        Place place = place();
        Elsewhere elsewhere = new Elsewhere();
        Key shared = Key.generate(ML_DSA_65).shared(place, 100_000);
        List<byte[]> contents = IntStream.range(0, 1000).mapToObj(i -> text("" + i)).toList();
        for (Signer signer : List.of(elsewhere, Key.generate(ML_DSA_65), shared)) {
            List<byte[]> proofs = signer.proveAll(place, Kind.MESSAGE, contents);
            for (int i = 0; i < 1000; i++) place.verify(signer.authority(), Kind.MESSAGE, contents.get(i), proofs.get(i));
        }
        assert elsewhere.signed.equals(List.of(Kind.LIST)) : elsewhere.signed;
        assert elsewhere.proveAll(place, Kind.MESSAGE, List.of()).isEmpty();
        IntStream.range(0, 2000).parallel().forEach(i -> {
            byte[] content = text("from thread " + i);
            place.verify(shared.authority(), Kind.MESSAGE, content, shared.prove(place, Kind.MESSAGE, content));
        });
    }

    private static void combined() throws Exception {
        Place place = place();
        Key main = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
        Signer both = Signer.group(2, main, other), one = Signer.group(1, Signer.absent(main.authority()), other);
        assert Arrays.equals(both.authority(), Signer.threshold(2, main.authority(), other.authority()));
        assert place.id(both.authority()).length == 32;
        place.verify(both.authority(), Kind.MESSAGE, X, both.prove(place, Kind.MESSAGE, X));
        place.verify(one.authority(), Kind.MESSAGE, X, one.prove(place, Kind.MESSAGE, X));
        refuses(Refused.TOO_FEW, () -> place.verify(both.authority(), Kind.MESSAGE, X, one.prove(place, Kind.MESSAGE, X)));

        Signer worker = other.limited(place, Kind.MESSAGE);
        Grant grant = main.grant(place, worker.authority(), at(50), at(150));
        Signer shown = worker.with(grant, false), brief = worker.with(grant, true);
        Action verifyShown = () -> place.verify(main.authority(), Kind.MESSAGE, X, shown.prove(place, Kind.MESSAGE, X));
        Action verifyBrief = () -> place.verify(main.authority(), Kind.MESSAGE, X, brief.prove(place, Kind.MESSAGE, X));
        verifyShown.run();
        refuses(Refused.NOT_ALLOWED, () -> place.verify(main.authority(), Kind.OPEN, X, shown.prove(place, Kind.OPEN, X)));
        refuses(0, verifyBrief);
        place.record(grant);
        verifyBrief.run();
        assert brief.prove(place, Kind.MESSAGE, X).length < 200;
        place.setTime(at(151));
        refuses(Refused.NOT_NOW, verifyShown);
        place.setTime(at(100));
        byte[] wrong = other.revocation(place, Kind.GRANT, grant.content());
        refuses(0, () -> place.revoke(main.authority(), Kind.GRANT, grant.content(), wrong));
        place.revoke(main.authority(), Kind.GRANT, grant.content(), main.revocation(place, Kind.GRANT, grant.content()));
        refuses(Refused.REVOKED, verifyShown);
        refuses(Refused.REVOKED, verifyBrief);
    }

    private static void theEndOfEverything() throws Exception {
        Key main = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
        Path store = Files.createTempDirectory("hapteron").resolve("store");
        Signer before = null;
        for (int i = 0; i < 3; i++) {
            try (Place place = new Place("test", SHA_256, store)) {
                place.setTime(at(100));
                if (before == null) {
                    before = other.with(main.grant(place, other.authority(), at(0), at(200)), false);
                    place.verify(main.authority(), Kind.MESSAGE, X, before.prove(place, Kind.MESSAGE, X));
                    place.revokeAll(main.authority(), main.revocationOfAll(place));
                }
                byte[] old = before.prove(place, Kind.MESSAGE, X);
                refuses(0, () -> place.verify(main.authority(), Kind.MESSAGE, X, old));
                Signer after = other.with(main.grant(place, other.authority(), at(0), at(200)), false);
                place.verify(main.authority(), Kind.MESSAGE, X, after.prove(place, Kind.MESSAGE, X));
            }
        }
        refuses(Refused.FILE, () -> new Place("test", SHA_256, Path.of("/nowhere/at/all")));
    }

    private static void stream(boolean anyOrder, int seal, int window) throws Exception {
        Place place = place();
        Elsewhere author = new Elsewhere();
        Key me = Key.generate(ED25519);
        Invitation.Offer[] offers = seal == 0
            ? new Invitation.Offer[0]
            : new Invitation.Offer[] {new Invitation.Offer(seal, X_WING), new Invitation.Offer(AES_256_GCM, ML_KEM_768)};
        Invitation invitation = new Invitation(place, me, at(200), offers);
        Answer answer = new Answer(place, invitation.frame());
        assert Arrays.equals(answer.reader(), me.authority());
        Terms terms = Terms.until(at(200)).withWindow(window).withLabel(text("test")).withIntroduction().withAnswer(answer);
        Source source = new Source(place, author, anyOrder ? terms.withAnyOrder() : terms);
        refuses(Refused.OTHER_AUTHOR,
            () -> new Reader(place, Expect.from(me.authority()).answering(invitation, me.authority()), source.frame()));
        Expect expect = Expect.fromId(place.id(author.authority())).answering(invitation, me.authority());
        Reader reader = new Reader(place, expect.withWindow(window).keeping(10), source.frame());
        assert Arrays.equals(reader.author(), author.authority()) && Arrays.equals(reader.stream(), source.stream());
        assert Arrays.equals(reader.label(), text("test"));

        boolean apart = anyOrder && seal == 0;
        List<byte[]> frames = new ArrayList<>();
        for (int i = 0; i <= 120; i++) {
            boolean last = i == 120;
            if (window > 0 && (last || source.room() == 0)) {
                boolean end = last && !apart;
                author.broken = true;
                try {
                    source.checkpoint(author, end);
                    throw new AssertionError("nobody signed this");
                } catch (IllegalStateException e) {
                    author.broken = false;
                }
                List<byte[]> all = source.checkpoint(author, end);
                assert reader.take(all.getFirst()).kind() == Event.CHECKPOINT;
                reader.settle();
                assert apart || reader.proven() == i;
                frames.addAll(all.subList(1, all.size()));
            }
            if (last) break;
            byte[] message = text("message " + i);
            if (apart) {
                source.add(message);
                continue;
            }
            byte[] frame = source.data(message), damaged = frame.clone();
            damaged[damaged.length - 1] ^= 1;
            if (seal != 0) refuses(Refused.BAD_TAG, () -> reader.take(damaged));
            Event e = reader.take(frame);
            assert e.kind() == (seal == 0 ? Event.UNPROVEN : Event.MESSAGE) && e.position() == i;
            assert Arrays.equals(e.message(), message);
            refuses(Refused.REPEATED, () -> reader.take(frame));
        }
        if (window == 0) {
            assert reader.take(source.end()).kind() == Event.END;
            return;
        }
        byte[] kept = null;
        Collections.shuffle(frames);
        for (byte[] f : frames) {
            Event e = reader.take(f);
            assert e.kind() == Event.MESSAGE && Arrays.equals(e.message(), text("message " + e.position()));
            if (e.position() == 77) kept = f;
        }
        byte[] evidence = reader.evidence(77, kept);
        Place.Shown shown = place.checkEvidence(author.authority(), text("message 77"), evidence);
        assert shown.position() == 77 && Arrays.equals(shown.stream(), source.stream());
        assert Arrays.equals(shown.label(), text("test"));
        refuses(0, () -> place.checkEvidence(author.authority(), text("message 78"), evidence));
        place.revoke(author.authority(), Kind.OPEN, source.content(), author.revocation(place, Kind.OPEN, source.content()));
        refuses(Refused.REVOKED, () -> place.checkEvidence(author.authority(), text("message 77"), evidence));
    }

    /** What one message costs when nothing is copied: once for the source, and once for the reader. */
    private static double nanoseconds() {
        Place place = new Place("bench");
        Key author = Key.generate(ML_DSA_65), me = Key.generate(ED25519);
        Instant until = Instant.now().plusSeconds(3600);
        Invitation invitation = new Invitation(place, me, until, new Invitation.Offer(AES_256_GCM, X_WING));
        Source source = new Source(
            place, author, Terms.until(until).withWindow(0).withAnswer(new Answer(place, invitation.frame())));
        Reader reader = new Reader(place, Expect.from(author.authority()).answering(invitation, me.authority()), source.frame());
        MemorySegment message = Arena.global().allocate(100), frame = Arena.global().allocate(200);
        double best = Double.MAX_VALUE;
        for (int round = 0; round < 10; round++) {
            long start = System.nanoTime();
            for (int i = 0; i < 200_000; i++) {
                message.set(ValueLayout.JAVA_INT, 0, i);
                long n = source.data(message, frame);
                if (reader.take(frame.asSlice(0, n)).get(ValueLayout.JAVA_INT_UNALIGNED, 0) != i) throw new AssertionError();
            }
            best = Math.min(best, (System.nanoTime() - start) / 200_000.0);
        }
        return best;
    }

    public static void main(String[] args) throws Exception {
        boolean enabled = false;
        assert enabled = true;
        if (!enabled) throw new IllegalStateException("run this with -ea");
        keys();
        outside();
        many();
        combined();
        theEndOfEverything();
        stream(false, 0, 50);
        stream(true, 0, 50);
        stream(false, AES_256_GCM, 50);
        stream(false, HMAC_SHA_256, 0);
        stream(true, AES_256_GMAC, 0);
        stream(true, CHACHA20_POLY1305, 0);
        for (int i = 0; i < 20; i++) {
            Key.generate(ED25519); // nobody closes these
            System.gc();
        }
        System.out.println("fine");
        if (args.length > 0) System.out.printf("%.0f ns for writing and reading one message%n", nanoseconds());
    }
}
