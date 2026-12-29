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
import java.util.HexFormat;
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

    private static void fails(Class<? extends Exception> how, Action action) throws Exception {
        try {
            action.run();
        } catch (Exception e) {
            assert e.getClass() == how : e;
            return;
        }
        throw new AssertionError("this did not fail");
    }

    private static byte[] text(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] changed(byte[] b) {
        byte[] c = b.clone();
        c[c.length - 1] ^= 1;
        return c;
    }

    private static boolean same(List<byte[]> a, byte[]... b) {
        return Arrays.deepEquals(a.toArray(), b);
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
            fails(IllegalStateException.class, () -> key.prove(place, Kind.MESSAGE, X));
            refuses(Refused.BAD_KEY, () -> new Key(algorithm, X));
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

    private static void groups() throws Exception {
        Place place = place();
        Key main = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
        Signer both = Signer.group(2, main, other), one = Signer.group(1, Signer.absent(main.authority()), other);
        assert Arrays.equals(both.authority(), Signer.threshold(2, main.authority(), other.authority()));
        assert place.id(both.authority()).length == 32;
        place.verify(both.authority(), Kind.MESSAGE, X, both.prove(place, Kind.MESSAGE, X));
        place.verify(one.authority(), Kind.MESSAGE, X, one.prove(place, Kind.MESSAGE, X));
        refuses(Refused.TOO_FEW, () -> place.verify(both.authority(), Kind.MESSAGE, X, one.prove(place, Kind.MESSAGE, X)));
    }

    private static void grants() throws Exception {
        Place place = place();
        Key main = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
        Signer worker = other.limited(place, Kind.MESSAGE);
        byte[] grant = main.grant(place, worker.authority(), at(50), at(150));
        Grant what = Grant.read(grant);
        assert Arrays.equals(what.grantor(), main.authority()) && Arrays.equals(what.grantee(), worker.authority());
        assert what.since().equals(at(50)) && what.until().equals(at(150)) && what.epoch() == 0;
        Header header = Header.read(grant);
        assert header.length() == grant.length && header.type() == Header.GRANT && header.stream().length == 0;

        Signer shown = worker.with(grant, false), brief = worker.with(grant, true);
        Action verifyShown = () -> place.verify(main.authority(), Kind.MESSAGE, X, shown.prove(place, Kind.MESSAGE, X));
        Action verifyBrief = () -> place.verify(main.authority(), Kind.MESSAGE, X, brief.prove(place, Kind.MESSAGE, X));
        verifyShown.run();
        refuses(Refused.NOT_ALLOWED, () -> place.verify(main.authority(), Kind.OPEN, X, shown.prove(place, Kind.OPEN, X)));
        refuses(Refused.OTHER_KEY, () -> other.with(grant, false));
        refuses(Refused.NOT_RECORDED, verifyBrief);
        place.record(grant);
        verifyBrief.run();
        assert brief.prove(place, Kind.MESSAGE, X).length < 200;
        // a proof that was made without knowing about the grant
        byte[] finished = worker.prove(place, Kind.MESSAGE, X);
        place.verify(main.authority(), Kind.MESSAGE, X, Signer.grantedProof(place, grant, finished, false));
        for (long now : new long[] {49, 50, 150, 151}) {
            place.setTime(at(now));
            for (Action ask : List.<Action>of(() -> place.checkGrant(grant), verifyShown)) {
                if (now == 50 || now == 150) ask.run();
                else refuses(Refused.NOT_NOW, ask);
            }
        }
        place.setTime(at(100));
        refuses(Refused.OTHER_AUTHOR, () -> other.revocation(place, grant));
        byte[] end = main.revocation(place, grant);
        assert Arrays.equals(Signer.revocationAuthor(end), main.authority());
        refuses(Refused.MALFORMED, () -> Signer.revocationAuthor(grant));
        refuses(Refused.BAD_SIGNATURE, () -> place.revoke(changed(end)));
        place.revoke(end);
        place.revoke(end);
        Action check = () -> place.checkGrant(grant), record = () -> place.record(grant);
        for (Action ask : List.of(check, record, verifyShown, verifyBrief)) refuses(Refused.REVOKED, ask);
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
                    place.revoke(main.revocationOfAll(place));
                }
                byte[] old = before.prove(place, Kind.MESSAGE, X);
                refuses(Refused.OLD_EPOCH, () -> place.verify(main.authority(), Kind.MESSAGE, X, old));
                byte[] grant = main.grant(place, other.authority(), at(0), at(200));
                assert Grant.read(grant).epoch() == 1;
                byte[] proof = other.with(grant, false).prove(place, Kind.MESSAGE, X);
                place.verify(main.authority(), Kind.MESSAGE, X, proof);
                refuses(Refused.NEW_EPOCH, () -> place().verify(main.authority(), Kind.MESSAGE, X, proof));
                // a single message goes on to count
                place.verify(main.authority(), Kind.MESSAGE, X, main.prove(place, Kind.MESSAGE, X));
            }
        }
        refuses(Refused.FILE, () -> new Place("test", SHA_256, Path.of("/nowhere/at/all")));
    }

    private static void whoSigned() throws Exception {
        Place place = place();
        Key main = Key.generate(ML_DSA_65), other = Key.generate(ED25519), third = Key.generate(P256);
        Signer group = Signer.group(2, other, Signer.absent(main.authority()), third);
        Signer signer = group.with(main.grant(place, group.authority(), at(0), at(150)), false);
        byte[] digest = place.digest(Kind.MESSAGE, X);
        Place.Signers alone = place.verifyDigest(main.authority(), digest, main.prove(place, Kind.MESSAGE, X));
        assert same(alone.keys(), main.authority()) && alone.until() == null;
        Place.Signers both = place.verifyDigest(main.authority(), digest, signer.prove(place, Kind.MESSAGE, X));
        assert same(both.keys(), other.authority(), third.authority()) && both.until().equals(at(150));
        byte[] another = main.prove(place, Kind.MESSAGE, Y);
        refuses(Refused.BAD_SIGNATURE, () -> place.verifyDigest(main.authority(), digest, another));
    }

    private static void pieces() throws Exception {
        Place place = place();
        Key key = Key.generate(ML_DSA_65);
        byte[] content = new byte[100_000];
        new java.util.Random(1).nextBytes(content);
        Digester digester = new Digester(place, Kind.MESSAGE);
        for (int i = 0; i < content.length; i += 999) {
            digester.add(Arrays.copyOfRange(content, i, Math.min(i + 999, content.length)));
        }
        byte[] digest = digester.finish();
        assert Arrays.equals(digest, place.digest(Kind.MESSAGE, content));
        place.verify(key.authority(), Kind.MESSAGE, content, key.proveDigest(digest));
        fails(IllegalStateException.class, digester::finish);
        fails(IllegalStateException.class, () -> digester.add(X));
        refuses(Refused.ARGUMENT, () -> key.shared(place, 10).proveDigest(digest));
    }

    private static void doesNotFit() throws Exception {
        Place place = place();
        Key key = Key.generate(ED25519);
        byte[] me = key.authority();
        for (Action wrong : List.<Action>of(
            () -> place.setTime(at(-1)),
            () -> place.setTime(Instant.EPOCH),
            () -> place.digest(Kind.MESSAGE + 256, X),
            () -> Signer.threshold(-1, me),
            () -> key.grant(place, me, at(-1), at(200)),
            () -> key.grant(place, me, at(0), at(-1)),
            () -> new Invitation(place, key, at(-1)),
            () -> new Source(place, key, Terms.until(at(-1))),
            () -> new Source(place, key, Terms.until(at(200)).withSince(at(-1))),
            () -> new Source(place, key, Terms.until(at(200)).withWindow(-1)),
            () -> new Reader(place, Expect.from(me).keeping(-1), X),
            () -> key.shared(place, -1))) fails(IllegalArgumentException.class, wrong);
        key.prove(place, Kind.MESSAGE, X); // it was not used up
        refuses(Refused.WRONG_FORM, () -> Signer.threshold(257, me));
        refuses(Refused.NOT_NOW, () -> key.grant(place, me, at(0), at(99)));
        refuses(Refused.NOT_NOW, () -> new Source(place, key, Terms.until(at(99))));
        refuses(Refused.NOT_NOW, () -> new Invitation(place, key, at(99)));
    }

    private static void stream(boolean anyOrder, int seal, int window) throws Exception {
        Place place = place();
        Elsewhere author = new Elsewhere();
        Key me = Key.generate(ED25519);
        Invitation invitation = seal == 0
            ? Invitation.withoutKey(place, me, at(200))
            : new Invitation(place, me, at(200), new Invitation.Offer(seal, X_WING), new Invitation.Offer(AES_256_GCM, ML_KEM_768));
        Answer answer = new Answer(place, invitation.frame());
        assert Arrays.equals(answer.reader(), me.authority());
        Terms terms = Terms.until(at(200)).withWindow(window).withLabel(text("test")).withIntroduction().withAnswer(answer);
        Source source = new Source(place, author, anyOrder ? terms.withAnyOrder() : terms);
        fails(IllegalStateException.class, () -> new Source(place, author, terms)); // an answer is for one stream
        refuses(Refused.OTHER_AUTHOR,
            () -> new Reader(place, Expect.from(me.authority()).answering(invitation, me.authority()), source.frame()));
        Expect expect = Expect.fromId(place.id(author.authority())).answering(invitation, me.authority());
        Reader reader = new Reader(place, expect.withWindow(window).keeping(10), source.frame());
        assert Arrays.equals(reader.author(), author.authority()) && Arrays.equals(reader.stream(), source.stream());
        assert Arrays.equals(reader.label(), text("test")) && same(reader.signers(), author.authority());
        assert reader.until().equals(at(200)) && source.until().equals(at(200));
        boolean encrypted = seal == AES_256_GCM || seal == CHACHA20_POLY1305;
        assert reader.encrypted() == encrypted && source.encrypted() == encrypted;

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
            byte[] frame = source.data(message);
            Header header = Header.read(frame);
            assert header.length() == frame.length && header.type() == Header.MESSAGE && header.position() == i && !header.last();
            assert Arrays.equals(header.stream(), Arrays.copyOf(reader.stream(), 8));
            if (seal != 0) refuses(Refused.BAD_TAG, () -> reader.take(changed(frame)));
            Event e = reader.take(frame);
            assert e.kind() == (seal == 0 ? Event.UNPROVEN : Event.MESSAGE) && e.position() == i;
            assert Arrays.equals(e.message(), message);
            refuses(Refused.REPEATED, () -> reader.take(frame));
        }
        if (window == 0) {
            assert !reader.ended() && reader.take(source.end()).kind() == Event.END && reader.ended();
            refuses(Refused.NOT_THIS_KIND, () -> source.checkpoint(author, false));
            return;
        }
        assert reader.ended() == !apart;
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
        fails(IllegalArgumentException.class, () -> reader.evidence(-1, null));
        place.revoke(author.revocation(place, source.frame()));
        refuses(Refused.REVOKED, () -> place.checkEvidence(author.authority(), text("message 77"), evidence));
    }

    private static void aCheckpointOfSomebodyElse() throws Exception {
        Place place = place();
        Key author = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
        Source source = new Source(place, author, Terms.until(at(200)));
        Reader reader = new Reader(place, Expect.from(author.authority()), source.frame());
        reader.take(source.data(X));
        refuses(Refused.BAD_SIGNATURE, () -> source.checkpoint(other, false));
        byte[] content = source.cut(false);
        refuses(Refused.BAD_SIGNATURE, () -> source.confirm(author.prove(place, Kind.MESSAGE, content)));
        source.putBack();
        for (byte[] f : source.checkpoint(author, false)) reader.take(f);
        reader.settle();
        assert reader.proven() == 1;
    }

    private static void withAGrant() throws Exception {
        Place place = place();
        Key main = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
        Signer signer = other.with(main.grant(place, other.authority(), at(0), at(150)), false);
        Source source = new Source(place, signer, Terms.until(at(1000)));
        Reader reader = new Reader(place, Expect.from(main.authority()), source.frame());
        assert source.until().equals(at(150)) && reader.until().equals(at(150)) && same(reader.signers(), other.authority());
        reader.take(source.data(X));
        place.setTime(at(151));
        refuses(Refused.NOT_NOW, () -> reader.take(source.data(Y)));
    }

    private static void headers() throws Exception {
        Place place = place();
        Key key = Key.generate(ED25519);
        Source source = new Source(place, key, Terms.until(at(200)));
        source.data(X);
        byte[] checkpoint = source.checkpoint(key, true).getFirst(), more = Arrays.copyOf(checkpoint, checkpoint.length + 3);
        assert Header.read(Arrays.copyOf(checkpoint, 7)) == null;
        Header begin = Header.read(Arrays.copyOf(checkpoint, 8)), whole = Header.read(more);
        assert begin.length() == checkpoint.length && begin.type() == Header.CHECKPOINT && begin.last();
        assert begin.stream().length == 0 && Arrays.equals(whole.stream(), Arrays.copyOf(source.stream(), 8));
        assert whole.length() == checkpoint.length && whole.position() == 0;
        refuses(Refused.MALFORMED, () -> Header.read(new byte[9]));
    }

    private static void invitations() throws Exception {
        Place place = place();
        Key me = Key.generate(ED25519);
        byte[] open = Invitation.withoutKey(place, null, null).frame(), usual = new Invitation(place, me, null).frame();
        byte[] nobody = new Invitation(place, null, null).frame();
        refuses(Refused.ANONYMOUS, () -> new Answer(place, nobody));
        place.setTime(at(700)); // ten minutes later
        assert new Answer(place, open).reader().length == 0;
        assert new Source(place, me, Terms.until(at(800)).withAnswer(new Answer(place, usual))).encrypted();
        place.setTime(at(701));
        refuses(Refused.NOT_NOW, () -> new Answer(place, usual));
        assert place.time().equals(at(701));
        place.setTime(null);
        assert Math.abs(place.time().getEpochSecond() - Instant.now().getEpochSecond()) < 2;
    }

    /** The message is in the same memory as the frame. */
    private static void inPlace() throws Exception {
        Place place = place();
        Key key = Key.generate(ED25519);
        Source source = new Source(place, key, Terms.until(at(200)).withWindow(2));
        Reader reader = new Reader(place, Expect.from(key.authority()), source.frame());
        MemorySegment buffer = Arena.ofAuto().allocate(200);
        for (int i = 0; i < 6; i++) {
            byte[] message = text("message " + i);
            for (int begin : new int[] {0, 30}) {
                MemorySegment inside = buffer.asSlice(begin, message.length);
                inside.copyFrom(MemorySegment.ofArray(message));
                if (source.room() == 0) {
                    refuses(Refused.CHECKPOINT_DUE, () -> source.data(inside, buffer)); // and it can be sent afterwards
                    for (byte[] f : source.checkpoint(key, false)) reader.take(f);
                    reader.settle();
                }
                long n = source.data(inside, buffer);
                MemorySegment read = reader.take(buffer.asSlice(0, n));
                assert Arrays.equals(read.toArray(ValueLayout.JAVA_BYTE), message) && reader.kind() == Event.UNPROVEN;
            }
        }
        assert reader.position() == 11 && reader.proven() == 10;
    }

    private static String run(String... command) throws Exception {
        Process p = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        String said = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assert p.waitFor() == 0 : said;
        return said.trim();
    }

    /** The keys are in a hapterond. This process never sees them. */
    private static void anotherProcess(String tool, String daemon) throws Exception {
        Path folder = Files.createTempDirectory("hapteron"), file = folder.resolve("key"), socket = folder.resolve("socket");
        byte[] authority = HexFormat.of().parseHex(run(tool, "keygen", "ml-dsa-65", file.toString()));
        assert Arrays.equals(Key.open(file).authority(), authority);
        refuses(Refused.FILE, () -> Key.open(folder.resolve("nothing")));
        Process server = new ProcessBuilder(daemon, "test", socket.toString(), "main=" + file)
            .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        try {
            while (!Files.exists(socket)) {
                assert server.isAlive();
                Thread.sleep(10);
            }
            Place place = place();
            Key key = Key.remote(socket, "main"), alone = Key.remote(socket, "main", true);
            assert Arrays.equals(key.authority(), authority);
            List<byte[]> contents = IntStream.range(0, 500).mapToObj(i -> text("" + i)).toList();
            List<byte[]> proofs = key.proveAll(place, Kind.MESSAGE, contents);
            for (int i = 0; i < 500; i++) place.verify(authority, Kind.MESSAGE, contents.get(i), proofs.get(i));
            // without lists, each proof has one byte more than the signature
            for (byte[] proof : alone.proveAll(place, Kind.MESSAGE, contents.subList(0, 3))) assert proof.length == 3310;
            refuses(Refused.NOT_ALLOWED, () -> key.prove(place, Kind.REVOKE, X));
            refuses(Refused.OTHER_PLACE, () -> key.prove(new Place("elsewhere"), Kind.MESSAGE, X));
        } finally {
            server.destroy();
        }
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
        groups();
        grants();
        theEndOfEverything();
        whoSigned();
        pieces();
        doesNotFit();
        stream(false, 0, 50);
        stream(true, 0, 50);
        stream(false, AES_256_GCM, 50);
        stream(false, HMAC_SHA_256, 0);
        stream(true, AES_256_GMAC, 0);
        stream(true, CHACHA20_POLY1305, 0);
        aCheckpointOfSomebodyElse();
        withAGrant();
        headers();
        invitations();
        inPlace();
        String tool = System.getenv("HAPTERON"), daemon = System.getenv("HAPTEROND");
        if (tool != null && daemon != null) anotherProcess(tool, daemon);
        for (int i = 0; i < 20; i++) {
            Key.generate(ED25519); // nobody closes these
            System.gc();
        }
        System.out.println("fine");
        if (args.length > 0) System.out.printf("%.0f ns for writing and reading one message%n", nanoseconds());
    }
}
