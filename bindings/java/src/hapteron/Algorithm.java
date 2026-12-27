package hapteron;

/** Algorithms are known by their numbers. */
public final class Algorithm {
    private Algorithm() {}

    /** Hash functions. */
    public static final int SHA_256 = -16, SHA_384 = -43, SHA_512 = -44;
    /** Signatures. */
    public static final int ML_DSA_44 = -48, ML_DSA_65 = -49, ML_DSA_87 = -50, SLH_DSA_SHA2_128S = -70101, ED25519 = -19, P256 = -9;
    /** Tags, and encryption with tags. */
    public static final int HMAC_SHA_256 = -70140, AES_256_GMAC = -70141, AES_256_GCM = 3, CHACHA20_POLY1305 = 24;
    /** Key agreement. */
    public static final int ML_KEM_768 = 0x0041, ML_KEM_1024 = 0x0042, X_WING = 0x647A;
}
