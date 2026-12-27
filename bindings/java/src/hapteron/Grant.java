package hapteron;

import java.time.Instant;

/** The grantor gave its word to the grantee, from one second to another, both included. See {@link Signer#grant}. */
public record Grant(byte[] grantor, byte[] grantee, Instant since, Instant until, byte[] evidence, byte[] content) {}
