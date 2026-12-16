package net.englandtechnologies.crypto.vault;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * The recovery key: 256 random bits that open a {@link SlotType#RECOVERY} key slot, for a person who has forgotten the password.
 * It is made on this computer, shown once, and never sent anywhere (the server only ever holds the slot it opens).
 *
 * <p><b>Text form.</b> Crockford's base32 (no I, L, O or U, so a printed key is hard to misread), 52 characters for the 32 bytes, then 4
 * check characters, written in 14 groups of 4 separated by dashes:
 * {@code XXXX-XXXX-...-CCCC}. The check characters are the first 20 bits of
 * {@code SHA-256("etvg-recovery-key-check-v1" || key)}. They exist only to tell a typing mistake from a wrong key: the slot is
 * authenticated by AES-GCM either way. When reading, case, dashes and spaces are ignored, and {@code O} reads as 0 and {@code I}
 * and {@code L} as 1. The last data character carries 4 padding bits that must be zero, so each key has exactly one text.</p>
 *
 * <p>Call {@link #close()} as soon as the key is no longer needed.</p>
 */
public final class RecoveryKey implements AutoCloseable {

    public static final int BYTES = 32;
    /** Characters of the key itself (256 bits in groups of 5). */
    static final int DATA_CHARS = 52;
    static final int CHECK_CHARS = 4;
    private static final String ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    private static final byte[] CHECK_LABEL = "etvg-recovery-key-check-v1".getBytes(StandardCharsets.US_ASCII);

    private final byte[] key;
    private boolean closed;

    private RecoveryKey(byte[] key) {
        this.key = key;
    }

    /** @return a new random recovery key */
    public static RecoveryKey generate() {
        byte[] bytes = new byte[BYTES];
        new SecureRandom().nextBytes(bytes);
        return new RecoveryKey(bytes);
    }

    /** Takes a copy; the caller still wipes its own array. */
    public static RecoveryKey of(byte[] bytes) {
        if (bytes == null || bytes.length != BYTES) {
            throw new IllegalArgumentException("A recovery key is 32 bytes.");
        }
        return new RecoveryKey(bytes.clone());
    }

    /** @return a copy of the key bytes. The caller wipes the copy. */
    public byte[] copyBytes() {
        if (closed) {
            throw new IllegalStateException("The recovery key is closed.");
        }
        return key.clone();
    }

    /**
     * @return the text to show the person, for example {@code 0123-4567-...}. This is the only place the key is turned into text, and
     * the String cannot be wiped, so a caller shows it once and drops it.
     */
    public String display() {
        byte[] bytes = copyBytes();
        try {
            StringBuilder text = new StringBuilder(DATA_CHARS + CHECK_CHARS);
            encode(bytes, DATA_CHARS, text);
            byte[] check = check(bytes);
            encode(check, CHECK_CHARS, text);
            StringBuilder grouped = new StringBuilder();
            for (int i = 0; i < text.length(); i += 4) {
                if (i > 0) {
                    grouped.append('-');
                }
                grouped.append(text, i, i + 4);
            }
            return grouped.toString();
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /**
     * Reads the text form.
     *
     * @throws VaultException MALFORMED if the length, a character, the padding or the check characters are wrong. The message says which
     *                        kind of mistake it is, without saying anything about the key.
     */
    public static RecoveryKey parse(String text) {
        if (text == null) {
            throw malformed("Enter the recovery key.");
        }
        StringBuilder clean = new StringBuilder();
        for (char c : text.toCharArray()) {
            if (c == '-' || Character.isWhitespace(c)) {
                continue;
            }
            char u = Character.toUpperCase(c);
            if (u == 'O') {
                u = '0';
            } else if (u == 'I' || u == 'L') {
                u = '1';
            }
            clean.append(u);
        }
        if (clean.length() != DATA_CHARS + CHECK_CHARS) {
            throw malformed("The recovery key has " + (DATA_CHARS + CHECK_CHARS) + " letters and digits (in groups of 4). Check that none are missing.");
        }
        byte[] bytes = decode(clean.substring(0, DATA_CHARS), BYTES);
        byte[] check = null;
        try {
            check = check(bytes);
            if (!sameCheck(check, clean.substring(DATA_CHARS))) {
                throw malformed("That is not a valid recovery key: a character is wrong. Check it against the printed copy.");
            }
            return new RecoveryKey(bytes.clone());
        } finally {
            Arrays.fill(bytes, (byte) 0);
            if (check != null) {
                Arrays.fill(check, (byte) 0);
            }
        }
    }

    @Override
    public void close() {
        closed = true;
        Arrays.fill(key, (byte) 0);
    }

    @Override
    public String toString() {
        return "RecoveryKey[redacted]";
    }

    // ------------------------------------------------------------------ encoding

    private static VaultException malformed(String message) {
        return new VaultException(VaultException.Kind.MALFORMED, message);
    }

    /** Writes the first {@code chars} characters of the base32 form of {@code bytes} (5 bits each, zero padded at the end). */
    private static void encode(byte[] bytes, int chars, StringBuilder out) {
        int buffer = 0;
        int bits = 0;
        int written = 0;
        for (byte b : bytes) {
            if (written >= chars) {
                break;
            }
            buffer = (buffer << 8) | (b & 0xFF);
            bits += 8;
            while (bits >= 5 && written < chars) {
                out.append(ALPHABET.charAt((buffer >> (bits - 5)) & 31));
                bits -= 5;
                written++;
            }
            buffer &= (1 << bits) - 1;
        }
        if (written < chars) {
            out.append(ALPHABET.charAt((buffer << (5 - bits)) & 31));
        }
    }

    /** Decodes exactly {@code expectedBytes} bytes, refusing characters outside the alphabet and non-zero padding bits. */
    private static byte[] decode(String chars, int expectedBytes) {
        byte[] out = new byte[expectedBytes];
        int buffer = 0;
        int bits = 0;
        int index = 0;
        for (int i = 0; i < chars.length(); i++) {
            int value = ALPHABET.indexOf(chars.charAt(i));
            if (value < 0) {
                throw malformed("That is not a valid recovery key: a character is not allowed. Check it against the printed copy.");
            }
            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8 && index < expectedBytes) {
                out[index++] = (byte) (buffer >> (bits - 8));
                bits -= 8;
                buffer &= (1 << bits) - 1;
            }
        }
        if (index != expectedBytes && expectedBytes == BYTES) {
            throw malformed("The recovery key is too short.");
        }
        if (expectedBytes == BYTES && buffer != 0) {
            throw malformed("That is not a valid recovery key: the last character is wrong.");
        }
        return out;
    }

    /** @return the SHA-256 of the label and key; the first 20 bits are the check characters */
    private static byte[] check(byte[] key) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(CHECK_LABEL);
            digest.update(key);
            return digest.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static boolean sameCheck(byte[] digest, String givenChars) {
        StringBuilder expected = new StringBuilder();
        encode(digest, CHECK_CHARS, expected);
        return MessageDigest.isEqual(expected.toString().getBytes(StandardCharsets.US_ASCII), givenChars.getBytes(StandardCharsets.US_ASCII));
    }
}
