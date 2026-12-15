package net.englandtechnologies.vaultApp.api;

import tools.jackson.databind.node.ObjectNode;

import java.util.Base64;

/**
 * What a sensitive request carries to prove the person knows the password again. An account on the old login sends
 * {@code currentAuthKey}. An account on the v2 login sends {@code reauth}: the challenge the server chose and a signature
 * over the {@code etvg-reauth-v2} transcript. The server refuses the auth key for an account on v2, so the client must
 * choose by what it knows about the account ({@link SchemePins}), never by guessing.
 *
 * <p>Holds a key text or a signature, so {@link #toString()} shows nothing.</p>
 */
public final class PasswordProof {

    private final String currentAuthKey;
    private final byte[] challenge;
    private final byte[] signature;

    private PasswordProof(String currentAuthKey, byte[] challenge, byte[] signature) {
        this.currentAuthKey = currentAuthKey;
        this.challenge = challenge;
        this.signature = signature;
    }

    /** The proof for an account on the old login. */
    public static PasswordProof v1(String currentAuthKeyText) {
        return new PasswordProof(currentAuthKeyText, null, null);
    }

    /** The proof for an account on the v2 login. */
    static PasswordProof v2(byte[] challenge, byte[] signature) {
        return new PasswordProof(null, challenge.clone(), signature.clone());
    }

    public boolean isV2() {
        return currentAuthKey == null;
    }

    byte[] challenge() {
        return challenge.clone();
    }

    /** Adds {@code currentAuthKey} or {@code reauth} to a request body. */
    public void addTo(ObjectNode body) {
        if (currentAuthKey != null) {
            body.put("currentAuthKey", currentAuthKey);
        } else {
            body.putObject("reauth")
                    .put("challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(challenge))
                    .put("signature", Base64.getUrlEncoder().withoutPadding().encodeToString(signature));
        }
    }

    @Override
    public String toString() {
        return "PasswordProof[" + (isV2() ? "v2" : "v1") + ", redacted]";
    }
}
