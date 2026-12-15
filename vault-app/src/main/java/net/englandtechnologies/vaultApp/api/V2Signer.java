package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.login.LoginTranscript;
import net.englandtechnologies.crypto.login.SigningKey;
import net.englandtechnologies.vaultApp.api.ApiModels.Prelogin;
import net.englandtechnologies.vaultApp.api.ApiModels.V2Begin;

/**
 * The checks and the signing that every v2 exchange shares (login, proof of the password again, registering a key),
 * so none of them can skip a check.
 */
final class V2Signer {

    private V2Signer() {
    }

    /**
     * Before anything is derived or signed: the server must name itself as the host of the configured address (the transcript
     * holds that name, and a mismatch means the answer came from somewhere else), and its password-protection settings
     * must pass the same floor and pins as at the old login.
     *
     * @throws ApiException SERVER_ID_MISMATCH, or KDF_REJECTED from the guard
     */
    static void check(ApiClient api, String username, V2Begin begin) {
        if (!api.origin().matchesServerId(begin.serverId())) {
            throw new ApiException(ApiException.Kind.SERVER_ID_MISMATCH,
                    "The server's name in its answer is not the host of the configured server address. Nothing was signed.");
        }
        api.guard().checkPrelogin(username, new Prelogin(begin.salt(), begin.params(), begin.kdfVersion()));
    }

    /** The thumbprint of the key a session is tied to, or the empty string for an unbound session. */
    static String sessionThumbprint(ApiClient api, Session session) {
        return api.binding().isBound(session.token()) ? api.binding().thumbprint().orElse("") : "";
    }

    /**
     * @param purpose            LOGIN, REAUTH or REGISTER
     * @param signer             the key that signs (the login key derived from the password)
     * @param publicKeyInside    the public key the transcript names (the signer's, or for REGISTER the new key's)
     * @param installThumbprint  the thumbprint of the key the session or login is tied to, or ""
     * @param salt               the salt inside the transcript
     * @param kdf                the settings inside the transcript
     */
    static byte[] sign(LoginTranscript.Purpose purpose, SigningKey signer, String serverId, String username, byte[] challenge,
                       byte[] publicKeyInside, String installThumbprint, byte[] salt, LoginTranscript.Kdf kdf) {
        byte[] transcript = LoginTranscript.encode(purpose, LoginTranscript.PROTOCOL_VERSION, LoginTranscript.SCHEME_SIG,
                serverId, username, challenge, publicKeyInside, installThumbprint, salt, kdf);
        return signer.sign(transcript);
    }

    static LoginTranscript.Kdf kdfOf(V2Begin begin) {
        return new LoginTranscript.Kdf(begin.kdfVersion(), begin.params().iterations(), begin.params().memoryKiB(),
                begin.params().parallelism());
    }
}
