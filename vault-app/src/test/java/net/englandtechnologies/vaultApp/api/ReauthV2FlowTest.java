package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.crypto.login.SigningKey;
import net.englandtechnologies.vaultApp.api.ApiException.Kind;
import net.englandtechnologies.vaultApp.api.StubServer.Seen;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.concurrent.CompletionException;

import static net.englandtechnologies.vaultApp.api.V2Fixture.*;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Every call that proves the password again: an account on the old login sends the auth key as before, an account that has moved
 * to v2 sends a signature over a fresh server challenge and never an auth key.
 */
class ReauthV2FlowTest {

    private static final String DEFAULTS = "{\"kdf\":\"argon2id\",\"iterations\":1,\"memoryKiB\":8192,\"parallelism\":1,\"version\":1}";
    private static final String PRELOGIN = "{\"kdf\":\"argon2id\",\"salt\":\"" + b64(SALT) + "\",\"iterations\":1,\"memoryKiB\":8192,"
            + "\"parallelism\":1,\"version\":1}";

    @TempDir
    Path dir;
    V2Fixture f;

    @BeforeEach
    void start() throws Exception {
        f = new V2Fixture(dir);
    }

    @AfterEach
    void stop() throws Exception {
        f.close();
    }

    private static SigningKey newKey() {
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        return SigningKey.fromSeed(seed);
    }

    private static ApiException failure(Runnable run) {
        return (ApiException) assertThrows(CompletionException.class, run::run).getCause();
    }

    // ------------------------------------------------------------------ authenticator app setup (the sensitive-call shape)

    @Test
    void anAccountOnV2SendsASignatureAndNeverAnAuthKey() {
        f.stub.on("POST", "/v2/auth/reauth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v1/account/mfa/totp/begin", ok("{\"secret\":\"S\",\"uri\":\"otpauth://x\"}"));
        ApiClient client = f.client(false);
        client.schemePins().raise("bob", SchemePins.State.V2);

        new SecurityService(client, f.crypto).beginTotp(sessionOf(TOKEN), PASSWORD.toCharArray()).join();

        Seen seen = only(f.stub.requests(), "/v1/account/mfa/totp/begin");
        JsonNode body = json(seen.body());
        assertFalse(body.has("currentAuthKey"), seen.body());
        assertArrayEquals(CHALLENGE, unb64(body.path("reauth").path("challenge").asString()));
        byte[] expected = transcript("etvg-reauth-v2", "localhost", "bob", CHALLENGE, SIGN_PUBLIC_KEY, "", SALT, 1, 1, 8192, 1);
        assertTrue(ed25519Verifies(SIGN_PUBLIC_KEY, expected, unb64(body.path("reauth").path("signature").asString())));
        assertEquals(0, count(f.stub.requests(), "/v1/auth/prelogin"), "no prelogin and no auth key derivation for a v2 account");
        for (Seen s : f.stub.requests()) {
            assertFalse(s.body().contains(V1_AUTH_KEY));
        }
    }

    @Test
    void theSignedTranscriptNamesTheKeyTheSessionIsBoundTo() {
        f.stub.on("POST", "/v2/auth/reauth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v1/account/mfa/totp/disable", ok("{\"ok\":true}"));
        InstallBinding binding = InstallBinding.withKey(newKey());
        ApiClient client = f.client(binding, SchemePins.inMemory());
        client.schemePins().raise("bob", SchemePins.State.V2);
        binding.acceptNonce("bm9uY2UtMQ");
        binding.markBound(TOKEN);

        new SecurityService(client, f.crypto).disableTotp(sessionOf(TOKEN), PASSWORD.toCharArray()).join();

        JsonNode reauth = json(only(f.stub.requests(), "/v1/account/mfa/totp/disable").body()).path("reauth");
        byte[] expected = transcript("etvg-reauth-v2", "localhost", "bob", CHALLENGE, SIGN_PUBLIC_KEY,
                binding.thumbprint().orElseThrow(), SALT, 1, 1, 8192, 1);
        assertTrue(ed25519Verifies(SIGN_PUBLIC_KEY, expected, unb64(reauth.path("signature").asString())));
        // The challenge request itself was made with a proof, because the session is bound.
        assertTrue(decodeProof(only(f.stub.requests(), "/v2/auth/reauth/begin").header("dpop")).signatureOk());
    }

    @Test
    void anAccountThatIsStillOnTheOldLoginSendsTheAuthKeyAsBefore() {
        f.stub.on("POST", "/v1/auth/prelogin", ok(PRELOGIN));
        f.stub.on("POST", "/v1/account/mfa/totp/begin", ok("{\"secret\":\"S\",\"uri\":\"otpauth://x\"}"));
        ApiClient client = f.client(false);

        new SecurityService(client, f.crypto).beginTotp(sessionOf(TOKEN), PASSWORD.toCharArray()).join();

        JsonNode body = json(only(f.stub.requests(), "/v1/account/mfa/totp/begin").body());
        assertEquals(V1_AUTH_KEY, body.path("currentAuthKey").asString());
        assertFalse(body.has("reauth"));
        assertEquals(0, count(f.stub.requests(), "/v2/auth/reauth/begin"));
    }

    @Test
    void aReauthChallengeFromAnotherServerNameIsNeverSigned() {
        f.stub.on("POST", "/v2/auth/reauth/begin", ok(begin("evil.example")));
        ApiClient client = f.client(false);
        client.schemePins().raise("bob", SchemePins.State.V2);
        ApiException e = failure(() -> new SecurityService(client, f.crypto).beginTotp(sessionOf(TOKEN), PASSWORD.toCharArray()).join());
        assertEquals(Kind.SERVER_ID_MISMATCH, e.kind());
        assertEquals(1, f.stub.requests().size(), "only the challenge request was made");
    }

    @Test
    void theOtherSensitiveSecurityCallsFollowTheSameRule() {
        f.stub.on("POST", "/v2/auth/reauth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v1/account/mfa/recovery-codes", ok("{\"recoveryCodes\":[\"a\"]}"));
        f.stub.on("POST", "/v1/account/mfa/passkeys/begin", ok("{\"ceremonyId\":\"c\",\"url\":\"https://x.test/p\",\"expiresInSeconds\":60}"));
        f.stub.on("POST", "/v1/account/mfa/passkeys/3f2b8d1e-0a5c-4b0e-9d7a-6c1f5a8e2b90/delete", ok("{\"ok\":true}"));
        f.stub.on("POST", "/v1/account/mfa/passwordless", ok("{\"ok\":true}"));
        f.stub.on("POST", "/v1/account/email/change", ok("{\"ok\":true}"));
        ApiClient client = f.client(false);
        client.schemePins().raise("bob", SchemePins.State.V2);
        SecurityService security = new SecurityService(client, f.crypto);
        Session session = sessionOf(TOKEN);

        security.newRecoveryCodes(session, PASSWORD.toCharArray()).join();
        security.beginPasskey(session, PASSWORD.toCharArray(), "laptop").join();
        security.deletePasskey(session, "3f2b8d1e-0a5c-4b0e-9d7a-6c1f5a8e2b90", PASSWORD.toCharArray()).join();
        security.setPasswordless(session, PASSWORD.toCharArray(), true).join();
        security.changeEmail(session, PASSWORD.toCharArray(), "bob@example.test").join();

        for (Seen s : f.stub.requests()) {
            if (s.path().startsWith("/v2/")) {
                continue;
            }
            JsonNode body = json(s.body());
            assertFalse(body.has("currentAuthKey"), s.path());
            assertTrue(body.path("reauth").has("signature"), s.path());
        }
        assertEquals("laptop", json(only(f.stub.requests(), "/v1/account/mfa/passkeys/begin").body()).path("name").asString());
        assertEquals("bob@example.test", json(only(f.stub.requests(), "/v1/account/email/change").body()).path("email").asString());
    }

    @Test
    void aPasskeyIdThatWouldNeedEncodingIsRefusedNotEncodedWhileTheSessionIsBound() {
        f.stub.on("POST", "/v2/auth/reauth/begin", ok(begin("localhost")));
        InstallBinding binding = InstallBinding.withKey(newKey());
        ApiClient client = f.client(binding, SchemePins.inMemory());
        client.schemePins().raise("bob", SchemePins.State.V2);
        binding.acceptNonce("bm9uY2UtMQ");
        binding.markBound(TOKEN);
        ApiException e = failure(() -> new SecurityService(client, f.crypto)
                .deletePasskey(sessionOf(TOKEN), "a b/c", PASSWORD.toCharArray()).join());
        assertEquals(Kind.PROTOCOL, e.kind());
        assertEquals(0, count(f.stub.requests(), "/v1/account/mfa/passkeys/a b/c/delete"));
    }

    // ------------------------------------------------------------------ switch user

    @Test
    void switchUserProvesThePasswordByTheAccountsSchemeAndTheNewSessionFollowsTheActorsBinding() {
        f.stub.on("POST", "/v2/auth/reauth/begin", ok(begin("localhost")));
        f.stub.on("POST", "/v1/admin/switch-user", ok(loginOk(TOKEN2)));
        InstallBinding binding = InstallBinding.withKey(newKey());
        ApiClient bound = f.client(binding, SchemePins.inMemory());
        bound.schemePins().raise("bob", SchemePins.State.V2);
        binding.acceptNonce("bm9uY2UtMQ");
        binding.markBound(TOKEN);

        Session switched = new SwitchUserService(bound, bound.admin(), f.crypto).switchTo(sessionOf(TOKEN), "target-1", PASSWORD.toCharArray()).join();

        JsonNode body = json(only(f.stub.requests(), "/v1/admin/switch-user").body());
        assertEquals("target-1", body.path("targetUserId").asString());
        assertFalse(body.has("currentAuthKey"));
        assertTrue(body.path("reauth").has("signature"));
        assertTrue(binding.isBound(switched.token()), "the server ties a switched session to the SuperAdmin's key");

        // An unbound SuperAdmin session gives an unbound switched session.
        InstallBinding other = InstallBinding.withKey(newKey());
        ApiClient unbound = f.client(other, SchemePins.inMemory());
        unbound.schemePins().raise("bob", SchemePins.State.V2);
        other.acceptNonce("bm9uY2UtMQ");
        Session switched2 = new SwitchUserService(unbound, unbound.admin(), f.crypto).switchTo(sessionOf(TOKEN), "target-1", PASSWORD.toCharArray()).join();
        assertFalse(other.isBound(switched2.token()));
    }

    @Test
    void switchUserOnTheOldLoginSendsTheAuthKey() {
        f.stub.on("POST", "/v1/auth/prelogin", ok(PRELOGIN));
        f.stub.on("POST", "/v1/admin/switch-user", ok(loginOk(TOKEN2)));
        ApiClient client = f.client(false);
        new SwitchUserService(client, client.admin(), f.crypto).switchTo(sessionOf(TOKEN), "target-1", PASSWORD.toCharArray()).join();
        assertEquals(V1_AUTH_KEY, json(only(f.stub.requests(), "/v1/admin/switch-user").body()).path("currentAuthKey").asString());
    }

    // ------------------------------------------------------------------ change password

    @Test
    void aV2PasswordChangeSignsTheOldProofAndRegistersTheNewKeyWithItsOwnSignature() {
        f.stub.on("POST", "/v2/auth/reauth/begin", ok(begin("localhost")));
        f.stub.on("GET", "/v1/kdf/defaults", ok(DEFAULTS));
        f.stub.on("POST", "/v1/auth/change-password", ok("{\"ok\":true}"));
        ApiClient client = f.client(false);
        client.schemePins().raise("bob", SchemePins.State.V2);

        new PasswordService(client, f.crypto).changePassword(sessionOf(TOKEN), PASSWORD.toCharArray(), "a brand new passphrase".toCharArray()).join();

        JsonNode body = json(only(f.stub.requests(), "/v1/auth/change-password").body());
        assertFalse(body.has("currentAuthKey") || body.has("newAuthKey"), "no auth key in either direction: " + body);
        byte[] reauthTranscript = transcript("etvg-reauth-v2", "localhost", "bob", CHALLENGE, SIGN_PUBLIC_KEY, "", SALT, 1, 1, 8192, 1);
        assertTrue(ed25519Verifies(SIGN_PUBLIC_KEY, reauthTranscript, unb64(body.path("reauth").path("signature").asString())));

        byte[] newSalt = unb64(body.path("salt").asString());
        byte[] newPublic = unb64(body.path("newPublicKey").asString());
        // The new key is the one the new password derives with the new salt.
        try (DerivedKeys keys = ClientKeyDerivation.derive("a brand new passphrase".toCharArray(), newSalt, new KdfParameters(1, 8192, 1));
             SigningKey expected = SigningKey.fromSeed(keys.signSeedCopy())) {
            assertArrayEquals(expected.publicKey(), newPublic);
        }
        byte[] registerTranscript = transcript("etvg-register-v2", "localhost", "bob", CHALLENGE, newPublic, "", newSalt, 1, 1, 8192, 1);
        assertTrue(ed25519Verifies(newPublic, registerTranscript, unb64(body.path("newKeySignature").asString())),
                "the new key signs the same challenge, the new salt and the new cost");
        assertEquals(1, body.path("iterations").asInt());
        assertEquals(0, count(f.stub.requests(), "/v1/auth/prelogin"));
    }

    @Test
    void aPasswordChangeOnTheOldLoginStillSendsTwoAuthKeys() {
        f.stub.on("POST", "/v1/auth/prelogin", ok(PRELOGIN));
        f.stub.on("GET", "/v1/kdf/defaults", ok(DEFAULTS));
        f.stub.on("POST", "/v1/auth/change-password", ok("{\"ok\":true}"));
        new PasswordService(f.client(false), f.crypto).changePassword(sessionOf(TOKEN), PASSWORD.toCharArray(), "a brand new passphrase".toCharArray()).join();
        JsonNode body = json(only(f.stub.requests(), "/v1/auth/change-password").body());
        assertEquals(V1_AUTH_KEY, body.path("currentAuthKey").asString());
        assertTrue(body.has("newAuthKey"));
        assertFalse(body.has("reauth") || body.has("newPublicKey"));
    }

    @Test
    void theVaultSlotCallCarriesTheProofInTheFormTheAccountNeeds() {
        f.stub.on("PUT", "/v1/vault/slots", ok("{\"revision\":1,\"slots\":[]}"));
        ApiClient client = f.client(false);
        new VaultApi(client).replace(TOKEN, PasswordProof.v1(V1_AUTH_KEY), 0, java.util.List.of()).join();
        assertEquals(V1_AUTH_KEY, json(f.stub.last().body()).path("currentAuthKey").asString());
        new VaultApi(client).replace(TOKEN, PasswordProof.v2(CHALLENGE, new byte[64]), 0, java.util.List.of()).join();
        JsonNode body = json(f.stub.last().body());
        assertFalse(body.has("currentAuthKey"));
        assertTrue(body.path("reauth").has("challenge"));
    }
}
