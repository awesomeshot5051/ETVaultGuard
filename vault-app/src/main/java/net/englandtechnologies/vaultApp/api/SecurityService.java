package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.vaultApp.api.ApiModels.Ceremony;
import net.englandtechnologies.vaultApp.api.ApiModels.PasskeyInfo;
import net.englandtechnologies.vaultApp.api.ApiModels.PasskeyProgress;
import net.englandtechnologies.vaultApp.api.ApiModels.SecurityStatus;
import net.englandtechnologies.vaultApp.api.ApiModels.TotpSetup;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;

/**
 * The signed-in user's own security settings: email address, authenticator app, recovery codes and passkeys.
 *
 * <p>Every change asks for the password again. Like everywhere else, the password does not leave this
 * computer: it is turned into the auth key (the same way as at sign-in) and only that is sent. The password
 * array handed in is wiped when the call ends, whatever the outcome.</p>
 */
public final class SecurityService {

    private final ApiClient api;
    private final ReauthService reauthService;

    public SecurityService(ApiClient api, Executor cryptoExecutor) {
        this.api = api;
        this.reauthService = new ReauthService(api, cryptoExecutor);
    }

    // ---------------------------------------------------------------- this computer

    /**
     * @return where this computer's install key is kept, in words for the person, or empty if sign-ins are not tied to a key here
     */
    public java.util.Optional<String> installKeyStorage() {
        return api.binding().storage();
    }

    // ---------------------------------------------------------------- reading

    public CompletableFuture<SecurityStatus> status(Session session) {
        return api.call("GET", "/v1/account/security", session.token(), null).thenApply(node -> {
            List<PasskeyInfo> keys = new ArrayList<>();
            for (JsonNode k : node.path("passkeys")) {
                keys.add(new PasskeyInfo(k.path("id").asString(""), k.path("name").asString(""), k.path("createdAt").asLong(0),
                        k.path("lastUsedAt").isNumber() ? k.path("lastUsedAt").asLong() : null));
            }
            return new SecurityStatus(node.path("email").isString() ? node.path("email").asString() : null,
                    node.path("emailVerified").asBoolean(false), node.path("emailAvailable").asBoolean(false),
                    node.path("totpEnabled").asBoolean(false), node.path("recoveryCodesLeft").asInt(0),
                    node.path("passkeysAvailable").asBoolean(false), Collections.unmodifiableList(keys),
                    node.path("mfaRequired").asBoolean(false), node.path("passkeyLogin").asBoolean(false),
                    node.path("passkeyLoginAllowed").asBoolean(false), node.path("loginScheme").asString(""));
        });
    }

    // ---------------------------------------------------------------- authenticator app

    /**
     * Creates a secret for an authenticator app. It is not active until {@link #confirmTotp} succeeds.
     */
    public CompletableFuture<TotpSetup> beginTotp(Session session, char[] password) {
        return withProof(session, password, proof -> post(session, "/v1/account/mfa/totp/begin", reauth(proof))
                .thenApply(node -> new TotpSetup(requiredText(node, "secret"), requiredText(node, "uri"))));
    }

    /**
     * @return the recovery codes, if this was the account's first second factor (shown once), else empty
     */
    public CompletableFuture<List<String>> confirmTotp(Session session, String code) {
        String body = api.mapper().createObjectNode().put("code", code).toString();
        return api.call("POST", "/v1/account/mfa/totp/confirm", session.token(), body).thenApply(SecurityService::codes);
    }

    public CompletableFuture<Void> disableTotp(Session session, char[] password) {
        return withProof(session, password, proof -> post(session, "/v1/account/mfa/totp/disable", reauth(proof)).thenApply(n -> null));
    }

    public CompletableFuture<List<String>> newRecoveryCodes(Session session, char[] password) {
        return withProof(session, password, proof -> post(session, "/v1/account/mfa/recovery-codes", reauth(proof))
                .thenApply(SecurityService::codes));
    }

    // ---------------------------------------------------------------- passkeys

    public CompletableFuture<Ceremony> beginPasskey(Session session, char[] password, String name) {
        return withProof(session, password, proof -> {
            ObjectNode node = api.mapper().createObjectNode().put("name", name);
            proof.addTo(node);
            String body = node.toString();
            return api.call("POST", "/v1/account/mfa/passkeys/begin", session.token(), body).thenApply(api::parseCeremony);
        });
    }

    public CompletableFuture<PasskeyProgress> pollPasskey(Session session, Ceremony ceremony) {
        String body = api.mapper().createObjectNode().put("ceremonyId", ceremony.id()).toString();
        return api.call("POST", "/v1/account/mfa/passkeys/poll", session.token(), body).thenApply(node ->
                new PasskeyProgress(node.path("status").asString("PENDING"), node.path("passkey").path("name").asString(""), codes(node)));
    }

    public CompletableFuture<Void> deletePasskey(Session session, String passkeyId, char[] password) {
        // The proof names the exact path, so an id that would need percent-encoding is refused rather than encoded.
        // Passkey ids are UUIDs, which never need it.
        return withProof(session, password, proof -> api.call("POST",
                "/v1/account/mfa/passkeys/" + passkeyId + "/delete",
                session.token(), reauth(proof)).thenApply(n -> null));
    }

    /**
     * Sign in with a passkey instead of the password (or go back to the password).
     */
    public CompletableFuture<Void> setPasswordless(Session session, char[] password, boolean enabled) {
        return withProof(session, password, proof -> {
            ObjectNode node = api.mapper().createObjectNode().put("enabled", enabled);
            proof.addTo(node);
            String body = node.toString();
            return api.call("POST", "/v1/account/mfa/passwordless", session.token(), body).thenApply(n -> null);
        });
    }

    // ---------------------------------------------------------------- email

    public CompletableFuture<Void> changeEmail(Session session, char[] password, String email) {
        return withProof(session, password, proof -> {
            ObjectNode node = api.mapper().createObjectNode().put("email", email);
            proof.addTo(node);
            String body = node.toString();
            return api.call("POST", "/v1/account/email/change", session.token(), body).thenApply(n -> null);
        });
    }

    public CompletableFuture<Void> sendEmailCode(Session session) {
        return api.call("POST", "/v1/account/email/send-code", session.token(), null).thenApply(n -> null);
    }

    public CompletableFuture<Void> verifyEmail(Session session, String code) {
        String body = api.mapper().createObjectNode().put("code", code).toString();
        return api.call("POST", "/v1/account/email/verify", session.token(), body).thenApply(n -> null);
    }

    // ---------------------------------------------------------------- helpers

    private CompletableFuture<JsonNode> post(Session session, String path, String body) {
        return api.call("POST", path, session.token(), body);
    }

    private String reauth(PasswordProof proof) {
        ObjectNode body = api.mapper().createObjectNode();
        proof.addTo(body);
        return body.toString();
    }

    /**
     * Proves the password in the form the account's scheme needs, runs the call with that proof, and wipes the password.
     */
    private <T> CompletableFuture<T> withProof(Session session, char[] password,
                                               java.util.function.Function<PasswordProof, CompletableFuture<T>> call) {
        CompletableFuture<T> result;
        try {
            result = reauthService.prove(session, password).thenCompose(call);
        } catch (RuntimeException e) {
            result = CompletableFuture.failedFuture(e);
        }
        return result.whenComplete((value, error) -> Arrays.fill(password, '\0'));
    }

    private static List<String> codes(JsonNode node) {
        List<String> codes = new ArrayList<>();
        for (JsonNode c : node.path("recoveryCodes")) {
            codes.add(c.asString(""));
        }
        return Collections.unmodifiableList(codes);
    }

    private static String requiredText(JsonNode node, String field) {
        JsonNode value = node.path(field);
        if (!value.isString() || value.asString().isEmpty()) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "The server response is missing " + field + ".");
        }
        return value.asString();
    }
}
