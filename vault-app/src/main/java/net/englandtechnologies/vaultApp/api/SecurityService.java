package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.DerivedKeys;
import net.englandtechnologies.vaultApp.api.ApiModels.Ceremony;
import net.englandtechnologies.vaultApp.api.ApiModels.PasskeyInfo;
import net.englandtechnologies.vaultApp.api.ApiModels.PasskeyProgress;
import net.englandtechnologies.vaultApp.api.ApiModels.SecurityStatus;
import net.englandtechnologies.vaultApp.api.ApiModels.TotpSetup;
import tools.jackson.databind.JsonNode;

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
    private final Executor cryptoExecutor;

    public SecurityService(ApiClient api, Executor cryptoExecutor) {
        this.api = api;
        this.cryptoExecutor = cryptoExecutor;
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
                    node.path("passkeyLoginAllowed").asBoolean(false));
        });
    }

    // ---------------------------------------------------------------- authenticator app

    /**
     * Creates a secret for an authenticator app. It is not active until {@link #confirmTotp} succeeds.
     */
    public CompletableFuture<TotpSetup> beginTotp(Session session, char[] password) {
        return withKey(session, password, key -> post(session, "/v1/account/mfa/totp/begin", reauth(key))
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
        return withKey(session, password, key -> post(session, "/v1/account/mfa/totp/disable", reauth(key)).thenApply(n -> null));
    }

    public CompletableFuture<List<String>> newRecoveryCodes(Session session, char[] password) {
        return withKey(session, password, key -> post(session, "/v1/account/mfa/recovery-codes", reauth(key))
                .thenApply(SecurityService::codes));
    }

    // ---------------------------------------------------------------- passkeys

    public CompletableFuture<Ceremony> beginPasskey(Session session, char[] password, String name) {
        return withKey(session, password, key -> {
            String body = api.mapper().createObjectNode().put("currentAuthKey", key).put("name", name).toString();
            return api.call("POST", "/v1/account/mfa/passkeys/begin", session.token(), body).thenApply(api::parseCeremony);
        });
    }

    public CompletableFuture<PasskeyProgress> pollPasskey(Session session, Ceremony ceremony) {
        String body = api.mapper().createObjectNode().put("ceremonyId", ceremony.id()).toString();
        return api.call("POST", "/v1/account/mfa/passkeys/poll", session.token(), body).thenApply(node ->
                new PasskeyProgress(node.path("status").asString("PENDING"), node.path("passkey").path("name").asString(""), codes(node)));
    }

    public CompletableFuture<Void> deletePasskey(Session session, String passkeyId, char[] password) {
        return withKey(session, password, key -> api.call("POST",
                "/v1/account/mfa/passkeys/" + java.net.URLEncoder.encode(passkeyId, java.nio.charset.StandardCharsets.UTF_8) + "/delete",
                session.token(), reauth(key)).thenApply(n -> null));
    }

    /**
     * Sign in with a passkey instead of the password (or go back to the password).
     */
    public CompletableFuture<Void> setPasswordless(Session session, char[] password, boolean enabled) {
        return withKey(session, password, key -> {
            String body = api.mapper().createObjectNode().put("currentAuthKey", key).put("enabled", enabled).toString();
            return api.call("POST", "/v1/account/mfa/passwordless", session.token(), body).thenApply(n -> null);
        });
    }

    // ---------------------------------------------------------------- email

    public CompletableFuture<Void> changeEmail(Session session, char[] password, String email) {
        return withKey(session, password, key -> {
            String body = api.mapper().createObjectNode().put("currentAuthKey", key).put("email", email).toString();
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

    private String reauth(String key) {
        return api.mapper().createObjectNode().put("currentAuthKey", key).toString();
    }

    /**
     * Derives the auth key for the current password, runs the call with it, and wipes the password.
     */
    private <T> CompletableFuture<T> withKey(Session session, char[] password,
                                             java.util.function.Function<String, CompletableFuture<T>> call) {
        CompletableFuture<T> result;
        try {
            result = api.prelogin(session.user().username())
                    .thenApplyAsync(pre -> {
                        try (DerivedKeys keys = ClientKeyDerivation.derive(password, pre.salt(), pre.params())) {
                            return keys.authKeyText();
                        } catch (IllegalArgumentException | IllegalStateException e) {
                            throw new ApiException(ApiException.Kind.PROTOCOL, "Key derivation failed.", e);
                        }
                    }, cryptoExecutor)
                    .thenCompose(call);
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
