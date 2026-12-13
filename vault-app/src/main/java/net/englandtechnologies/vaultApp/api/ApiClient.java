package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.vaultApp.api.ApiModels.CreatedUser;
import net.englandtechnologies.vaultApp.api.ApiModels.KdfDefaults;
import net.englandtechnologies.vaultApp.api.ApiModels.Keepalive;
import net.englandtechnologies.vaultApp.api.ApiModels.LoginResult;
import net.englandtechnologies.vaultApp.api.ApiModels.NewAccount;
import net.englandtechnologies.vaultApp.api.ApiModels.Prelogin;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;
import net.englandtechnologies.vaultApp.api.ApiModels.UserInfo;
import net.englandtechnologies.vaultApp.config.AppConfig;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.json.JsonMapper;

import javax.net.ssl.SSLException;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

/**
 * HTTPS client for the login API. One shared {@link HttpClient}.
 *
 * <ul>
 * <li>https only: the base URL is checked at construction and redirects are never followed</li>
 * <li>all calls are asynchronous; every failure arrives as an {@link ApiException}</li>
 * <li>responses are read with a size cap, so a hostile server cannot exhaust memory</li>
 * <li>nothing secret is logged here (no passwords, auth keys or tokens)</li>
 * </ul>
 */
public final class ApiClient {

    private static final int MAX_RESPONSE_BYTES = 64 * 1024;
    private static final long DEFAULT_RETRY_AFTER_SECONDS = 60;
    private static final long MAX_RETRY_AFTER_SECONDS = 3600;

    private final HttpClient http;
    private final URI baseUri;
    private final Duration requestTimeout;
    private final ObjectMapper mapper = JsonMapper.builder().build();
    private final KdfGuard guard;

    /**
     * @param config validated application configuration
     * @throws IllegalStateException if a custom certificate file cannot be loaded
     */
    public ApiClient(AppConfig config) {
        this(config, KdfGuard.permissive());
    }

    /**
     * @param guard decides whether the password-protection settings a server returns may be used. Every prelogin and
     *              kdf-defaults answer goes through it before any caller derives a key from it.
     */
    public ApiClient(AppConfig config, KdfGuard guard) {
        this.guard = guard;
        this.baseUri = URI.create(config.serverUrl());
        if (!"https".equalsIgnoreCase(baseUri.getScheme())) {
            throw new IllegalArgumentException("The server URL must be https.");
        }
        this.requestTimeout = config.requestTimeout();
        HttpClient.Builder builder = HttpClient.newBuilder()
                .connectTimeout(config.connectTimeout())
                .followRedirects(HttpClient.Redirect.NEVER)
                .version(HttpClient.Version.HTTP_1_1);
        if (config.serverCaFile() != null) {
            builder.sslContext(TlsTrust.sslContextTrusting(config.serverCaFile()));
        }
        this.http = builder.build();
    }

    // ---------------------------------------------------------------- calls

    /**
     * Asks for the Argon2 inputs for a username.
     */
    public CompletableFuture<Prelogin> prelogin(String username) {
        return post("/v1/auth/prelogin", null, mapper.createObjectNode().put("username", username).toString())
                .thenApply(this::parsePrelogin)
                .thenApply(pre -> {
                    // Before anything is derived from the answer: a downgrade is stopped while nothing has been sent.
                    guard.checkPrelogin(username, pre);
                    return pre;
                });
    }

    /**
     * @return the guard that checks the password-protection settings servers return
     */
    public KdfGuard guard() {
        return guard;
    }

    /**
     * Exchanges the derived auth key for a session.
     */
    public CompletableFuture<ApiModels.LoginAnswer> login(String username, String authKeyText) {
        String body = mapper.createObjectNode().put("username", username).put("authKey", authKeyText).toString();
        return post("/v1/auth/login", null, body).thenApply(this::parseLoginAnswer);
    }

    /**
     * The second step of signing in with an authenticator-app code or a recovery code.
     *
     * @param method {@code totp} or {@code recovery}
     */
    public CompletableFuture<LoginResult> verifySecondFactor(String mfaToken, String method, String code) {
        String body = mapper.createObjectNode().put("mfaToken", mfaToken).put("method", method).put("code", code).toString();
        return post("/v1/auth/mfa/verify", null, body).thenApply(this::parseLogin);
    }

    /**
     * Starts the passkey step of a sign-in: the person opens the returned address in a web browser.
     */
    public CompletableFuture<ApiModels.Ceremony> startPasskeySignIn(String mfaToken) {
        String body = mapper.createObjectNode().put("mfaToken", mfaToken).toString();
        return post("/v1/auth/mfa/passkey/start", null, body).thenApply(this::parseCeremony);
    }

    /**
     * Asks whether the browser has finished. Empty means not yet.
     */
    public CompletableFuture<java.util.Optional<LoginResult>> pollPasskeySignIn(String mfaToken, String ceremonyId) {
        String body = mapper.createObjectNode().put("mfaToken", mfaToken).put("ceremonyId", ceremonyId).toString();
        return post("/v1/auth/mfa/passkey/poll", null, body).thenApply(node ->
                node.has("token") ? java.util.Optional.of(parseLogin(node)) : java.util.Optional.<LoginResult>empty());
    }

    /**
     * Extends the session and refreshes the allowed actions.
     */
    public CompletableFuture<Keepalive> keepalive(String token) {
        return post("/v1/auth/keepalive", token, null).thenApply(this::parseKeepalive);
    }

    /**
     * Ends the session on the server.
     */
    public CompletableFuture<Void> logout(String token) {
        return post("/v1/auth/logout", token, null).thenApply(node -> null);
    }

    /**
     * @return true if the server reports it is online and can reach its database
     */
    public CompletableFuture<Boolean> health() {
        HttpRequest request = HttpRequest.newBuilder(baseUri.resolve("/v1/health"))
                .timeout(requestTimeout)
                .header("Accept", "application/json")
                .GET()
                .build();
        return send(request).thenApply(node -> "ONLINE".equals(node.path("status").asString("")));
    }

    /**
     * Whether people may register themselves, and the password policy that applies. Public.
     */
    public CompletableFuture<ApiModels.RegistrationInfo> registrationInfo() {
        return get("/v1/registration/status").thenApply(node -> {
            JsonNode p = node.path("policy");
            return new ApiModels.RegistrationInfo(node.path("mode").asString("DISABLED"),
                    new net.englandtechnologies.passwords.PasswordPolicy(
                            p.path("minLength").asInt(net.englandtechnologies.passwords.PasswordPolicy.FLOOR_LENGTH),
                            p.path("maxLength").asInt(net.englandtechnologies.passwords.PasswordPolicy.CEILING_LENGTH),
                            p.path("requireUppercase").asBoolean(false), p.path("requireNumber").asBoolean(false),
                            p.path("requireSpecial").asBoolean(false), p.path("minEntropyBits").asInt(0),
                            p.path("expirationDays").asInt(90)),
                    node.path("passkeyLogin").asBoolean(false));
        });
    }

    /**
     * Starts a sign-in with a passkey alone (when the person chose that instead of the password).
     */
    public CompletableFuture<ApiModels.PasswordlessStart> startPasswordless() {
        return post("/v1/auth/passkey/start", null, null).thenApply(node ->
                new ApiModels.PasswordlessStart(parseCeremony(node), requiredPollToken(node)));
    }

    public CompletableFuture<java.util.Optional<LoginResult>> pollPasswordless(ApiModels.PasswordlessStart start) {
        String body = mapper.createObjectNode().put("ceremonyId", start.ceremony().id()).put("pollToken", start.pollToken()).toString();
        return post("/v1/auth/passkey/poll", null, body).thenApply(node ->
                node.has("token") ? java.util.Optional.of(parseLogin(node)) : java.util.Optional.<LoginResult>empty());
    }

    private static String requiredPollToken(JsonNode node) {
        try {
            return requiredText(node, "pollToken");
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Unacceptable passkey response: " + e.getMessage(), e);
        }
    }

    /**
     * Creates an account for someone who has none. There is no role: the server always makes a standard user.
     *
     * @return ACTIVE (can sign in now) or PENDING (waits for an administrator)
     */
    public CompletableFuture<String> register(NewAccount account) {
        return post("/v1/register", null, accountBody(account).toString()).thenApply(node -> node.path("status").asString("PENDING"));
    }

    /**
     * The Argon2 parameters the server requires for a new account.
     */
    public CompletableFuture<KdfDefaults> kdfDefaults() {
        return get("/v1/kdf/defaults").thenApply(this::parseKdfDefaults).thenApply(defaults -> {
            guard.checkNewAccount(defaults);
            return defaults;
        });
    }

    /**
     * Creates a user or an admin. Needs a session with the right to create accounts.
     *
     * @param role    USER or ADMIN
     * @param enabled false creates the account disabled
     */
    public CompletableFuture<CreatedUser> createUser(String token, Role role, boolean enabled, NewAccount account) {
        ObjectNode body = accountBody(account).put("role", role.name()).put("status", enabled ? "ACTIVE" : "DISABLED");
        return post("/v1/users", token, body.toString()).thenApply(this::parseCreatedUser);
    }

    /**
     * Changes the signed-in user's own password.
     */
    public CompletableFuture<Void> changePassword(String token, ApiModels.PasswordChange change) {
        ObjectNode body = mapper.createObjectNode()
                .put("currentAuthKey", change.currentAuthKeyText())
                .put("salt", Base64.getUrlEncoder().withoutPadding().encodeToString(change.newSalt()))
                .put("iterations", change.params().iterations())
                .put("memoryKiB", change.params().memoryKiB())
                .put("parallelism", change.params().parallelism())
                .put("version", change.version())
                .put("newAuthKey", change.newAuthKeyText());
        if (change.vaultSlot() != null) {
            // The new key slot travels with the new password key, so the server stores both or neither.
            body.put("expectedRevision", change.expectedRevision());
            body.set("vaultSlot", VaultApi.slotToJson(mapper, change.vaultSlot()));
        }
        return post("/v1/auth/change-password", token, body.toString()).thenApply(node -> null);
    }

    private ObjectNode accountBody(NewAccount account) {
        ObjectNode body = accountFields(account);
        if (account.email() != null) {
            body.put("email", account.email());
        }
        return body;
    }

    private ObjectNode accountFields(NewAccount account) {
        return mapper.createObjectNode()
                .put("username", account.username())
                .put("displayName", account.displayName())
                .put("salt", Base64.getUrlEncoder().withoutPadding().encodeToString(account.salt()))
                .put("iterations", account.params().iterations())
                .put("memoryKiB", account.params().memoryKiB())
                .put("parallelism", account.params().parallelism())
                .put("version", account.version())
                .put("authKey", account.authKeyText());
    }

    // ---------------------------------------------------------------- transport

    /**
     * Sends any request and returns the parsed JSON body. Used by {@link AdminApi}.
     *
     * @param method    GET, POST, PUT, PATCH or DELETE
     * @param token     bearer token, or null
     * @param jsonBody  the JSON body, or null for none
     */
    CompletableFuture<JsonNode> call(String method, String path, String token, String jsonBody) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(baseUri.resolve(path))
                .timeout(requestTimeout)
                .header("Accept", "application/json");
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        if (jsonBody != null) {
            builder.header("Content-Type", "application/json");
            builder.method(method, HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8));
        } else if ("GET".equals(method) || "DELETE".equals(method)) {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            // A real Content-Length of 0: the server rejects chunked requests.
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        }
        return send(builder.build());
    }

    /**
     * @return the administration calls on this client
     */
    public AdminApi admin() {
        return new AdminApi(this);
    }

    ObjectMapper mapper() {
        return mapper;
    }

    LoginResult toLoginResult(JsonNode node) {
        return parseLogin(node);
    }

    private CompletableFuture<JsonNode> get(String path) {
        HttpRequest request = HttpRequest.newBuilder(baseUri.resolve(path))
                .timeout(requestTimeout)
                .header("Accept", "application/json")
                .GET()
                .build();
        return send(request);
    }

    private CompletableFuture<JsonNode> post(String path, String bearerToken, String jsonBody) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(baseUri.resolve(path))
                .timeout(requestTimeout)
                .header("Accept", "application/json");
        if (bearerToken != null) {
            builder.header("Authorization", "Bearer " + bearerToken);
        }
        if (jsonBody != null) {
            builder.header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8));
        } else {
            // A real Content-Length of 0: the server rejects chunked requests.
            builder.POST(HttpRequest.BodyPublishers.noBody());
        }
        return send(builder.build());
    }

    private CompletableFuture<JsonNode> send(HttpRequest request) {
        return http.sendAsync(request, HttpResponse.BodyHandlers.ofInputStream())
                .handle((response, error) -> {
                    if (error != null) {
                        throw translateTransportError(error);
                    }
                    return interpret(response);
                });
    }

    private JsonNode interpret(HttpResponse<InputStream> response) {
        int status = response.statusCode();
        byte[] body;
        try (InputStream in = response.body()) {
            body = readCapped(in);
        } catch (IOException e) {
            throw new ApiException(ApiException.Kind.TRANSPORT, "Could not read the server response.", e);
        }
        JsonNode node;
        try {
            node = body.length == 0 ? mapper.createObjectNode() : mapper.readTree(body);
        } catch (RuntimeException e) {
            if (status >= 500) {
                throw new ApiException(ApiException.Kind.SERVER_UNAVAILABLE, "Server error " + status + ".");
            }
            String type = response.headers().firstValue("Content-Type").orElse("none");
            String via = response.headers().firstValue("Server").orElse("unknown");
            throw new ApiException(ApiException.Kind.PROTOCOL,
                    "The server sent a non-JSON response (HTTP " + status + ", content type " + type
                            + ", server " + via + "). The URL probably does not point at the ETVaultGuard API.", e);
        }
        if (status == 200) {
            return node;
        }
        throw errorFor(status, node, response);
    }

    private ApiException errorFor(int status, JsonNode node, HttpResponse<?> response) {
        String code = node.path("error").asString("");
        if (status == 401 && "invalid_credentials".equals(code)) {
            return new ApiException(ApiException.Kind.INVALID_CREDENTIALS, "Invalid credentials.");
        }
        if (status == 409 && "vault_conflict".equals(code)) {
            return new ApiException(ApiException.Kind.VAULT_CONFLICT, "The vault key slots changed on the server.");
        }
        if (status == 400 && "vault_slot_required".equals(code)) {
            return new ApiException(ApiException.Kind.VAULT_SLOT_REQUIRED, "The vault key slot is required.");
        }
        if (status == 403 && "registration_closed".equals(code)) {
            return new ApiException(ApiException.Kind.REGISTRATION_CLOSED, "Registration is closed.");
        }
        if (status == 403) {
            return new ApiException(ApiException.Kind.FORBIDDEN, "Not allowed.");
        }
        if (status == 409 && "template_exists".equals(code)) {
            return new ApiException(ApiException.Kind.TEMPLATE_EXISTS, "That permission set name is taken.");
        }
        if (status == 409 && "permission_exists".equals(code)) {
            return new ApiException(ApiException.Kind.PERMISSION_EXISTS, "That permission already exists.");
        }
        if (status == 404 || status == 405) {
            return new ApiException(ApiException.Kind.UNSUPPORTED,
                    "The server does not know this request (HTTP " + status + ", " + code + ").");
        }
        if (status == 409 && "email_taken".equals(code)) {
            return new ApiException(ApiException.Kind.EMAIL_TAKEN, "That email address is already in use.");
        }
        if (status == 409 && "username_taken".equals(code)) {
            return new ApiException(ApiException.Kind.USERNAME_TAKEN, "That username is taken.");
        }
        if (status == 401) {
            return new ApiException(ApiException.Kind.INVALID_SESSION, "The session is no longer valid.");
        }
        if (status == 429) {
            return new ApiException(ApiException.Kind.RATE_LIMITED, "Rate limited.",
                    retryAfter(response), null);
        }
        if (status == 400) {
            return new ApiException(ApiException.Kind.BAD_REQUEST, "The server rejected the request (" + code + ").");
        }
        if (status >= 500) {
            return new ApiException(ApiException.Kind.SERVER_UNAVAILABLE, "Server error " + status + " (" + code + ").");
        }
        return new ApiException(ApiException.Kind.PROTOCOL, "Unexpected response " + status + " (" + code + ").");
    }

    private static long retryAfter(HttpResponse<?> response) {
        String header = response.headers().firstValue("Retry-After").orElse(null);
        if (header == null) {
            return DEFAULT_RETRY_AFTER_SECONDS;
        }
        try {
            long seconds = Long.parseLong(header.trim());
            return Math.max(1, Math.min(seconds, MAX_RETRY_AFTER_SECONDS));
        } catch (NumberFormatException e) {
            return DEFAULT_RETRY_AFTER_SECONDS;
        }
    }

    private static byte[] readCapped(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        while ((read = in.read(buffer)) != -1) {
            if (out.size() + read > MAX_RESPONSE_BYTES) {
                throw new IOException("Response too large.");
            }
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    private static RuntimeException translateTransportError(Throwable error) {
        Throwable cause = error;
        while (cause instanceof CompletionException && cause.getCause() != null) {
            cause = cause.getCause();
        }
        if (cause instanceof ApiException api) {
            return api;
        }
        for (Throwable t = cause; t != null; t = t.getCause()) {
            if (t instanceof SSLException) {
                return new ApiException(ApiException.Kind.TLS,
                        "TLS failure: " + t.getClass().getSimpleName() + ": " + t.getMessage(), cause);
            }
        }
        if (cause instanceof HttpTimeoutException) {
            return new ApiException(ApiException.Kind.TRANSPORT, "The request timed out.", cause);
        }
        if (cause instanceof IOException) {
            return new ApiException(ApiException.Kind.TRANSPORT,
                    "Connection failed: " + cause.getClass().getSimpleName(), cause);
        }
        return new ApiException(ApiException.Kind.TRANSPORT,
                "Request failed: " + cause.getClass().getSimpleName(), cause);
    }

    // ---------------------------------------------------------------- parsing

    private Prelogin parsePrelogin(JsonNode node) {
        try {
            if (!"argon2id".equals(node.path("kdf").asString(""))) {
                throw new IllegalArgumentException("Unsupported key derivation function.");
            }
            byte[] salt = ClientKeyDerivation.decodeBase64Url(requiredText(node, "salt"));
            if (salt.length != ClientKeyDerivation.SALT_BYTES) {
                throw new IllegalArgumentException("Unexpected salt length.");
            }
            KdfParameters params = new KdfParameters(
                    requiredInt(node, "iterations"), requiredInt(node, "memoryKiB"), requiredInt(node, "parallelism"));
            return new Prelogin(salt, params, node.path("version").asInt(1));
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Unacceptable prelogin response: " + e.getMessage(), e);
        }
    }

    private ApiModels.LoginAnswer parseLoginAnswer(JsonNode node) {
        if (!node.path("mfaRequired").asBoolean(false)) {
            return parseLogin(node);
        }
        try {
            List<String> methods = new ArrayList<>();
            for (JsonNode m : node.path("methods")) {
                methods.add(m.asString(""));
            }
            return new ApiModels.MfaChallenge(requiredText(node, "mfaToken"), node.path("expiresInSeconds").asInt(300),
                    Collections.unmodifiableList(methods));
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Unacceptable login response: " + e.getMessage(), e);
        }
    }

    ApiModels.Ceremony parseCeremony(JsonNode node) {
        try {
            String url = requiredText(node, "url");
            if (!url.startsWith("https://")) {
                // The address is opened in a browser. Never open anything but a secure web address.
                throw new IllegalArgumentException("The passkey address is not https.");
            }
            return new ApiModels.Ceremony(requiredText(node, "ceremonyId"), url, node.path("expiresInSeconds").asInt(300));
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Unacceptable passkey response: " + e.getMessage(), e);
        }
    }

    private LoginResult parseLogin(JsonNode node) {
        try {
            JsonNode user = node.path("user");
            return new LoginResult(
                    requiredText(node, "token"),
                    Instant.ofEpochMilli(requiredLong(node, "expiresAt")),
                    Duration.ofSeconds(requiredInt(node, "idleTimeoutSeconds")),
                    new UserInfo(requiredText(user, "id"), requiredText(user, "username"),
                            requiredText(user, "displayName"),
                            user.path("mustChangePassword").asBoolean(false), parseRole(user.path("role").asString("USER")),
                            user.path("mfaSetupRequired").asBoolean(false)),
                    actions(node));
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Unacceptable login response: " + e.getMessage(), e);
        }
    }

    private KdfDefaults parseKdfDefaults(JsonNode node) {
        try {
            if (!"argon2id".equals(node.path("kdf").asString(""))) {
                throw new IllegalArgumentException("Unsupported key derivation function.");
            }
            return new KdfDefaults(new KdfParameters(
                    requiredInt(node, "iterations"), requiredInt(node, "memoryKiB"), requiredInt(node, "parallelism")),
                    node.path("version").asInt(1));
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Unacceptable parameters: " + e.getMessage(), e);
        }
    }

    private CreatedUser parseCreatedUser(JsonNode node) {
        try {
            JsonNode user = node.path("user");
            return new CreatedUser(requiredText(user, "id"), requiredText(user, "username"),
                    requiredText(user, "displayName"), parseRole(user.path("role").asString("USER")));
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Unacceptable response: " + e.getMessage(), e);
        }
    }

    private static Role parseRole(String text) {
        try {
            return Role.valueOf(text);
        } catch (IllegalArgumentException e) {
            return Role.USER; // an unknown role never grants anything in the UI
        }
    }

    private Keepalive parseKeepalive(JsonNode node) {
        try {
            return new Keepalive(
                    Instant.ofEpochMilli(requiredLong(node, "expiresAt")),
                    Duration.ofSeconds(requiredInt(node, "idleTimeoutSeconds")),
                    actions(node));
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Unacceptable keepalive response: " + e.getMessage(), e);
        }
    }

    private static List<String> actions(JsonNode node) {
        JsonNode array = node.path("allowedActions");
        List<String> result = new ArrayList<>();
        if (array.isArray()) {
            for (JsonNode item : array) {
                result.add(item.asString(""));
            }
        }
        return Collections.unmodifiableList(result);
    }

    private static String requiredText(JsonNode node, String field) {
        JsonNode value = node.path(field);
        if (!value.isString() || value.asString().isEmpty()) {
            throw new IllegalArgumentException("Missing field " + field + ".");
        }
        return value.asString();
    }

    private static int requiredInt(JsonNode node, String field) {
        JsonNode value = node.path(field);
        if (!value.isIntegralNumber() || !value.canConvertToInt()) {
            throw new IllegalArgumentException("Missing or invalid field " + field + ".");
        }
        return value.asInt();
    }

    private static long requiredLong(JsonNode node, String field) {
        JsonNode value = node.path(field);
        if (!value.isIntegralNumber()) {
            throw new IllegalArgumentException("Missing or invalid field " + field + ".");
        }
        return value.asLong();
    }

    // ---------------------------------------------------------------- TLS
}
