package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.ClientKeyDerivation;
import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.crypto.login.DpopProofBuilder;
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
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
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
    private final InstallBinding binding;
    private final SchemePins schemePins;
    private final ServerOrigin origin;

    /**
     * @param config validated application configuration
     * @throws IllegalStateException if a custom certificate file cannot be loaded
     */
    public ApiClient(AppConfig config) {
        this(config, KdfGuard.permissive());
    }

    /**
     * A client that does not bind sessions and keeps its scheme pins in memory only.
     *
     * @param guard decides whether the password-protection settings a server returns may be used. Every prelogin and
     *              kdf-defaults answer goes through it before any caller derives a key from it.
     */
    public ApiClient(AppConfig config, KdfGuard guard) {
        this(config, guard, InstallBinding.off(), SchemePins.inMemory());
    }

    /**
     * @param binding    this computer's install key and what is known about the server's binding
     * @param schemePins which accounts have moved to the v2 login on this computer
     */
    public ApiClient(AppConfig config, KdfGuard guard, InstallBinding binding, SchemePins schemePins) {
        this.guard = guard;
        this.binding = binding;
        this.schemePins = schemePins;
        this.baseUri = URI.create(config.serverUrl());
        if (!"https".equalsIgnoreCase(baseUri.getScheme())) {
            throw new IllegalArgumentException("The server URL must be https.");
        }
        this.origin = ServerOrigin.of(config.serverUrl());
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

    public InstallBinding binding() {
        return binding;
    }

    public SchemePins schemePins() {
        return schemePins;
    }

    /**
     * @return the origin and host of the configured server address, the only source of {@code htu} and of the server id check
     */
    public ServerOrigin origin() {
        return origin;
    }

    /**
     * Exchanges the derived auth key for a session.
     */
    public CompletableFuture<ApiModels.LoginAnswer> login(String username, String authKeyText) {
        String body = mapper.createObjectNode().put("username", username).put("authKey", authKeyText).toString();
        return exec("POST", "/v1/auth/login", null, body, true).thenApply(this::loginAnswer);
    }

    /**
     * The first step of the v2 login: asks for a challenge and the account's password-protection settings.
     *
     * @throws ApiException of kind UNSUPPORTED (in the future) when the server has no v2 login
     */
    public CompletableFuture<ApiModels.V2Begin> beginV2(String username) {
        ObjectNode request = mapper.createObjectNode().put("username", username);
        request.putArray("schemes").add("sig");
        String body = request.toString();
        return post("/v2/auth/begin", null, body).thenApply(this::parseV2Begin);
    }

    /**
     * The second step of the v2 login: the signature over the transcript. The request carries a proof of this computer's
     * install key when the server binds, and the transcript the caller signed named that key's thumbprint.
     */
    public CompletableFuture<ApiModels.LoginAnswer> loginV2(String username, byte[] challenge, byte[] signature) {
        String body = mapper.createObjectNode().put("username", username).put("challenge", b64(challenge))
                .put("signature", b64(signature)).toString();
        return exec("POST", "/v2/auth/login", null, body, true).thenApply(this::loginAnswer);
    }

    /** A challenge for proving the password again, for the signed-in account. */
    public CompletableFuture<ApiModels.V2Begin> beginReauth(String token) {
        return post("/v2/auth/reauth/begin", token, null).thenApply(this::parseV2Begin);
    }

    /** A challenge for registering a v2 key, for the signed-in account. */
    public CompletableFuture<ApiModels.V2Begin> beginUpgrade(String token) {
        return post("/v2/auth/upgrade/begin", token, null).thenApply(this::parseV2Begin);
    }

    /**
     * Registers the v2 key for the signed-in account.
     *
     * @param mfaMethod {@code totp} or {@code recovery}, or null when the account has no authenticator app
     */
    public CompletableFuture<Void> upgrade(String token, String currentAuthKeyText, byte[] publicKey, byte[] challenge,
                                           byte[] signature, String mfaMethod, String mfaCode) {
        ObjectNode body = mapper.createObjectNode().put("currentAuthKey", currentAuthKeyText).put("publicKey", b64(publicKey))
                .put("challenge", b64(challenge)).put("signature", b64(signature));
        if (mfaMethod != null) {
            body.putObject("mfa").put("method", mfaMethod).put("code", mfaCode);
        }
        return post("/v2/auth/upgrade", token, body.toString()).thenApply(node -> null);
    }

    /** A challenge for creating an account with this name (public). */
    public CompletableFuture<ApiModels.RegisterBegin> beginRegistration(String username) {
        String body = mapper.createObjectNode().put("username", username).toString();
        return post("/v2/auth/register/begin", null, body).thenApply(this::parseRegisterBegin);
    }

    /**
     * Creates an account that signs in with the v2 login from the start. The request carries a proof of this computer's install key
     * when the server binds, and the signature covers that key's thumbprint.
     *
     * @return ACTIVE or PENDING
     */
    public CompletableFuture<String> registerV2(ApiModels.NewV2Account account) {
        ObjectNode body = v2AccountBody(account);
        if (account.email() != null) {
            body.put("email", account.email());
        }
        return exec("POST", "/v2/auth/register", null, body.toString(), true).thenApply(reply -> reply.node().path("status").asString("PENDING"));
    }

    /** An administrator creates a user or an admin that signs in with the v2 login from the start. */
    public CompletableFuture<CreatedUser> createUserV2(String token, Role role, boolean enabled, ApiModels.NewV2Account account) {
        ObjectNode body = v2AccountBody(account).put("role", role.name()).put("status", enabled ? "ACTIVE" : "DISABLED");
        if (account.email() != null) {
            body.put("email", account.email());
        }
        return post("/v2/users", token, body.toString()).thenApply(this::parseCreatedUser);
    }

    private ObjectNode v2AccountBody(ApiModels.NewV2Account account) {
        return mapper.createObjectNode()
                .put("username", account.username())
                .put("displayName", account.displayName())
                .put("salt", b64(account.salt()))
                .put("iterations", account.params().iterations())
                .put("memoryKiB", account.params().memoryKiB())
                .put("parallelism", account.params().parallelism())
                .put("version", account.version())
                .put("publicKey", b64(account.publicKey()))
                .put("challenge", b64(account.challenge()))
                .put("signature", b64(account.signature()));
    }

    private ApiModels.RegisterBegin parseRegisterBegin(JsonNode node) {
        try {
            if (!node.path("ok").asBoolean(false) || !"sig".equals(node.path("scheme").asString("")) || node.path("version").asInt(-1) != 1) {
                throw new IllegalArgumentException("Unsupported login scheme.");
            }
            byte[] challenge = ClientKeyDerivation.decodeBase64Url(requiredText(node, "challenge"));
            if (challenge.length != 32) {
                throw new IllegalArgumentException("Unexpected challenge length.");
            }
            return new ApiModels.RegisterBegin(requiredText(node, "serverId"), requiredText(node, "username"), challenge);
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Unacceptable registration challenge: " + e.getMessage(), e);
        }
    }

    private static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** Parses a login answer and remembers that the session it carries is tied to the key, if the request carried a proof. */
    private ApiModels.LoginAnswer loginAnswer(Reply reply) {
        ApiModels.LoginAnswer answer = parseLoginAnswer(reply.node());
        if (answer instanceof LoginResult done && reply.proofSent()) {
            binding.markBound(done.token());
        }
        return answer;
    }

    private LoginResult loginResult(Reply reply) {
        LoginResult done = parseLogin(reply.node());
        if (reply.proofSent()) {
            binding.markBound(done.token());
        }
        return done;
    }

    /**
     * The second step of signing in with an authenticator-app code or a recovery code.
     *
     * @param method {@code totp} or {@code recovery}
     */
    public CompletableFuture<LoginResult> verifySecondFactor(String mfaToken, String method, String code) {
        String body = mapper.createObjectNode().put("mfaToken", mfaToken).put("method", method).put("code", code).toString();
        return exec("POST", "/v1/auth/mfa/verify", null, body, true).thenApply(this::loginResult);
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
        return exec("POST", "/v1/auth/mfa/passkey/poll", null, body, true).thenApply(reply ->
                reply.node().has("token") ? java.util.Optional.of(loginResult(reply)) : java.util.Optional.<LoginResult>empty());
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
        return post("/v1/auth/logout", token, null).thenApply(node -> {
            binding.forget(token);
            return null;
        });
    }

    /**
     * @return true if the server reports it is online and can reach its database
     */
    public CompletableFuture<Boolean> health() {
        return get("/v1/health").thenApply(node -> "ONLINE".equals(node.path("status").asString("")));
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
                new ApiModels.PasswordlessStart(parseCeremony(node), requiredPollToken(node), optionalUserCode(node)));
    }

    public CompletableFuture<java.util.Optional<LoginResult>> pollPasswordless(ApiModels.PasswordlessStart start) {
        String body = mapper.createObjectNode().put("ceremonyId", start.ceremony().id()).put("pollToken", start.pollToken()).toString();
        return exec("POST", "/v1/auth/passkey/poll", null, body, true).thenApply(reply ->
                reply.node().has("token") ? java.util.Optional.of(loginResult(reply)) : java.util.Optional.<LoginResult>empty());
    }

    /** The approval code, which must be eight characters of the unambiguous alphabet; absent only for an older server. */
    private static String optionalUserCode(JsonNode node) {
        JsonNode value = node.path("userCode");
        if (value.isMissingNode() || value.isNull()) {
            return null;
        }
        if (!value.isString() || !value.asString().matches("[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{8}")) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Unacceptable passkey response: the approval code has the wrong shape.");
        }
        return value.asString();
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

    /**
     * Changes the password of an account on the v2 login (see {@link ApiModels.PasswordChangeV2}).
     */
    public CompletableFuture<Void> changePasswordV2(String token, ApiModels.PasswordChangeV2 change) {
        ObjectNode body = mapper.createObjectNode();
        body.putObject("reauth").put("challenge", b64(change.reauthChallenge())).put("signature", b64(change.reauthSignature()));
        body.put("salt", b64(change.newSalt()))
                .put("iterations", change.params().iterations())
                .put("memoryKiB", change.params().memoryKiB())
                .put("parallelism", change.params().parallelism())
                .put("version", change.version())
                .put("newPublicKey", b64(change.newPublicKey()))
                .put("newKeySignature", b64(change.newKeySignature()));
        if (change.vaultSlot() != null) {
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
        return exec(method, path, token, jsonBody, false).thenApply(Reply::node);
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

    /**
     * A session the server made from another one (switch user). The server ties it to the same key as the session it came
     * from, so it is bound exactly when that one is.
     */
    LoginResult toLoginResultFor(String originatingToken, JsonNode node) {
        LoginResult result = parseLogin(node);
        if (binding.isBound(originatingToken)) {
            binding.markBound(result.token());
        }
        return result;
    }

    private CompletableFuture<JsonNode> get(String path) {
        return exec("GET", path, null, null, false).thenApply(Reply::node);
    }

    private CompletableFuture<JsonNode> post(String path, String bearerToken, String jsonBody) {
        return exec("POST", path, bearerToken, jsonBody, false).thenApply(Reply::node);
    }

    /**
     * What came back, and whether the request carried a proof of this computer's install key. A session token that
     * arrives in a reply to a request with a proof is tied to that key by the server.
     */
    private record Reply(JsonNode node, boolean proofSent) {
    }

    /** One request, ready to send. */
    private record Prepared(HttpRequest request, boolean proofSent) {
    }

    /**
     * The one place every request is built and sent. It attaches the session token with the right scheme, the {@code DPoP}
     * proof and the {@code Content-Digest} header (both computed over the exact bytes sent), reads {@code DPoP-Nonce} and
     * {@code Date} from every response, and retries exactly once when the server asks for a new nonce.
     *
     * @param bindLogin true for a request that carries no token but starts or finishes a sign-in: it carries a proof when
     *                  the server binds, so the session it creates is tied to this computer's key
     */
    private CompletableFuture<Reply> exec(String method, String path, String token, String jsonBody, boolean bindLogin) {
        return attempt(method, path, token, jsonBody, bindLogin, false);
    }

    private CompletableFuture<Reply> attempt(String method, String path, String token, String jsonBody, boolean bindLogin,
                                             boolean retried) {
        Prepared prepared;
        try {
            prepared = prepare(method, path, token, jsonBody, bindLogin);
        } catch (IllegalArgumentException | IllegalStateException e) {
            // For example a path that would need percent-encoding: the proof must name exactly what is sent, so it is refused.
            return CompletableFuture.failedFuture(new ApiException(ApiException.Kind.PROTOCOL,
                    "The request could not be prepared safely: " + e.getMessage(), e));
        }
        return http.sendAsync(prepared.request(), HttpResponse.BodyHandlers.ofInputStream())
                .handle((response, error) -> {
                    if (error != null) {
                        return CompletableFuture.<Reply>failedFuture(translateTransportError(error));
                    }
                    try {
                        observe(response);
                        return CompletableFuture.completedFuture(new Reply(interpret(response), prepared.proofSent()));
                    } catch (ApiException e) {
                        if (e.kind() == ApiException.Kind.USE_DPOP_NONCE && !retried) {
                            // The fresh nonce is already stored. A new proof, a new jti, the same body.
                            return attempt(method, path, token, jsonBody, bindLogin, true);
                        }
                        if (e.kind() == ApiException.Kind.USE_DPOP_NONCE) {
                            return CompletableFuture.<Reply>failedFuture(new ApiException(ApiException.Kind.PROTOCOL,
                                    "The server asked for a new nonce twice in a row."));
                        }
                        return CompletableFuture.<Reply>failedFuture(e);
                    }
                })
                .thenCompose(future -> future);
    }

    private Prepared prepare(String method, String path, String token, String jsonBody, boolean bindLogin) {
        int query = path.indexOf('?');
        String rawPath = query < 0 ? path : path.substring(0, query);
        byte[] body = jsonBody == null ? null : jsonBody.getBytes(StandardCharsets.UTF_8);
        boolean bound = token != null && binding.isBound(token);
        boolean prove = binding.canProve() && (bound || (token == null && bindLogin));
        if (bound && !prove) {
            throw new IllegalStateException("The session is tied to a key that is not available.");
        }
        HttpRequest.Builder builder = HttpRequest.newBuilder(baseUri.resolve(path))
                .timeout(requestTimeout)
                .header("Accept", "application/json");
        if (token != null) {
            builder.header("Authorization", (bound ? "DPoP " : "Bearer ") + token);
        }
        if (prove) {
            DpopProofBuilder.Built built = binding.builder().build(method, origin.origin(), rawPath, binding.nonce(),
                    bound ? token : null, body);
            builder.header("DPoP", built.proof());
            if (built.contentDigest() != null) {
                builder.header("Content-Digest", built.contentDigest());
            }
        }
        if (body != null) {
            builder.header("Content-Type", "application/json");
            builder.method(method, HttpRequest.BodyPublishers.ofByteArray(body));
        } else {
            // A real Content-Length of 0 (the server rejects chunked requests), and no body means no digest.
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        }
        return new Prepared(builder.build(), prove);
    }

    /** Reads {@code DPoP-Nonce} and {@code Date} from any response, including errors. Never throws. */
    private void observe(HttpResponse<?> response) {
        response.headers().firstValue("DPoP-Nonce").ifPresent(binding::acceptNonce);
        response.headers().firstValue("Date").ifPresent(date -> {
            try {
                binding.observeServerTime(ZonedDateTime.parse(date, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant(), binding.now());
            } catch (RuntimeException ignored) {
                // A Date that cannot be read says nothing about the clock.
            }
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
        if (status == 401 && "use_dpop_nonce".equals(code)) {
            return new ApiException(ApiException.Kind.USE_DPOP_NONCE, "The server asked for a new nonce.");
        }
        if (status == 401 && "invalid_dpop_proof".equals(code)) {
            return invalidProof();
        }
        if (status == 403 && "binding_required".equals(code)) {
            return new ApiException(ApiException.Kind.BINDING_REQUIRED, "The server requires a session tied to this computer's key.");
        }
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

    /**
     * The server gives no reason for a refused proof. If this computer's clock is far from the server's (proofs allow a minute),
     * that is the explanation to show; otherwise it is reported as a refusal and is not retried.
     */
    private ApiException invalidProof() {
        long skew = binding.clockSkewSeconds();
        if (Math.abs(skew) > 30) {
            long minutes = Math.max(1, Math.round(Math.abs(skew) / 60.0));
            return new ApiException(ApiException.Kind.CLOCK_SKEW, "Your computer's clock is about "
                    + (Math.abs(skew) < 90 ? Math.abs(skew) + " seconds" : minutes + " minutes") + (skew > 0 ? " ahead of" : " behind")
                    + " the server's. Check your system clock (turn on automatic time) and try again.");
        }
        return new ApiException(ApiException.Kind.BINDING_REJECTED, "The server did not accept this computer's proof for the request.");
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

    private ApiModels.V2Begin parseV2Begin(JsonNode node) {
        try {
            if (!node.path("ok").asBoolean(false) || !"sig".equals(node.path("scheme").asString(""))
                    || node.path("version").asInt(-1) != 1 || !"argon2id".equals(node.path("kdf").asString(""))) {
                throw new IllegalArgumentException("Unsupported login scheme.");
            }
            byte[] challenge = ClientKeyDerivation.decodeBase64Url(requiredText(node, "challenge"));
            byte[] salt = ClientKeyDerivation.decodeBase64Url(requiredText(node, "salt"));
            if (challenge.length != 32 || salt.length != ClientKeyDerivation.SALT_BYTES) {
                throw new IllegalArgumentException("Unexpected challenge or salt length.");
            }
            KdfParameters params = new KdfParameters(
                    requiredInt(node, "iterations"), requiredInt(node, "memoryKiB"), requiredInt(node, "parallelism"));
            return new ApiModels.V2Begin(requiredText(node, "serverId"), 1, "sig", requiredText(node, "username"), challenge, salt,
                    params, requiredInt(node, "kdfVersion"));
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "Unacceptable login challenge: " + e.getMessage(), e);
        }
    }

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
