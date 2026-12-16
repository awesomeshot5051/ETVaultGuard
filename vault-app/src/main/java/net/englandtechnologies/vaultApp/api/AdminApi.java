package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.passwords.PasswordPolicy;
import net.englandtechnologies.vaultApp.api.ApiModels.AccessEntry;
import net.englandtechnologies.vaultApp.api.ApiModels.AdminContact;
import net.englandtechnologies.vaultApp.api.ApiModels.LoginResult;
import net.englandtechnologies.vaultApp.api.ApiModels.Message;
import net.englandtechnologies.vaultApp.api.ApiModels.Role;
import net.englandtechnologies.vaultApp.api.ApiModels.TemplateRef;
import net.englandtechnologies.vaultApp.api.ApiModels.UserAccess;
import net.englandtechnologies.vaultApp.api.ApiModels.UserSummary;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.CompletableFuture;

/**
 * The administration calls: user management, access control, password policy, switch user and
 * messages. Every call needs a session token. The server decides whether it is allowed; the
 * client only hides what it knows will be refused.
 */
public final class AdminApi {

    private final ApiClient api;

    public AdminApi(ApiClient api) {
        this.api = api;
    }

    // ---------------------------------------------------------------- users

    public CompletableFuture<List<UserSummary>> listUsers(String token) {
        return api.call("GET", "/v1/admin/users", token, null).thenApply(node -> {
            List<UserSummary> result = new ArrayList<>();
            for (JsonNode u : node.path("users")) {
                result.add(new UserSummary(text(u, "id"), text(u, "username"), text(u, "displayName"),
                        role(text(u, "role")), text(u, "status"),
                        u.path("lastLoginAt").isNumber() ? u.path("lastLoginAt").asLong() : null,
                        u.path("mfaRequired").asBoolean(false), u.path("mfaEnabled").asBoolean(false)));
            }
            return result;
        });
    }

    /**
     * @param role   USER or ADMIN, or null to leave unchanged
     * @param status ACTIVE or DISABLED, or null to leave unchanged
     */
    public CompletableFuture<Void> updateUser(String token, String userId, Role role, String status) {
        ObjectNode body = api.mapper().createObjectNode();
        if (role != null) body.put("role", role.name());
        if (status != null) body.put("status", status);
        return api.call("PATCH", "/v1/admin/users/" + encode(userId), token, body.toString()).thenApply(n -> null);
    }

    /**
     * Removes every second factor of an account (authenticator app, recovery codes, passkeys), for a person who
     * lost them. The password is untouched.
     */
    public CompletableFuture<Void> resetSecondFactors(String token, String userId) {
        return api.call("POST", "/v1/admin/users/" + encode(userId) + "/mfa-reset", token, null).thenApply(n -> null);
    }

    /**
     * Requires (or stops requiring) a second factor of one account.
     */
    public CompletableFuture<Void> setMfaRequirement(String token, String userId, boolean required) {
        String body = api.mapper().createObjectNode().put("required", required).toString();
        return api.call("PUT", "/v1/admin/users/" + encode(userId) + "/mfa-requirement", token, body).thenApply(n -> null);
    }

    /**
     * SuperAdmin only.
     */
    public CompletableFuture<ApiModels.MfaPolicy> getMfaPolicy(String token) {
        return api.call("GET", "/v1/system/mfa-policy", token, null).thenApply(node ->
                new ApiModels.MfaPolicy(node.path("requiredFor").asString("NONE"), node.path("passkeyLoginAllowed").asBoolean(false)));
    }

    public CompletableFuture<Void> setMfaPolicy(String token, ApiModels.MfaPolicy policy) {
        String body = api.mapper().createObjectNode().put("requiredFor", policy.requiredFor())
                .put("passkeyLoginAllowed", policy.passkeyLoginAllowed()).toString();
        return api.call("PUT", "/v1/system/mfa-policy", token, body).thenApply(n -> null);
    }

    public CompletableFuture<Void> deleteUser(String token, String userId) {
        return api.call("DELETE", "/v1/admin/users/" + encode(userId), token, null).thenApply(n -> null);
    }

    /**
     * @return the canonical new username
     */
    public CompletableFuture<String> changeUsername(String token, String newUsername) {
        String body = api.mapper().createObjectNode().put("newUsername", newUsername).toString();
        return api.call("POST", "/v1/auth/change-username", token, body).thenApply(node -> text(node, "username"));
    }

    // ---------------------------------------------------------------- access control

    /**
     * A name never goes into the address (a space or a non-ASCII letter would need percent-encoding there, and a request tied to this
     * computer's key names its exact path). It is sent in the body of a POST. A server that does not have those routes (404) is an
     * older server, and then, only for a name that needs no encoding, the old route with the name in the address is used.
     */
    public CompletableFuture<List<AccessEntry>> templateAccess(String token, String template) {
        String body = api.mapper().createObjectNode().put("name", template).toString();
        return olderServerFallback(api.call("POST", "/v1/admin/access/templates/get", token, body), template,
                () -> api.call("GET", "/v1/admin/access/templates/" + template, token, null)).thenApply(AdminApi::entries);
    }

    public CompletableFuture<Void> setTemplateAccess(String token, String template, Collection<String> granted) {
        ObjectNode body = api.mapper().createObjectNode().put("name", template);
        ArrayNode array = body.putArray("granted");
        granted.forEach(array::add);
        return olderServerFallback(api.call("POST", "/v1/admin/access/templates/update", token, body.toString()), template,
                () -> api.call("PUT", "/v1/admin/access/templates/" + template, token, grantedBody(granted)))
                .thenApply(n -> null);
    }

    /** Runs {@code old} instead only if the new route does not exist (an older server) and the name is safe to put in an address. */
    private CompletableFuture<JsonNode> olderServerFallback(CompletableFuture<JsonNode> attempt, String name,
                                                            java.util.function.Supplier<CompletableFuture<JsonNode>> old) {
        return attempt.handle((node, error) -> {
            if (error == null) {
                return CompletableFuture.completedFuture(node);
            }
            Throwable cause = error instanceof java.util.concurrent.CompletionException && error.getCause() != null ? error.getCause() : error;
            if (cause instanceof ApiException failure && failure.kind() == ApiException.Kind.UNSUPPORTED
                    && name != null && name.matches("[A-Za-z0-9._~-]{1,64}")) {
                return old.get();
            }
            return CompletableFuture.<JsonNode>failedFuture(cause);
        }).thenCompose(future -> future);
    }

    /**
     * What a user effectively has, and which custom permission sets they hold.
     */
    public CompletableFuture<UserAccess> userAccess(String token, String userId) {
        return api.call("GET", "/v1/admin/access/users/" + encode(userId), token, null)
                .thenApply(node -> new UserAccess(entries(node), templates(node.path("templates"))));
    }

    /**
     * Sets what the user ends up with. {@code granted} lists every permission the user should have.
     */

    public CompletableFuture<Void> setUserAccess(String token, String userId, Collection<String> granted) {
        return api.call("PUT", "/v1/admin/access/users/" + encode(userId), token, grantedBody(granted))
                .thenApply(n -> null);
    }

    /**
     * Creates a custom permission (SuperAdmin only).
     *
     * @param action lower case words joined by dots, for example {@code reports.view}
     */
    public CompletableFuture<Void> createPermission(String token, String action, String description) {
        String body = api.mapper().createObjectNode().put("action", action).put("description", description).toString();
        return api.call("POST", "/v1/admin/access/permissions", token, body).thenApply(n -> null);
    }

    /**
     * Deletes a custom permission and every grant of it (SuperAdmin only).
     */
    public CompletableFuture<Void> deletePermission(String token, String action) {
        String body = api.mapper().createObjectNode().put("action", action).toString();
        return olderServerFallback(api.call("POST", "/v1/admin/access/permissions/delete", token, body), action,
                () -> api.call("DELETE", "/v1/admin/access/permissions/" + action, token, null)).thenApply(n -> null);
    }

    // ---------------------------------------------------------------- permission sets (templates)

    /**
     * @return every set: the standard and admin sets first, then the custom ones by name
     */
    public CompletableFuture<List<TemplateRef>> listTemplates(String token) {
        return api.call("GET", "/v1/admin/access/templates", token, null).thenApply(node -> templates(node.path("templates")));
    }

    /**
     * Creates a named custom permission set (SuperAdmin only).
     */
    public CompletableFuture<Void> createTemplate(String token, String name, Collection<String> granted) {
        ObjectNode body = api.mapper().createObjectNode().put("name", name);
        ArrayNode array = body.putArray("granted");
        granted.forEach(array::add);
        return api.call("POST", "/v1/admin/access/templates", token, body.toString()).thenApply(n -> null);
    }

    /**
     * Deletes a custom set and takes it away from every user (SuperAdmin only).
     */
    public CompletableFuture<Void> deleteTemplate(String token, String name) {
        String body = api.mapper().createObjectNode().put("name", name).toString();
        return olderServerFallback(api.call("POST", "/v1/admin/access/templates/delete", token, body), name,
                () -> api.call("DELETE", "/v1/admin/access/templates/" + name, token, null)).thenApply(n -> null);
    }

    /**
     * Sets which custom sets a user has.
     */
    public CompletableFuture<Void> setUserTemplates(String token, String userId, Collection<String> names) {
        ObjectNode body = api.mapper().createObjectNode();
        ArrayNode array = body.putArray("templates");
        names.forEach(array::add);
        return api.call("PUT", "/v1/admin/access/users/" + encode(userId) + "/templates", token, body.toString())
                .thenApply(n -> null);
    }

    // ---------------------------------------------------------------- system policy

    public CompletableFuture<PasswordPolicy> getPolicy(String token) {
        return api.call("GET", "/v1/system/policy", token, null).thenApply(node -> {
            JsonNode p = node.path("policy");
            return new PasswordPolicy(p.path("minLength").asInt(PasswordPolicy.FLOOR_LENGTH),
                    p.path("maxLength").asInt(PasswordPolicy.CEILING_LENGTH),
                    p.path("requireUppercase").asBoolean(false), p.path("requireNumber").asBoolean(false),
                    p.path("requireSpecial").asBoolean(false), p.path("minEntropyBits").asInt(0),
                    p.path("expirationDays").asInt(90));
        });
    }

    public CompletableFuture<Void> setPolicy(String token, PasswordPolicy p) {
        String body = api.mapper().createObjectNode()
                .put("minLength", p.minLength()).put("maxLength", p.maxLength())
                .put("requireUppercase", p.requireUppercase()).put("requireNumber", p.requireNumber())
                .put("requireSpecial", p.requireSpecial()).put("minEntropyBits", p.minEntropyBits())
                .put("expirationDays", p.expirationDays()).toString();
        return api.call("PUT", "/v1/system/policy", token, body).thenApply(n -> null);
    }

    /**
     * Chooses who may register themselves: DISABLED, APPROVAL or OPEN (SuperAdmin only).
     */
    public CompletableFuture<Void> setRegistrationMode(String token, String mode) {
        String body = api.mapper().createObjectNode().put("mode", mode).toString();
        return api.call("PUT", "/v1/system/registration", token, body).thenApply(n -> null);
    }

    // ---------------------------------------------------------------- switch user

    /**
     * Starts a session as another user (SuperAdmin only).
     *
     * @param currentAuthKey the caller's own auth key, derived from their password (an account on the old login)
     */
    public CompletableFuture<Session> switchUser(String token, String targetUserId, String currentAuthKey) {
        return switchUser(token, targetUserId, PasswordProof.v1(currentAuthKey));
    }

    /**
     * @param proof the caller's own proof of their password, in the form their account's scheme needs
     */
    public CompletableFuture<Session> switchUser(String token, String targetUserId, PasswordProof proof) {
        ObjectNode body = api.mapper().createObjectNode().put("targetUserId", targetUserId);
        proof.addTo(body);
        return api.call("POST", "/v1/admin/switch-user", token, body.toString())
                .thenApply(node -> Session.from(api.toLoginResultFor(token, node)));
    }

    // ---------------------------------------------------------------- messages

    public CompletableFuture<List<AdminContact>> admins(String token) {
        return api.call("GET", "/v1/account/admins", token, null).thenApply(node -> {
            List<AdminContact> result = new ArrayList<>();
            for (JsonNode a : node.path("admins")) {
                result.add(new AdminContact(text(a, "id"), text(a, "username"), text(a, "displayName")));
            }
            return result;
        });
    }

    /**
     * @param adminId the admin to notify, or null for all admins
     */
    public CompletableFuture<Void> requestDeletion(String token, String adminId) {
        ObjectNode body = api.mapper().createObjectNode();
        if (adminId != null) body.put("adminId", adminId);
        return api.call("POST", "/v1/account/deletion-request", token, body.toString()).thenApply(n -> null);
    }

    /**
     * @return the unread messages, which the server marks as read
     */
    public CompletableFuture<List<Message>> takeMessages(String token) {
        return api.call("POST", "/v1/account/messages/take", token, null).thenApply(node -> {
            List<Message> result = new ArrayList<>();
            for (JsonNode m : node.path("messages")) {
                result.add(new Message(m.path("id").asLong(), text(m, "body"), m.path("createdAt").asLong()));
            }
            return result;
        });
    }

    // ---------------------------------------------------------------- helpers

    private static List<AccessEntry> entries(JsonNode node) {
        List<AccessEntry> result = new ArrayList<>();
        for (JsonNode e : node.path("attributes")) {
            result.add(new AccessEntry(text(e, "key"), text(e, "description"),
                    e.path("granted").asBoolean(false), e.path("fromTemplate").asBoolean(false),
                    e.path("custom").asBoolean(false)));
        }
        return result;
    }

    private static List<TemplateRef> templates(JsonNode array) {
        List<TemplateRef> result = new ArrayList<>();
        for (JsonNode t : array) {
            result.add(new TemplateRef(text(t, "name"), t.path("assigned").asBoolean(false)));
        }
        return result;
    }

    private String grantedBody(Collection<String> granted) {
        ObjectNode body = api.mapper().createObjectNode();
        ArrayNode array = body.putArray("granted");
        granted.forEach(array::add);
        return body.toString();
    }

    private static String text(JsonNode node, String field) {
        return node.path(field).asString("");
    }

    private static Role role(String text) {
        try {
            return Role.valueOf(text);
        } catch (IllegalArgumentException e) {
            return Role.USER;
        }
    }

    private static String encode(String segment) {
        // URLEncoder is for form data (a space becomes +); in a path a space must be %20.
        return URLEncoder.encode(segment, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
