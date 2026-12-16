package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.vault.KeySlot;
import net.englandtechnologies.crypto.vault.SlotType;
import net.englandtechnologies.vaultApp.api.ApiModels.VaultSlots;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/**
 * The vault key slot calls (docs/API.md, section 11). Only slots go to the server: file contents,
 * names and file keys never do. The wrapped bytes are opaque here and are never logged.
 */
public final class VaultApi {

    private final ApiClient api;

    public VaultApi(ApiClient api) {
        this.api = api;
    }

    /**
     * Reads the account's slots.
     */
    public CompletableFuture<VaultSlots> slots(String token) {
        return api.call("GET", "/v1/vault/slots", token, null).thenApply(VaultApi::parse);
    }

    /**
     * Replaces the account's slots. The server needs the password again, so a stolen session cannot do it.
     *
     * @param currentAuthKeyText auth key of the current password
     * @param expectedRevision   the revision that was read (0 to create the first vault)
     * @return the slots as stored, with the new revision
     */
    public CompletableFuture<VaultSlots> replace(String token, String currentAuthKeyText, int expectedRevision,
                                                 List<KeySlot> slots) {
        return replace(token, PasswordProof.v1(currentAuthKeyText), expectedRevision, slots);
    }

    /**
     * @param proof the proof of the current password in the form the account's scheme needs
     */
    public CompletableFuture<VaultSlots> replace(String token, PasswordProof proof, int expectedRevision,
                                                 List<KeySlot> slots) {
        ObjectMapper mapper = api.mapper();
        ObjectNode body = mapper.createObjectNode();
        proof.addTo(body);
        body.put("expectedRevision", expectedRevision);
        ArrayNode array = body.putArray("slots");
        for (KeySlot slot : slots) {
            array.add(slotToJson(mapper, slot));
        }
        return api.call("PUT", "/v1/vault/slots", token, body.toString()).thenApply(VaultApi::parse);
    }

    static ObjectNode slotToJson(ObjectMapper mapper, KeySlot slot) {
        return mapper.createObjectNode()
                .put("slotId", slot.slotId().toString())
                .put("type", slot.type().name())
                .put("slotVersion", slot.slotVersion())
                .put("kdfFlags", slot.kdfFlags())
                .put("vaultKeyVersion", slot.vaultKeyVersion())
                .put("wrapped", Base64.getUrlEncoder().withoutPadding().encodeToString(slot.wrapped()));
    }

    private static VaultSlots parse(JsonNode node) {
        try {
            List<KeySlot> slots = new ArrayList<>();
            for (JsonNode s : node.path("slots")) {
                slots.add(new KeySlot(UUID.fromString(s.path("slotId").asString()),
                        SlotType.valueOf(s.path("type").asString()), s.path("slotVersion").asInt(),
                        s.path("kdfFlags").asInt(), s.path("vaultKeyVersion").asInt(),
                        Base64.getUrlDecoder().decode(s.path("wrapped").asString())));
            }
            JsonNode revision = node.path("revision");
            if (!revision.isInt() || revision.asInt() < 0) {
                throw new IllegalArgumentException("revision");
            }
            return new VaultSlots(revision.asInt(), slots, node.path("sync").path("available").asBoolean(false));
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new ApiException(ApiException.Kind.PROTOCOL, "The server sent key slots in an unexpected shape.", e);
        }
    }
}
