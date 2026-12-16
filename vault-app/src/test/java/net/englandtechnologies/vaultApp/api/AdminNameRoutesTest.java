package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.login.SigningKey;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.api.StubServer.Seen;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.concurrent.CompletionException;

import static net.englandtechnologies.vaultApp.api.V2Fixture.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Permission sets and permissions are named in the body, so a name with a space or a non-ASCII letter works under a bound session. */
class AdminNameRoutesTest {

    @TempDir
    Path dir;
    V2Fixture f;
    ApiClient client;

    @BeforeEach
    void start() throws Exception {
        f = new V2Fixture(dir);
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        InstallBinding binding = InstallBinding.withKey(SigningKey.fromSeed(seed));
        client = f.client(binding, SchemePins.inMemory());
        binding.acceptNonce("bm9uY2UtMQ");
        binding.markBound(TOKEN);
    }

    @AfterEach
    void stop() throws Exception {
        f.close();
    }

    private void assertSimpleBoundRequest(Seen seen) {
        assertEquals("DPoP " + TOKEN, seen.header("authorization"));
        Decoded proof = decodeProof(seen.header("dpop"));
        assertTrue(proof.signatureOk());
        String htu = proof.claims().path("htu").asString();
        assertEquals(f.stub.url() + seen.path(), htu);
        assertFalse(seen.path().contains("%") || seen.path().contains(" "), "nothing in the address needs encoding: " + seen.path());
    }

    @Test
    void aNameWithASpaceOrANonAsciiLetterIsSentInTheBodyUnderABoundSession() {
        f.stub.on("POST", "/v1/admin/access/templates/get", ok("{\"attributes\":[{\"key\":\"can.files.manage\",\"granted\":true,\"description\":\"\"}]}"));
        f.stub.on("POST", "/v1/admin/access/templates/update", ok("{\"ok\":true}"));
        f.stub.on("POST", "/v1/admin/access/templates/delete", ok("{\"ok\":true}"));
        f.stub.on("POST", "/v1/admin/access/permissions/delete", ok("{\"ok\":true}"));
        AdminApi admin = client.admin();

        for (String name : new String[]{"Read only", "Zoë déjà", "レポート a/b?c"}) {
            admin.templateAccess(TOKEN, name).join();
            admin.setTemplateAccess(TOKEN, name, List.of("can.files.manage")).join();
            admin.deleteTemplate(TOKEN, name).join();
            admin.deletePermission(TOKEN, name).join();
        }

        List<Seen> seen = f.stub.requests();
        assertEquals(12, seen.size());
        for (Seen s : seen) {
            assertEquals("POST", s.method());
            assertSimpleBoundRequest(s);
            assertTrue(json(s.body()).has("name") || json(s.body()).has("action"));
        }
        assertEquals("Zoë déjà", json(seen.get(4).body()).path("name").asString());
        assertEquals("Read only", json(seen.get(1).body()).path("name").asString());
        assertEquals("can.files.manage", json(seen.get(1).body()).path("granted").get(0).asString());
    }

    @Test
    void anOlderServerWithoutTheNewRoutesGetsTheOldRouteOnlyForANameThatNeedsNoEncoding() {
        f.stub.on("POST", "/v1/admin/access/templates/get", Reply.json(404, "{\"ok\":false,\"error\":\"not_found\"}"));
        f.stub.on("GET", "/v1/admin/access/templates/reports", ok("{\"attributes\":[]}"));
        client.admin().templateAccess(TOKEN, "reports").join();
        assertEquals("GET", f.stub.last().method());
        assertEquals("/v1/admin/access/templates/reports", f.stub.last().path());
        assertSimpleBoundRequest(f.stub.last());

        int before = f.stub.requests().size();
        CompletionException e = assertThrows(CompletionException.class, () -> client.admin().templateAccess(TOKEN, "Read only").join());
        assertEquals(ApiException.Kind.UNSUPPORTED, ((ApiException) e.getCause()).kind());
        assertEquals(before + 1, f.stub.requests().size(), "no request with an encoded name was attempted");
    }
}
