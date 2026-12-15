package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.concurrent.CompletionException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** The approval code of a passkey-only sign-in: shown to the person as two groups of four, and never accepted in a wrong shape. */
class PasswordlessCodeTest {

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

    private static String startBody(String codeMember) {
        return "{\"ok\":true,\"ceremonyId\":\"" + "C".repeat(43) + "\",\"url\":\"https://vault.example.com/v1/web/passkey/" + "C".repeat(43)
                + "\",\"pollToken\":\"" + "P".repeat(43) + "\",\"expiresInSeconds\":300" + codeMember + "}";
    }

    private ApiException failure() {
        return (ApiException) assertThrows(CompletionException.class, () -> f.client(false).startPasswordless().join()).getCause();
    }

    @Test
    void theCodeIsKeptAndShownInTwoGroupsAndNeverInToString() {
        f.stub.on("POST", "/v1/auth/passkey/start", Reply.json(200, startBody(",\"userCode\":\"ABCD2345\"")));
        ApiModels.PasswordlessStart start = f.client(false).startPasswordless().join();
        assertEquals("ABCD2345", start.userCode());
        assertEquals("ABCD-2345", start.displayCode());
        assertFalse(start.toString().contains("ABCD"));
    }

    @Test
    void aServerThatSendsNoCodeIsAnOlderServerAndThereIsNothingToShow() {
        f.stub.on("POST", "/v1/auth/passkey/start", Reply.json(200, startBody("")));
        ApiModels.PasswordlessStart start = f.client(false).startPasswordless().join();
        assertNull(start.userCode());
        assertEquals("", start.displayCode());
    }

    @Test
    void aCodeInAWrongShapeIsAProtocolError() {
        for (String bad : new String[]{"abcd2345", "ABCD234", "ABCD23456", "ABCD2340", "ABCDEFGO", "ABCDEFG1", "ABCD 345", "ABCD-345", ""}) {
            f.stub.on("POST", "/v1/auth/passkey/start", Reply.json(200, startBody(",\"userCode\":\"" + bad + "\"")));
            assertEquals(ApiException.Kind.PROTOCOL, failure().kind(), bad);
        }
        f.stub.on("POST", "/v1/auth/passkey/start", Reply.json(200, startBody(",\"userCode\":12345678")));
        assertEquals(ApiException.Kind.PROTOCOL, failure().kind());
    }
}
