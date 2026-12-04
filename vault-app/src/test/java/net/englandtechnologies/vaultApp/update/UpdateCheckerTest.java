package net.englandtechnologies.vaultApp.update;

import net.englandtechnologies.vaultApp.api.StubServer;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.api.TlsTrust;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Reading what the release service says, against a stub that answers like GitHub's "latest release" API.
 */
class UpdateCheckerTest {

    private StubServer stub;
    private HttpClient http;

    @BeforeEach
    void start() throws Exception {
        stub = new StubServer();
        http = HttpClient.newBuilder().sslContext(TlsTrust.sslContextTrusting(stub.certificate())).build();
    }

    @AfterEach
    void stop() throws Exception {
        stub.close();
    }

    private Optional<ReleaseInfo> check(String currentVersion) {
        return new UpdateChecker(http, stub.url() + "/latest", currentVersion, Duration.ofSeconds(5)).check().join();
    }

    private void release(String json) {
        stub.on("GET", "/latest", Reply.json(200, json));
    }

    @Test
    void aNewerReleaseIsOffered() {
        release("{\"tag_name\":\"v10.1\",\"name\":\"Version 10.1\",\"body\":\"## New\\n- things\",\"draft\":false,\"prerelease\":false}");
        ReleaseInfo info = check("10.0").orElseThrow();
        assertEquals("v10.1", info.tag());
        assertEquals("10.1", info.version());
        assertEquals("Version 10.1", info.name());
        assertTrue(info.notes().contains("things"));
        assertFalse(info.required());
    }

    @Test
    void theSameOrAnOlderReleaseIsNotOffered() {
        release("{\"tag_name\":\"v10.0\",\"name\":\"x\",\"body\":\"\"}");
        assertTrue(check("10.0").isEmpty());
        assertTrue(check("10.1").isEmpty());
    }

    @Test
    void updateRequiredInTheReleaseTitleMakesItMandatory() {
        release("{\"tag_name\":\"v11.0\",\"name\":\"11.0 - Update Required\",\"body\":\"Please update.\"}");
        assertTrue(check("10.0").orElseThrow().required());
    }

    @Test
    void updateRequiredInAHeadingOfTheNotesMakesItMandatory() {
        release("{\"tag_name\":\"v11.0\",\"name\":\"11.0\",\"body\":\"Intro\\n\\n## UPDATE REQUIRED\\n- security fix\"}");
        assertTrue(check("10.0").orElseThrow().required());
    }

    @Test
    void theImportantSectionIsCarriedAlong() {
        release("{\"tag_name\":\"v11.0\",\"name\":\"11.0\",\"body\":\"## !IMPORTANT!\\nBack up first.\\n## More\\nx\"}");
        assertEquals("Back up first.", check("10.0").orElseThrow().important());
    }

    @Test
    void draftsAndPreReleasesAreIgnored() {
        release("{\"tag_name\":\"v11.0\",\"name\":\"x\",\"body\":\"\",\"prerelease\":true}");
        assertTrue(check("10.0").isEmpty());
        release("{\"tag_name\":\"v11.0\",\"name\":\"x\",\"body\":\"\",\"draft\":true}");
        assertTrue(check("10.0").isEmpty());
    }

    @Test
    void anythingThatGoesWrongMeansNoUpdateAndNeverAnException() {
        // GitHub down, rate limited, not found, garbage, HTML, empty, no tag, a tag that is not a version.
        String[][] answers = {{"500", "{}"}, {"403", "{\"message\":\"rate limit\"}"}, {"404", "{}"}, {"200", "not json at all"},
                {"200", "<html>maintenance</html>"}, {"200", ""}, {"200", "{}"}, {"200", "{\"tag_name\":\"latest\"}"},
                {"200", "[]"}, {"200", "{\"tag_name\":12345}"}};
        for (String[] a : answers) {
            stub.on("GET", "/latest", Reply.json(Integer.parseInt(a[0]), a[1]));
            assertTrue(check("10.0").isEmpty(), a[0] + " " + a[1]);
        }
    }

    @Test
    void aMissingServerMeansNoUpdate() throws Exception {
        String url = stub.url() + "/latest";
        stub.close();
        assertTrue(new UpdateChecker(HttpClient.newHttpClient(), url, "10.0", Duration.ofSeconds(2)).check().join().isEmpty());
    }

    @Test
    void theRequestIdentifiesTheProgramAndAsksForJson() {
        release("{\"tag_name\":\"v10.0\"}");
        check("10.0");
        var request = stub.last();
        assertEquals("GET", request.method());
        assertEquals("ETVaultGuard/10.0", request.header("user-agent"));
        assertTrue(request.header("accept").contains("json"));
    }

    @Test
    void anAbsurdlyLongNoteIsCut() {
        release("{\"tag_name\":\"v11.0\",\"name\":\"x\",\"body\":\"" + "a".repeat(300_000) + "\"}");
        assertTrue(check("10.0").orElseThrow().notes().length() <= 100_000);
    }
}
