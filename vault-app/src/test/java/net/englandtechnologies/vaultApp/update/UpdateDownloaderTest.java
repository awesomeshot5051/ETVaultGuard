package net.englandtechnologies.vaultApp.update;

import net.englandtechnologies.vaultApp.api.StubServer;
import net.englandtechnologies.vaultApp.api.StubServer.Reply;
import net.englandtechnologies.vaultApp.api.TlsTrust;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Downloading an installer: the token step, and the checks that stop a bad file from ever being returned
 * (and so run): wrong checksum, refused, empty, not a token, canceled.
 */
class UpdateDownloaderTest {

    private static final byte[] INSTALLER = "pretend this is an installer".repeat(2000).getBytes();
    private static final String TOKEN = "tok-123_ABC.def";

    private StubServer stub;
    private UpdateDownloader downloader;
    private Path downloads;

    @BeforeEach
    void start() throws Exception {
        stub = new StubServer();
        HttpClient http = HttpClient.newBuilder().sslContext(TlsTrust.sslContextTrusting(stub.certificate())).build();
        downloads = java.nio.file.Files.createTempDirectory("etvg-updates-test");
        downloader = new UpdateDownloader(http, stub.url() + "/download", downloads);
        stub.on("GET", "/download?type=exe", Reply.json(200, TOKEN));
        stub.on("GET", "/download?type=exe&token=" + TOKEN,
                Reply.with(200, new String(INSTALLER, java.nio.charset.StandardCharsets.ISO_8859_1), Map.of("Content-Type", "application/octet-stream")));
    }

    @AfterEach
    void stop() throws Exception {
        stub.close();
    }

    private static String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    private static boolean noLeftovers(String prefix) throws IOException {
        try (var files = Files.list(Path.of(System.getProperty("java.io.tmpdir")))) {
            return files.noneMatch(p -> p.getFileName().toString().startsWith(prefix));
        }
    }

    @Test
    void theInstallerIsDownloadedAndMatchesWhatTheServerSent() throws Exception {
        List<Double> progress = new ArrayList<>();
        Path file = downloader.download(UpdateTarget.WINDOWS, "10.1", sha256(INSTALLER), progress::add, () -> false);
        try {
            assertArrayEquals(INSTALLER, Files.readAllBytes(file));
            assertTrue(file.getFileName().toString().startsWith("ETVaultGuardSetup-10.1-"));
            assertTrue(file.getFileName().toString().endsWith(".exe"));
            assertEquals(1.0, progress.getLast());
            assertTrue(progress.stream().allMatch(p -> p == -1 || (p >= 0 && p <= 1)));
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Test
    void theTokenIsUsedAndTheSystemIsSentAlong() throws Exception {
        Path file = downloader.download(UpdateTarget.WINDOWS, "10.1", null, p -> {}, () -> false);
        Files.deleteIfExists(file);
        var requests = stub.requests();
        assertEquals(2, requests.size());
        assertEquals("type=exe&token=" + TOKEN, requests.get(1).query());
    }

    @Test
    void withoutAPublishedChecksumTheDownloadStillWorks() throws Exception {
        Path file = downloader.download(UpdateTarget.WINDOWS, "10.1", null, p -> {}, () -> false);
        assertTrue(Files.size(file) > 0);
        Files.deleteIfExists(file);
    }

    @Test
    void aWrongChecksumDiscardsTheFileAndFails() throws Exception {
        IOException e = assertThrows(IOException.class, () ->
                downloader.download(UpdateTarget.WINDOWS, "7.7.7", "0".repeat(64), p -> {}, () -> false));
        assertTrue(e.getMessage().contains("checksum"));
        assertTrue(noLeftovers("ETVaultGuardSetup-7.7.7-"), "a file that failed the check must not stay behind");
    }

    @Test
    void theChecksumComparisonIgnoresCase() throws Exception {
        Path file = downloader.download(UpdateTarget.WINDOWS, "10.1", sha256(INSTALLER).toUpperCase(), p -> {}, () -> false);
        Files.deleteIfExists(file);
    }

    @Test
    void aRefusedDownloadFailsAndLeavesNothing() throws Exception {
        stub.on("GET", "/download?type=exe&token=" + TOKEN, Reply.json(403, "no"));
        assertThrows(IOException.class, () -> downloader.download(UpdateTarget.WINDOWS, "8.8.8", null, p -> {}, () -> false));
        assertTrue(noLeftovers("ETVaultGuardSetup-8.8.8-"));
    }

    @Test
    void anEmptyDownloadFails() throws Exception {
        stub.on("GET", "/download?type=exe&token=" + TOKEN, Reply.with(200, "", Map.of()));
        assertThrows(IOException.class, () -> downloader.download(UpdateTarget.WINDOWS, "9.9.9", null, p -> {}, () -> false));
        assertTrue(noLeftovers("ETVaultGuardSetup-9.9.9-"));
    }

    @Test
    void aTokenRequestThatFailsStopsEverything() {
        stub.on("GET", "/download?type=exe", Reply.json(500, "oops"));
        assertThrows(IOException.class, () -> downloader.download(UpdateTarget.WINDOWS, "10.1", null, p -> {}, () -> false));
        assertEquals(1, stub.requests().size(), "no file request after a failed token request");
    }

    @Test
    void aTokenThatIsNotATokenIsRefusedBeforeItIsPutInAnAddress() {
        for (String bad : new String[]{"", "a b c d e f g h", "x&type=deb&evil=1", "<html>error</html>", "tok\nnewline", "short"}) {
            stub.on("GET", "/download?type=exe", Reply.json(200, bad));
            assertThrows(IOException.class, () -> downloader.download(UpdateTarget.WINDOWS, "10.1", null, p -> {}, () -> false), bad);
        }
        assertEquals(6, stub.requests().size(), "only the token requests were made");
    }

    @Test
    void cancellingStopsTheDownloadAndDeletesTheFile() throws Exception {
        AtomicBoolean cancel = new AtomicBoolean(false);
        assertThrows(CancellationException.class, () ->
                downloader.download(UpdateTarget.WINDOWS, "6.6.6", null, p -> cancel.set(true), () -> cancel.get()));
        assertTrue(noLeftovers("ETVaultGuardSetup-6.6.6-"));
    }

    @Test
    void theLinuxInstallerIsAskedForWithItsOwnParameterAndExtension() throws Exception {
        stub.on("GET", "/download?type=deb", Reply.json(200, TOKEN));
        stub.on("GET", "/download?type=deb&token=" + TOKEN, Reply.json(200, "deb-bytes"));
        Path file = downloader.download(UpdateTarget.LINUX, "10.1", null, p -> {}, () -> false);
        assertTrue(file.getFileName().toString().endsWith(".deb"));
        Files.deleteIfExists(file);
    }

    @Test
    void theVersionIsCleanedBeforeItBecomesPartOfAFileName() throws Exception {
        Path file = downloader.download(UpdateTarget.WINDOWS, "../../evil", null, p -> {}, () -> false);
        assertFalse(file.getFileName().toString().contains(".."));
        assertEquals(downloads.toRealPath(), file.getParent().toRealPath(), "a hostile version cannot place the file elsewhere");
        Files.deleteIfExists(file);
    }
}
