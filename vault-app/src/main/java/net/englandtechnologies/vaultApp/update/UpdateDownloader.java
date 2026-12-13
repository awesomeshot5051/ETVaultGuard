package net.englandtechnologies.vaultApp.update;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.function.DoubleConsumer;
import java.util.regex.Pattern;

/**
 * Downloads the installer for an update. Blocking: run it on a background thread. Has no UI.
 *
 * <ol>
 * <li>The download service hands out a short-lived token (a GET of its address with the file type).</li>
 * <li>The installer is fetched with that token and the operating system.</li>
 * <li>It is written to a temporary file. If the size the server announced was not received, or a SHA-256
 * from the release notes does not match, the file is deleted and the download fails. The installer is never
 * returned (so never run) unless it passed those checks.</li>
 * </ol>
 */
public final class UpdateDownloader {

    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9._~\\-]{8,2048}");
    private static final long MAX_BYTES = 500L * 1024 * 1024;

    private final HttpClient http;
    private final String serviceUrl;
    private final Path downloadFolder;

    /**
     * Downloads into the program's own {@code updates} folder (see {@code AppDirectories}).
     */
    public UpdateDownloader(HttpClient http, String serviceUrl) {
        this(http, serviceUrl, net.englandtechnologies.utilities.AppDirectories.updates());
    }

    /**
     * @param downloadFolder where installers are written (created if missing)
     */
    public UpdateDownloader(HttpClient http, String serviceUrl, Path downloadFolder) {
        this.http = http;
        this.serviceUrl = serviceUrl;
        this.downloadFolder = downloadFolder;
    }

    /**
     * @param expectedSha256 the published checksum (hex), or null if the release has none
     * @param progress       called with 0..1 as the download proceeds, or -1 when the size is unknown
     * @param cancelled      polled while downloading; true stops it
     * @return the downloaded installer, which passed every check
     * @throws IOException           if anything goes wrong or a check fails
     * @throws CancellationException if canceled
     */
    public Path download(UpdateTarget target, String version, String expectedSha256, DoubleConsumer progress,
                         BooleanSupplier cancelled) throws IOException, InterruptedException {
        String token = fetchToken(target);
        URI fileUri = URI.create(serviceUrl + "?type=" + target.fileType() + "&token="
                + URLEncoder.encode(token, StandardCharsets.UTF_8));

        // Only a well-formed version goes into the file name (no slashes, no "..").
        String safeVersion = Versions.normalize(version);
        if (safeVersion.isEmpty()) {
            safeVersion = "unknown";
        }
        Files.createDirectories(downloadFolder);
        Path file = Files.createTempFile(downloadFolder, "ETVaultGuardSetup-" + safeVersion + "-", target.extension());
        boolean ok = false;
        try {
            HttpResponse<InputStream> response = http.send(HttpRequest.newBuilder(fileUri).GET().build(),
                    HttpResponse.BodyHandlers.ofInputStream());
            if (response.statusCode() != 200) {
                response.body().close();
                throw new IOException("The download was refused (" + response.statusCode() + ").");
            }
            long total = response.headers().firstValueAsLong("Content-Length").orElse(-1L);
            if (total > MAX_BYTES) {
                response.body().close();
                throw new IOException("The download is larger than allowed.");
            }
            MessageDigest digest = sha256();
            long read = 0;
            byte[] buffer = new byte[8192];
            try (InputStream in = response.body(); OutputStream out = Files.newOutputStream(file)) {
                int n;
                while ((n = in.read(buffer)) != -1) {
                    if (cancelled.getAsBoolean()) {
                        throw new CancellationException("Download canceled.");
                    }
                    out.write(buffer, 0, n);
                    digest.update(buffer, 0, n);
                    read += n;
                    if (read > MAX_BYTES) {
                        throw new IOException("The download is larger than allowed.");
                    }
                    progress.accept(total > 0 ? Math.min(1.0, (double) read / total) : -1);
                }
            }
            if (total >= 0 && read != total) {
                throw new IOException("The download was incomplete (" + read + " of " + total + " bytes).");
            }
            if (read == 0) {
                throw new IOException("The download was empty.");
            }
            if (expectedSha256 != null) {
                String actual = HexFormat.of().formatHex(digest.digest());
                if (!actual.equalsIgnoreCase(expectedSha256)) {
                    throw new IOException("The download does not match the published checksum, so it was discarded.");
                }
            }
            progress.accept(1.0);
            ok = true;
            return file;
        } finally {
            if (!ok) {
                Files.deleteIfExists(file);
            }
        }
    }

    private String fetchToken(UpdateTarget target) throws IOException, InterruptedException {
        URI tokenUri = URI.create(serviceUrl + "?type=" + target.fileType());
        HttpResponse<String> response = http.send(HttpRequest.newBuilder(tokenUri).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new IOException("The download could not be authorized (" + response.statusCode() + ").");
        }
        String token = response.body().trim();
        if (!TOKEN.matcher(token).matches()) {
            throw new IOException("The download service sent something that is not a download token.");
        }
        return token;
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
