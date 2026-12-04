package net.englandtechnologies.vaultApp.update;

import net.englandtechnologies.utilities.logs.logger;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/**
 * Asks GitHub for the latest release and says whether it is newer than the running program. Has no UI.
 *
 * <p>Any failure (no network, GitHub down, a strange answer) means "no update to offer": an update check
 * must never stop the program from starting, so a release can only force an update when it was read
 * successfully.</p>
 */
public final class UpdateChecker {

    private static final int MAX_NOTES = 100_000;

    private final HttpClient http;
    private final URI releasesUrl;
    private final String currentVersion;
    private final Duration timeout;
    private final JsonMapper mapper = JsonMapper.builder().build();

    /**
     * @param http           the client to use (redirects are followed, never from https to http)
     * @param releasesUrl    the https URL of the "latest release" description
     * @param currentVersion the version of the running program
     */
    public UpdateChecker(HttpClient http, String releasesUrl, String currentVersion, Duration timeout) {
        this.http = http;
        this.releasesUrl = URI.create(releasesUrl);
        this.currentVersion = currentVersion;
        this.timeout = timeout;
    }

    /**
     * @return the newer release, or empty if the program is up to date or the check could not be made
     */
    public CompletableFuture<Optional<ReleaseInfo>> check() {
        HttpRequest request = HttpRequest.newBuilder(releasesUrl)
                .timeout(timeout)
                .header("Accept", "application/vnd.github.v3+json")
                .header("User-Agent", "ETVaultGuard/" + currentVersion)
                .GET().build();
        return http.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                .thenApply(this::interpret)
                .exceptionally(error -> {
                    logger.getLogger().info("Update check skipped: " + error.getClass().getSimpleName());
                    return Optional.empty();
                });
    }

    private Optional<ReleaseInfo> interpret(HttpResponse<String> response) {
        if (response.statusCode() != 200) {
            logger.getLogger().info("Update check: the release service answered " + response.statusCode());
            return Optional.empty();
        }
        try {
            JsonNode node = mapper.readTree(response.body());
            if (node.path("draft").asBoolean(false) || node.path("prerelease").asBoolean(false)) {
                return Optional.empty();
            }
            if (!node.path("tag_name").isString()) {
                return Optional.empty(); // a missing tag, or one that is not text, is not a release we can compare
            }
            String tag = node.path("tag_name").asString("");
            String version = Versions.normalize(tag);
            if (version.isEmpty() || !Versions.isNewer(version, currentVersion)) {
                return Optional.empty();
            }
            String name = node.path("name").asString("");
            String notes = node.path("body").asString("");
            if (notes.length() > MAX_NOTES) {
                notes = notes.substring(0, MAX_NOTES);
            }
            return Optional.of(new ReleaseInfo(tag, version, name, notes,
                    ReleaseNotes.isUpdateRequired(name, notes), ReleaseNotes.importantSection(notes)));
        } catch (RuntimeException e) {
            logger.getLogger().info("Update check: the release description could not be read");
            return Optional.empty();
        }
    }
}
