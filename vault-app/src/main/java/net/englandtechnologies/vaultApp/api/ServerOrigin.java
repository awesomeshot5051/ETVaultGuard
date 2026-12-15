package net.englandtechnologies.vaultApp.api;

import java.net.URI;
import java.util.Locale;

/**
 * The configured server address reduced to what DPoP proofs and the server id check use: the origin
 * ({@code https://host[:port]}, lower case, the default port left out, exactly how the server writes its
 * {@code vault.security.public-origin}) and the host name.
 *
 * <p>Both come from the configured {@code server.url} and from nowhere else: not from a response, a redirect (none
 * is followed) or a header.</p>
 *
 * @param origin the {@code htu} prefix
 * @param host   the host name in lower case, without brackets, which the server's {@code server-id} must equal
 */
public record ServerOrigin(String origin, String host) {

    /**
     * @throws IllegalArgumentException if the address is not an https address with a host
     */
    public static ServerOrigin of(String serverUrl) {
        URI uri = URI.create(serverUrl);
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null) {
            throw new IllegalArgumentException("The server URL must be an https address with a host.");
        }
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        String bare = host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
        int port = uri.getPort();
        String origin = "https://" + host + (port == -1 || port == 443 ? "" : ":" + port);
        return new ServerOrigin(origin, bare);
    }

    /**
     * @return true if the server id a response carried is this server's host name. Exact, case-insensitive; a different
     * name, a name with a port or a parent or child domain does not match.
     */
    public boolean matchesServerId(String serverId) {
        return serverId != null && serverId.equalsIgnoreCase(host);
    }
}
