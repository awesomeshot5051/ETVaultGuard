package net.englandtechnologies.vaultApp.ui;

/**
 * Opens an address in the person's web browser. Passkeys are handled by the browser, because a desktop Java
 * program cannot reach the platform's passkey store (Apple, Google, Windows Hello, a password manager or a
 * security key all work through the browser).
 */
@FunctionalInterface
public interface BrowserLauncher {

    /**
     * Opens the address. Only called with https addresses. May fail silently on a machine without a browser:
     * the screens that use it also show the address so it can be copied.
     */
    void open(String url);
}
