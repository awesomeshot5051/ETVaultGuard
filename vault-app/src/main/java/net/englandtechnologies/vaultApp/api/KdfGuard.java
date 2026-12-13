package net.englandtechnologies.vaultApp.api;

import net.englandtechnologies.crypto.KdfParameters;
import net.englandtechnologies.crypto.KdfPolicy;
import net.englandtechnologies.vaultApp.api.ApiModels.KdfDefaults;
import net.englandtechnologies.vaultApp.api.ApiModels.Prelogin;

import java.util.Optional;

/**
 * Decides whether the password-protection settings a server offers may be used. Everything that derives a key from a
 * server's answer goes through here first, before anything is derived, so a refusal means nothing was sent.
 *
 * <ol>
 * <li>The client's fixed floor ({@link KdfPolicy}): never fewer passes or less memory than that, and only known versions.</li>
 * <li>The pin ({@link KdfPins}): never weaker than this computer last saw for the account, unless the person says so.</li>
 * </ol>
 *
 * <p>An account is pinned only after something proved the settings were real: the server accepted the key (sign-in), the
 * vault's wrapped key opened, or the person created the account or changed the password with them. The first time an
 * account is seen there is no pin, so the floor is all that protects it, which is why the floor is not low.</p>
 */
public final class KdfGuard {

    private final KdfPolicy policy;
    private final KdfPins pins;
    private final String serverUrl;

    /**
     * @param pins      where pins are kept, or null for none (every answer is checked against the floor only)
     * @param serverUrl the server the answers come from (pins are per server)
     */
    public KdfGuard(KdfPolicy policy, KdfPins pins, String serverUrl) {
        this.policy = policy;
        this.pins = pins;
        this.serverUrl = serverUrl;
    }

    /**
     * A guard that only applies the hard bounds and keeps no pins. What tests and a client built without configuration use.
     */
    public static KdfGuard permissive() {
        return new KdfGuard(KdfPolicy.PERMISSIVE, null, "");
    }

    /**
     * Checks the settings the server returned for an account, before anything is derived.
     *
     * @throws KdfRejectedException if they are below the floor, of an unknown version, or weaker than the pin
     */
    public void checkPrelogin(String username, Prelogin pre) {
        floor(username, pre.params(), pre.version());
        Optional<KdfPins.Pin> pin = pinFor(username);
        if (pin.isPresent() && KdfPolicy.isWeaker(pre.params(), pin.get().params())) {
            throw new KdfRejectedException(KdfRejectedException.Reason.WEAKER_THAN_PINNED, username, pin.get().params(),
                    pre.params(), pre.version());
        }
    }

    /**
     * Checks the settings a server wants for a new account.
     */
    public void checkNewAccount(KdfDefaults defaults) {
        floor(null, defaults.params(), defaults.version());
    }

    /**
     * Checks the settings a server wants for a new password on an existing account: the floor, and never weaker than the
     * account has now.
     */
    public void checkNewPassword(String username, KdfDefaults defaults) {
        floor(username, defaults.params(), defaults.version());
        Optional<KdfPins.Pin> pin = pinFor(username);
        if (pin.isPresent() && KdfPolicy.isWeaker(defaults.params(), pin.get().params())) {
            throw new KdfRejectedException(KdfRejectedException.Reason.WEAKER_THAN_PINNED, username, pin.get().params(),
                    defaults.params(), defaults.version());
        }
    }

    /**
     * Remembers settings that were proven real. A pin only goes up here: a call with weaker settings than the pin keeps
     * the stronger passes and memory (the person's explicit choice to go lower is {@link #acceptWeaker}).
     */
    public void remember(String username, KdfParameters params, int version) {
        if (pins == null) {
            return;
        }
        String key = KdfPins.key(serverUrl, username);
        Optional<KdfPins.Pin> existing = pins.get(key);
        int iterations = Math.max(params.iterations(), existing.map(KdfPins.Pin::iterations).orElse(0));
        int memory = Math.max(params.memoryKiB(), existing.map(KdfPins.Pin::memoryKiB).orElse(0));
        pins.put(key, new KdfPins.Pin(iterations, memory, params.parallelism(), version));
    }

    /**
     * The person's decision to accept weaker settings for an account. The pin becomes exactly what was offered.
     */
    public void acceptWeaker(String username, KdfParameters params, int version) {
        if (pins != null) {
            pins.put(KdfPins.key(serverUrl, username), new KdfPins.Pin(params.iterations(), params.memoryKiB(), params.parallelism(), version));
        }
    }

    private void floor(String username, KdfParameters params, int version) {
        Optional<KdfPolicy.Reason> bad = policy.violation(params, version);
        if (bad.isPresent()) {
            throw new KdfRejectedException(KdfRejectedException.from(bad.get()), username, null, params, version);
        }
    }

    private Optional<KdfPins.Pin> pinFor(String username) {
        return pins == null ? Optional.empty() : pins.get(KdfPins.key(serverUrl, username));
    }
}
