package net.englandtechnologies.vaultApp.keystore;

import net.englandtechnologies.crypto.login.FileInstallKeyStore;
import net.englandtechnologies.crypto.login.InstallKeyStore;

import java.nio.file.Path;
import java.util.Optional;

/** Chooses where this installation keeps its install key. */
public final class InstallKeyStores {

    private InstallKeyStores() {
    }

    /**
     * The system keyring when there is one fit to hold a key (with the key file as the way back), otherwise the key file alone.
     *
     * @param directory the folder that holds the key file
     */
    public static InstallKeyStore forApp(Path directory) {
        FileInstallKeyStore file = new FileInstallKeyStore(directory);
        Optional<KeyringAccess> keyring = TentackleKeyringAccess.system();
        return keyring.<InstallKeyStore>map(k -> new KeyringInstallKeyStore(k, file)).orElse(file);
    }
}
