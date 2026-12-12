package net.englandtechnologies.vaultApp.ui;

import javafx.application.Application;
import javafx.application.Platform;
import javafx.stage.Stage;
import net.englandtechnologies.utilities.logs.ErrorLogger;
import net.englandtechnologies.utilities.logs.logger;
import net.englandtechnologies.vaultApp.Launcher;
import net.englandtechnologies.vaultApp.api.AccountService;
import net.englandtechnologies.vaultApp.api.AdminApi;
import net.englandtechnologies.vaultApp.api.ApiClient;
import net.englandtechnologies.vaultApp.api.LoginService;
import net.englandtechnologies.vaultApp.api.PasswordService;
import net.englandtechnologies.vaultApp.api.SecurityService;
import net.englandtechnologies.vaultApp.api.SessionManager;
import net.englandtechnologies.vaultApp.api.SwitchUserService;
import net.englandtechnologies.vaultApp.ui.update.UpdateDialogs;
import net.englandtechnologies.vaultApp.update.AppVersion;
import net.englandtechnologies.vaultApp.update.UpdateChecker;
import net.englandtechnologies.vaultApp.update.UpdateDownloader;
import java.net.http.HttpClient;

import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;

/**
 * JavaFX application. Creates the services and the {@link Navigator}, shows the login screen,
 * and cleans up on exit. Started by {@link Launcher}, which has already loaded the configuration
 * and logging.
 */
public final class VaultApp extends Application {

    private ExecutorService cryptoExecutor;
    private ScheduledExecutorService scheduler;
    private SessionManager sessions;

    @Override
    public void start(Stage stage) {
        try {
            ApiClient api = new ApiClient(Launcher.getConfig());
            cryptoExecutor = Executors.newFixedThreadPool(1, daemon("etvg-crypto"));
            scheduler = Executors.newSingleThreadScheduledExecutor(daemon("etvg-session"));

            Navigator[] navigator = new Navigator[1];
            sessions = new SessionManager(api, scheduler,
                    reason -> Platform.runLater(() -> navigator[0].onSessionEnded(reason)));
            AdminApi admin = new AdminApi(api);
            AppServices services = new AppServices(api, new LoginService(api, cryptoExecutor),
                    new AccountService(api, cryptoExecutor), new PasswordService(api, cryptoExecutor), admin,
                    new SwitchUserService(api, admin, cryptoExecutor), sessions,
                    new SecurityService(api, cryptoExecutor), url -> {
                        // Only secure addresses are ever handed to the browser.
                        if (url.startsWith("https://")) {
                            getHostServices().showDocument(url);
                        }
                    });
            navigator[0] = new Navigator(stage, services);

            stage.setTitle("ETVaultGuard");
            navigator[0].showLogin(null, false);
            stage.show();
            checkForUpdate(stage);
        } catch (RuntimeException e) {
            new ErrorLogger().logError(e);
            Platform.exit();
        }
    }

    /**
     * Asks whether a newer release exists. A required update blocks the program until it is installed (or
     * the program is closed); an optional one is offered. A failed check is silent.
     */
    private void checkForUpdate(Stage stage) {
        var config = Launcher.getConfig();
        if (!config.updateCheckEnabled()) {
            return;
        }
        HttpClient http = HttpClient.newBuilder()
                .connectTimeout(config.connectTimeout())
                .followRedirects(HttpClient.Redirect.NORMAL) // never from https to http
                .build();
        String current = AppVersion.current();
        UpdateChecker checker = new UpdateChecker(http, config.updateReleasesUrl(), current, config.requestTimeout());
        UpdateDownloader downloader = new UpdateDownloader(http, config.updateDownloadUrl());
        UpdateDialogs.checkAndOffer(stage, checker, current, downloader, Platform::exit);
    }

    @Override
    public void stop() {
        // Best effort: tell the server the session is over before the program exits.
        try {
            if (sessions != null) {
                sessions.logoutAndWait(Duration.ofSeconds(3));
            }
        } finally {
            if (cryptoExecutor != null) {
                cryptoExecutor.shutdownNow();
            }
            if (scheduler != null) {
                scheduler.shutdownNow();
            }
            logger.getLogger().info("Application closed.");
        }
    }

    private static ThreadFactory daemon(String name) {
        return runnable -> {
            Thread thread = new Thread(runnable, name);
            thread.setDaemon(true);
            return thread;
        };
    }
}
