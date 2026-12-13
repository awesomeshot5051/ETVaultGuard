package net.englandtechnologies.vaultApp.ui;

import net.englandtechnologies.vaultApp.api.AccountService;
import net.englandtechnologies.vaultApp.api.AdminApi;
import net.englandtechnologies.vaultApp.api.ApiClient;
import net.englandtechnologies.vaultApp.api.LoginService;
import net.englandtechnologies.vaultApp.api.PasswordService;
import net.englandtechnologies.vaultApp.api.SecurityService;
import net.englandtechnologies.vaultApp.api.SessionManager;
import net.englandtechnologies.vaultApp.api.SwitchUserService;
import net.englandtechnologies.vaultApp.vault.VaultService;

/**
 * The application's services, created once at startup and handed to whoever needs them. Nothing
 * is global or static: a screen gets exactly the services it is given.
 */
public record AppServices(ApiClient api, LoginService login, AccountService accounts, PasswordService passwords,
                          AdminApi admin, SwitchUserService switchUser, SessionManager sessions,
                          SecurityService security, BrowserLauncher browser, VaultService vault) {
}
