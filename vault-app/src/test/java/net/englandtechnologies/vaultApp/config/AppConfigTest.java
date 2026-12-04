package net.englandtechnologies.vaultApp.config;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AppConfigTest {

    private static AppConfig of(String url) {
        return AppConfig.of(url, Duration.ofSeconds(10), Duration.ofSeconds(30), null);
    }

    @Test
    void onlyHttpsUrlsAreAccepted() {
        assertThrows(IllegalArgumentException.class, () -> of("http://api.example.com"));
        assertThrows(IllegalArgumentException.class, () -> of("ftp://api.example.com"));
        assertThrows(IllegalArgumentException.class, () -> of("api.example.com"));
        assertThrows(IllegalArgumentException.class, () -> of(""));
        assertEquals("https://api.example.com", of("https://api.example.com").serverUrl());
    }

    @Test
    void aTrailingSlashIsRemoved() {
        assertEquals("https://api.example.com:8443", of("https://api.example.com:8443/").serverUrl());
    }

    @Test
    void timeoutsMustBeBetweenOneAndThreeHundredSeconds() {
        assertThrows(IllegalArgumentException.class,
                () -> AppConfig.of("https://x.example", Duration.ZERO, Duration.ofSeconds(30), null));
        assertThrows(IllegalArgumentException.class,
                () -> AppConfig.of("https://x.example", Duration.ofSeconds(10), Duration.ofSeconds(301), null));
    }
}
