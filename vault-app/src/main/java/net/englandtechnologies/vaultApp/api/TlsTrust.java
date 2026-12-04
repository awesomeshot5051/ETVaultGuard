package net.englandtechnologies.vaultApp.api;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Collection;

/**
 * Builds a TLS context that trusts only the certificate(s) in a PEM file. For a development server with
 * a self-signed certificate (see {@code server.ca-file}); production uses the JVM's normal trust store.
 */
public final class TlsTrust {

    private TlsTrust() {
    }

    /**
     * @param pemFile a PEM file with one or more X.509 certificates
     * @throws IllegalStateException if the file cannot be read or holds no certificate
     */
    public static SSLContext sslContextTrusting(Path pemFile) {
        try (InputStream in = Files.newInputStream(pemFile)) {
            Collection<? extends Certificate> certs = CertificateFactory.getInstance("X.509").generateCertificates(in);
            if (certs.isEmpty()) {
                throw new IllegalStateException("No certificate found in " + pemFile.getFileName() + ".");
            }
            KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
            store.load(null, null);
            int index = 0;
            for (Certificate cert : certs) {
                store.setCertificateEntry("server-" + index++, cert);
            }
            TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            factory.init(store);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, factory.getTrustManagers(), null);
            return context;
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Could not load the server certificate file: " + e.getMessage(), e);
        }
    }
}
