package link.bewith.nexus;

import android.os.SystemClock;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/** Disposable test-only HTTP/1.1 subset; never a general HTTP or TLS client. */
final class PinnedFixtureDelivery {
    static final String TASK = "fixture";
    static final String HOST = "scope-fixture.test";
    static final int SIZE = 32768;
    private static final int LIMIT_MS = 8000;
    private static final Object PUBLISH_LOCK = new Object();

    interface Checkpoint { void afterFirstChunk() throws IOException; }

    static byte[] content() {
        byte[] bytes = new byte[SIZE];
        for (int i = 0; i < bytes.length; i++) bytes[i] = (byte)(i * 31 + 7);
        return bytes;
    }

    static MessageDigest sha256() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException e) { throw new AssertionError(e); }
    }

    private static void check(WorkspaceNetworkScope scope, WorkspaceNetworkScope.Grant grant,
                              String task, long deadline) throws IOException {
        scope.checkTask(grant, task);
        if (SystemClock.elapsedRealtime() >= deadline) throw new IOException("fixture deadline");
    }

    static void deliver(WorkspaceNetworkScope scope, WorkspaceNetworkScope.Grant grant,
                        String task, String host, int port, int allowedPort, File destination,
                        int length, byte[] expected, int operation, Checkpoint checkpoint) throws IOException {
        deliver(scope, grant, task, host, port, allowedPort, destination, length, expected, operation, checkpoint, null, null);
    }

    static void deliver(WorkspaceNetworkScope scope, WorkspaceNetworkScope.Grant grant,
                        String task, String host, int port, int allowedPort, File destination,
                        int length, byte[] expected, int operation, Checkpoint checkpoint, SSLContext tls,
                        byte[] leafSha256) throws IOException {
        // The trusted instrumentation caller supplies the sole fixture endpoint.
        // The operation chooses a fixed test route; no remote URL or caller-supplied headers.
        if (!TASK.equals(task) || !HOST.equals(host) || port != allowedPort || port <= 0
                || length != SIZE || expected == null || expected.length != 32
                || (tls == null ? leafSha256 != null : leafSha256 == null || leafSha256.length != 32)
                || "PCLRDTES".indexOf(operation) < 0
                || !Files.notExists(destination.toPath(), LinkOption.NOFOLLOW_LINKS)) throw new IOException("fixture admission denied");
        byte[] expectedDigest = expected.clone();
        byte[] expectedLeaf = leafSha256 == null ? null : leafSha256.clone();
        long deadline = SystemClock.elapsedRealtime() + LIMIT_MS;
        check(scope, grant, task, deadline);
        File temporary = File.createTempFile("scope-", ".part", destination.getParentFile());
        try {
            MessageDigest actual = sha256();
            try (WorkspaceNetworkScope.Connection connection = scope.connect(grant, host, port, LIMIT_MS);
                 FileOutputStream output = new FileOutputStream(temporary)) {
                Socket raw = connection.socket();
                check(scope, grant, task, deadline);
                // Wrap only the already authorized and bound socket. The tracked raw socket
                // remains owned by the scope and is closed on network loss.
                try (Socket socket = tls == null ? raw : tls.getSocketFactory().createSocket(raw, host, port, true)) {
                if (tls != null) {
                    SSLSocket secure = (SSLSocket)socket;
                    SSLParameters parameters = secure.getSSLParameters();
                    parameters.setEndpointIdentificationAlgorithm("HTTPS");
                    secure.setSSLParameters(parameters);
                    secure.setSoTimeout((int)Math.max(1, deadline - SystemClock.elapsedRealtime()));
                    secure.startHandshake();
                    check(scope, grant, task, deadline);
                    // CA and HTTPS endpoint authentication must succeed first. Then
                    // require the registered DER leaf fingerprint before ANY HTTP bytes.
                    Certificate[] peers = secure.getSession().getPeerCertificates();
                    try {
                        if (peers.length == 0 || !MessageDigest.isEqual(expectedLeaf,
                                sha256().digest(peers[0].getEncoded()))) {
                            throw new IOException("fixture TLS leaf fingerprint mismatch");
                        }
                    } catch (CertificateEncodingException error) {
                        throw new IOException("fixture TLS leaf encoding denied", error);
                    }
                    check(scope, grant, task, deadline);
                }
                String request = "GET /pinned/" + (char)operation + " HTTP/1.1\r\nHost: "
                        + HOST + ":" + allowedPort + "\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n";
                socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
                socket.getOutputStream().flush();
                check(scope, grant, task, deadline);
                InputStream input = socket.getInputStream();
                // Accept only this bounded fixture's exact response envelope. No redirects,
                // transfer encodings, extra/repeated headers, content encoding, or ambiguity.
                // One byte at a time prevents buffering unvalidated body bytes.
                byte[] header = ("HTTP/1.1 200 OK\r\nContent-Length: " + length
                        + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
                for (byte b : header) {
                    check(scope, grant, task, deadline);
                    socket.setSoTimeout((int)Math.max(1, deadline - SystemClock.elapsedRealtime()));
                    if (input.read() != (b & 255)) throw new IOException("fixture HTTP envelope rejected");
                    check(scope, grant, task, deadline);
                }
                byte[] buffer = new byte[4096];
                int count = 0;
                while (count < length) {
                    check(scope, grant, task, deadline);
                    socket.setSoTimeout((int)Math.max(1, deadline - SystemClock.elapsedRealtime()));
                    int n = input.read(buffer, 0, Math.min(buffer.length, length - count));
                    check(scope, grant, task, deadline);
                    if (n <= 0) throw new IOException("fixture truncated");
                    output.write(buffer, 0, n);
                    check(scope, grant, task, deadline);
                    actual.update(buffer, 0, n);
                    count += n;
                    if (count == n && checkpoint != null) checkpoint.afterFirstChunk();
                }
                // Reject extra data as well as truncation. The controlled source must end.
                check(scope, grant, task, deadline);
                socket.setSoTimeout((int)Math.max(1, deadline - SystemClock.elapsedRealtime()));
                if (input.read() != -1) throw new IOException("fixture excess");
                check(scope, grant, task, deadline);
                if (!MessageDigest.isEqual(expectedDigest, actual.digest())) {
                    throw new IOException("fixture hash mismatch");
                }
                output.getFD().sync();
                // Commit point serialized against the scope's callback invalidation.
                // Android app domains can deny hardlinks. This disposable private directory
                // has a single cooperating publisher; serialize all fixture commits and
                // recheck absence under its lock. No general filesystem no-replace claim.
                synchronized (PUBLISH_LOCK) {
                    scope.withPublicationGuard(grant, task, new WorkspaceNetworkScope.Publication() {
                        @Override public void commit() throws IOException {
                            check(scope, grant, task, deadline);
                            if (!Files.notExists(destination.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                                throw new IOException("fixture destination occupied at publish");
                            }
                            Files.move(temporary.toPath(), destination.toPath(), StandardCopyOption.ATOMIC_MOVE);
                        }
                    });
                }
                }
            }
        } finally {
            Files.deleteIfExists(temporary.toPath());
        }
    }
}
