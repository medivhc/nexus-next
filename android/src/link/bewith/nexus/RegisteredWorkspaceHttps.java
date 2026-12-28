package link.bewith.nexus;

import android.os.SystemClock;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.util.Locale;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/** Trusted local task only. No UI, arbitrary URL, fallback or publication method. */
final class RegisteredWorkspaceHttps {
    final WorkspaceNetworkScope scope;
    final WorkspaceNetworkScope.Grant grant;
    final String task;
    private final long deadline;
    private final long payloadBudget;
    private boolean cancelled;
    private boolean started;
    private boolean finished;
    private long delivered;
    // Worker-owned connection; cancellation closes the scope's tracked raw socket.
    private WorkspaceNetworkScope.Connection connection;
    private SSLSocket secure;
    private InputStream input;
    private long expected;

    RegisteredWorkspaceHttps(WorkspaceNetworkScope scope, WorkspaceNetworkScope.Grant grant,
                             String task, long timeoutMs, long payloadBudget) throws IOException {
        if (scope == null || grant == null || timeoutMs <= 0 || timeoutMs > 300000
                || payloadBudget < 0 || payloadBudget > 128L * 1024 * 1024)
            throw new IOException("invalid source task");
        scope.checkTask(grant, task);
        this.scope = scope;
        this.grant = grant;
        this.task = task;
        this.deadline = SystemClock.elapsedRealtime() + timeoutMs;
        this.payloadBudget = payloadBudget;
    }

    // JNI acquires this monitor, then the scope monitor for final native rename.
    // No blocking IO and no registry or native calls here.
    synchronized boolean current(String taskId, long size, boolean publishing) {
        if (cancelled || !task.equals(taskId) || size != payloadBudget
                || SystemClock.elapsedRealtime() >= deadline
                || (publishing && started && (!finished || delivered != size))) return false;
        try { scope.checkTask(grant, task); return true; }
        catch (IOException e) { return false; }
    }

    synchronized void cancel() {
        cancelled = true;
        scope.close();
    }

    private void check() throws IOException {
        if (!current(task, payloadBudget, false)) throw new IOException("registered transfer cancelled");
    }

    private int remaining() throws IOException {
        check();
        long ms = deadline - SystemClock.elapsedRealtime();
        if (ms <= 0) throw new IOException("registered transfer deadline");
        return (int)Math.min(Integer.MAX_VALUE, ms);
    }

    // Only called by isolated JNI worker with descriptor values from pinned registry.
    void open(String url, String hostname, String cert, long size, long nativeRemaining) throws IOException {
        synchronized (this) {
            if (started || size != payloadBudget || nativeRemaining <= 0 || !current(task, size, false))
                throw new IOException("source task admission denied");
            started = true;
            expected = size;
        }
        try {
            URI uri = new URI(url);
            int port = uri.getPort() == -1 ? 443 : uri.getPort();
            String path = uri.getRawPath();
            if (!"https".equals(uri.getScheme()) || !hostname.equals(uri.getHost())
                    || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null
                    || port < 1 || port > 65535 || path == null || !path.startsWith("/")
                    || !path.matches("[!-~]{1,2048}") || !cert.matches("[0-9a-f]{64}"))
                throw new IOException("source identity denied");
            byte[] pin = new byte[32];
            for (int i = 0; i < pin.length; i++)
                pin[i] = (byte)Integer.parseInt(cert.substring(i * 2, i * 2 + 2), 16);
            connection = scope.connect(grant, hostname, port, (int)Math.min(remaining(), nativeRemaining));
            check();
            Socket raw = connection.socket();
            secure = (SSLSocket)SSLContext.getDefault().getSocketFactory().createSocket(raw, hostname, port, true);
            SSLParameters parameters = secure.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            secure.setSSLParameters(parameters);
            secure.setSoTimeout(remaining());
            secure.startHandshake();
            check();
            Certificate[] peers = secure.getSession().getPeerCertificates();
            if (peers.length == 0 || !MessageDigest.isEqual(pin,
                    MessageDigest.getInstance("SHA-256").digest(peers[0].getEncoded())))
                throw new IOException("source leaf identity denied");
            check(); // No HTTP bytes until CA, hostname AND leaf pin authenticated.
            String hostHeader = hostname + (port == 443 ? "" : ":" + port);
            String request = "GET " + path + " HTTP/1.1\r\nHost: " + hostHeader
                    + "\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n";
            secure.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
            secure.getOutputStream().flush();
            input = secure.getInputStream();
            readHeader();
        } catch (Exception e) {
            closeConnection();
            throw new IOException("registered HTTPS admission failed");
        }
    }

    private int readByte() throws IOException {
        secure.setSoTimeout(remaining());
        int value = input.read();
        check();
        return value;
    }

    private void readHeader() throws IOException {
        // One-byte bounded parser, never consume body before checking framing.
        ByteArrayOutputStream header = new ByteArrayOutputStream();
        int state = 0;
        while (header.size() < 16384) {
            int b = readByte();
            if (b < 0 || (b < 32 && b != 13 && b != 10 && b != 9) || b >= 127)
                throw new IOException("source header denied");
            header.write(b);
            state = (state == 0 || state == 2) && b == 13 ? state + 1
                    : (state == 1 || state == 3) && b == 10 ? state + 1 : b == 13 ? 1 : 0;
            if (state == 4) break;
        }
        if (state != 4) throw new IOException("source header bound");
        verifyHeader(header.toByteArray(), expected);
    }

    static void verifyHeader(byte[] header, long expected) throws IOException {
        if (header == null || header.length > 16384 || header.length < 4)
            throw new IOException("source header bound");
        for (byte raw : header) {
            int b = raw & 255;
            if ((b < 32 && b != 13 && b != 10 && b != 9) || b >= 127)
                throw new IOException("source header denied");
        }
        String[] lines = new String(header, StandardCharsets.US_ASCII).split("\r\n", -1);
        if (lines.length < 4 || !lines[lines.length - 1].isEmpty() || !lines[lines.length - 2].isEmpty()
                || !lines[0].matches("HTTP/1\\.1 200( [ -~]*)?"))
            throw new IOException("source status denied");
        boolean length = false;
        for (int i = 1; i < lines.length - 2; i++) {
            int colon = lines[i].indexOf(':');
            if (colon < 1 || !lines[i].substring(0, colon).matches("[A-Za-z0-9-]+"))
                throw new IOException("source header denied");
            if (lines[i].indexOf('\r') >= 0 || lines[i].indexOf('\n') >= 0)
                throw new IOException("source header denied");
            String key = lines[i].substring(0, colon).toLowerCase(Locale.ROOT);
            String value = lines[i].substring(colon + 1).trim();
            if (key.equals("content-length")) {
                if (length || !value.matches("[0-9]{1,10}") || Long.parseLong(value) != expected)
                    throw new IOException("source length denied");
                length = true;
            } else if (key.equals("transfer-encoding") || key.equals("content-encoding")
                    || key.equals("content-range") || key.equals("upgrade"))
                throw new IOException("source framing denied");
        }
        if (!length) throw new IOException("source length missing");
    }

    byte[] read(int cap) throws IOException {
        if (cap <= 0 || cap > 16384 || input == null) throw new IOException("source read denied");
        check();
        int limit = (int)Math.min(cap, expected - delivered);
        if (limit == 0) {
            if (readByte() != -1) throw new IOException("source excess");
            synchronized (this) {
                check();
                finished = true;
            }
            closeConnection();
            return new byte[0];
        }
        byte[] buffer = new byte[limit];
        secure.setSoTimeout(remaining());
        int n = input.read(buffer);
        synchronized (this) {
            check();
            if (n <= 0 || n > limit || delivered + n > payloadBudget)
                throw new IOException("source truncated");
            delivered += n;
        }
        return n == buffer.length ? buffer : java.util.Arrays.copyOf(buffer, n);
    }

    void closeConnection() {
        // Called only by worker; cancellation closes raw tracked socket via scope.
        if (secure != null) try { secure.close(); } catch (IOException ignored) {}
        if (connection != null) connection.close();
        secure = null;
        connection = null;
        input = null;
    }
}
