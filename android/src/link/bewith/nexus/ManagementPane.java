package link.bewith.nexus;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.webkit.WebMessage;
import android.webkit.WebMessagePort;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Collections;
import java.util.Locale;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.json.JSONException;
import org.json.JSONObject;

/** Packaged React management UI. The native foreground service owns the VPN. */
final class ManagementPane {
    private static final String HOST = "appassets.androidplatform.net";
    private static final Uri ORIGIN = Uri.parse("https://" + HOST);
    private static final String PAGE = ORIGIN + "/index.html";
    private static final String CSP = "default-src 'none'; script-src 'self'; style-src 'self'; "
        + "img-src 'self'; font-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";
    private final ExecutorService worker = new ThreadPoolExecutor(
        2, 2, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<Runnable>(16));
    /** R156：终端输出的长轮询单独一个线程，不占用普通请求的两个工作线程。 */
    private final ExecutorService terminalReader = new ThreadPoolExecutor(
        1, 1, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<Runnable>(4));
    private WebView view;
    private final String networkDataDir;
    private WebMessagePort bridge;
    private boolean pageReady;
    private boolean topologyRequested;
    private String themeProbeCase;
    private int themeProbeGeneration;

    private final Activity host;
    private final Runnable onNetworkChanged;

    ManagementPane(Activity host, String dataDir, Runnable onNetworkChanged) {
        this.host = host;
        this.networkDataDir = dataDir;
        this.onNetworkChanged = onNetworkChanged;
        String nativeLibDir = host.getApplicationInfo().nativeLibraryDir;
        if (nativeLibDir != null && !nativeLibDir.isEmpty()) {
            NexusCore.nativeSetNativeLibDir(nativeLibDir);
        }
        view = new WebView(host);
        view.getSettings().setJavaScriptEnabled(true);
        view.getSettings().setAllowFileAccess(false);
        view.getSettings().setAllowContentAccess(false);
        view.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView web, WebResourceRequest request) {
                return true;
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView web, WebResourceRequest request) {
                return packagedAsset(request);
            }

            @Override
            public void onPageFinished(WebView web, String url) {
                if (url != null && (PAGE.equals(url) || url.startsWith(PAGE + "#"))) {
                    if (bridge == null) attachBridge(web);
                    pageReady = true;
                    syncTheme();
                    if (topologyRequested) showTopology();
                }
            }
        });
    }

    WebView view() { return view; }

    void open(String section) {
        pageReady = false;
        topologyRequested = false;
        themeProbeCase = "mobile-proxy".equals(section) ? "proxy" : ("mobile-diagnostics".equals(section) ? "diagnostics" : null);
        view.loadUrl(PAGE + "#" + section);
    }

    void showEnrollment() {
        if (view != null) view.evaluateJavascript(
            "window.dispatchEvent(new Event('nexus-show-enrollment'))", null);
    }

    void showTopology() {
        topologyRequested = !pageReady;
        if (pageReady && view != null) view.evaluateJavascript(
            "window.__nexusShowTopology=true;window.dispatchEvent(new Event('nexus-show-topology'))", null);
    }

    void syncTheme() {
        if (view == null) return;
        view.evaluateJavascript(NexusTheme.webThemeJavascript(host), null);
        int generation = ++themeProbeGeneration;
        if (pageReady && themeProbeCase != null && themeProbeEnabled()) {
            probeRenderedTheme(view, generation, 12);
        }
    }

    // Explicitly opted-in on the disposable AOSP test emulator only. The
    // private marker is created and removed by adb root, not an app API.
    private boolean themeProbeEnabled() {
        return ("userdebug".equals(android.os.Build.TYPE) || "eng".equals(android.os.Build.TYPE))
            && ("ranchu".equals(android.os.Build.HARDWARE) || "goldfish".equals(android.os.Build.HARDWARE))
            && new java.io.File(host.getFilesDir(), ".nexus-test-theme-probe").isFile();
    }

    private void probeRenderedTheme(final WebView web, final int generation, final int remaining) {
        web.postDelayed(new Runnable() {
            @Override
            public void run() {
                if (view != web || generation != themeProbeGeneration || !themeProbeEnabled()) return;
                web.evaluateJavascript(
                    "document.documentElement.dataset.theme+'|'+getComputedStyle(document.documentElement).backgroundColor",
                    new android.webkit.ValueCallback<String>() {
                        @Override
                        public void onReceiveValue(String result) {
                            if (view != web || generation != themeProbeGeneration || !themeProbeEnabled()) return;
                            String expected = JSONObject.quote(NexusTheme.resolvedNight(host)
                                ? "dark|rgb(11, 15, 23)" : "light|rgb(244, 246, 250)");
                            // Never log an arbitrary script result or page data.
                            if (expected.equals(result)) {
                                android.util.Log.d("NexusThemeProbe", themeProbeCase + " " + expected);
                            } else if (remaining > 1) {
                                probeRenderedTheme(web, generation, remaining - 1);
                            }
                        }
                    });
            }
        }, 150);
    }

    void activate() {
        syncTheme();
        if (view != null) view.evaluateJavascript(
            "window.dispatchEvent(new Event('nexus-pane-activate'))", null);
    }

    private WebResourceResponse packagedAsset(WebResourceRequest request) {
        Uri url = request.getUrl();
        String path = url.getEncodedPath();
        if (!"GET".equals(request.getMethod()) || !"https".equals(url.getScheme())
                || !HOST.equals(url.getHost()) || url.getPort() != -1 || url.getUserInfo() != null
                || path == null || !path.matches("/[a-zA-Z0-9_/-]+\\.(html|js|css)")
                || (request.isForMainFrame() && !"/index.html".equals(path))) {
            return missingAsset();
        }
        String contentType = path.endsWith(".js") ? "text/javascript"
            : path.endsWith(".css") ? "text/css" : "text/html";
        try {
            return new WebResourceResponse(contentType, "UTF-8", 200, "OK",
                Collections.singletonMap("Content-Security-Policy", CSP),
                host.getAssets().open("management" + path));
        } catch (IOException e) {
            return missingAsset();
        }
    }

    private static WebResourceResponse missingAsset() {
        return new WebResourceResponse("text/plain", "UTF-8", 404, "Not Found",
            Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
    }

    private void attachBridge(WebView web) {
        WebMessagePort[] ports = web.createWebMessageChannel();
        bridge = ports[0];
        bridge.setWebMessageCallback(new WebMessagePort.WebMessageCallback() {
            @Override
            public void onMessage(WebMessagePort port, WebMessage message) {
                String data = message.getData();
                if (data == null || data.length() > 262144) return;
                try {
                    JSONObject input = new JSONObject(data);
                    final int id = input.getInt("id");
                    final JSONObject request = input.getJSONObject("request");
                    final String kind = input.getString("kind");
                    ExecutorService executor = "query".equals(kind)
                        && "terminal_read".equals(request.optString("operation")) ? terminalReader : worker;
                    try {
                        executor.execute(new Runnable() {
                            @Override
                            public void run() {
                                runRequest(port, id, kind, request);
                            }
                        });
                    } catch (RejectedExecutionException e) {
                        sendError(port, id, "busy", "本机请求过多，请稍后再试");
                    }
                } catch (JSONException e) {
                    // Invalid envelopes have no trustworthy request identifier.
                }
            }
        });
        web.postWebMessage(new WebMessage("nexus-management-port", new WebMessagePort[] { ports[1] }), ORIGIN);
    }

    private boolean stillOnSameNetwork() {
        try {
            return networkDataDir != null && networkDataDir.equals(
                new NetworkProfiles(host.getFilesDir().toPath()).activeSelection().dataDir.toString());
        } catch (java.io.IOException e) {
            return false;
        }
    }

    private void runRequest(WebMessagePort port, int id, String kind, JSONObject request) {
        try {
            if (!stillOnSameNetwork()) {
                // 换了网络：上一张网络的已发布服务映射立刻作废（R209）。
                if (networkDataDir != null) NexusCore.nativeLocalForwardStop(networkDataDir, "", "");
                replyError(port, id, "state_changed", "网络已切换，请重新打开设备与服务");
                return;
            }
            String dataDir = networkDataDir;
            final String operation = request.optString("operation", "");
            String raw;
            if ("query".equals(kind)) {
                if ("android_vpn_capture_protection".equals(operation)) {
                    raw = NexusVpnService.managedCaptureProtection(dataDir).toString();
                } else if ("android_enrollment_notice_enable".equals(operation)) {
                    raw = EnrollmentNotice.enable(host, dataDir, request.optString("signer", "")).toString();
                } else if ("android_enrollment_notice_disable".equals(operation)) {
                    EnrollmentNotice.stop();
                    raw = EnrollmentNotice.status().toString();
                } else if ("android_enrollment_notice_status".equals(operation)) {
                    raw = EnrollmentNotice.status().toString();
                } else if ("android_local_forward_state".equals(operation)) {
                    raw = NexusCore.nativeLocalForwardState(dataDir);
                } else if ("android_local_forward_stop".equals(operation)) {
                    raw = NexusCore.nativeLocalForwardStop(dataDir,
                        request.optString("device", ""), request.optString("service", ""));
                } else {
                    raw = NexusCore.nativeManagement(dataDir, request.toString());
                }
            } else if ("open".equals(kind)) {
                raw = NexusCore.nativeManagementService(dataDir, request.getString("device"), request.getString("service"));
            } else {
                replyError(port, id, "invalid_input", "不支持的管理操作");
                return;
            }
            final JSONObject reply = new JSONObject(raw).put("id", id);
            host.runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (bridge != port) return;
                    if (!stillOnSameNetwork()) {
                        onNetworkChanged.run();
                        return;
                    }
                    if ("open".equals(kind) && reply.optBoolean("ok")) launchService(reply.optJSONObject("data"));
                    if ("query".equals(kind) && "proxy_engine_toggle".equals(operation) && reply.optBoolean("ok")
                            && NexusVpnService.isVpnRunning()) {
                        Intent rebuild = new Intent(host, NexusVpnService.class);
                        rebuild.setAction(NexusVpnService.ACTION_REBUILD);
                        host.startService(rebuild);
                    }
                    if ("query".equals(kind) && reply.optBoolean("ok") && NexusVpnService.isVpnRunning()) {
                        String opLower = operation.toLowerCase(Locale.ROOT);
                        if (opLower.contains("approval") || opLower.contains("sensor") || opLower.contains("question")) {
                            ApprovalNotifier.pollSoonWithSensorFollowup();
                        }
                        if (opLower.contains("policy") || opLower.contains("confirm")) {
                            PolicyNotifier.pollSoon();
                        }
                    }
                    port.postMessage(new WebMessage(reply.toString()));
                }
            });
        } catch (JSONException | NullPointerException e) {
            replyError(port, id, "invalid_response", "本机服务没有返回可用数据");
        }
    }

    private void replyError(final WebMessagePort port, final int id, final String code, final String message) {
        host.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                sendError(port, id, code, message);
            }
        });
    }

    private void launchService(JSONObject result) {
        if (result == null) return;
        Uri address = Uri.parse(result.optString("address"));
        String protocol = address.getScheme();
        if (protocol == null) return;
        protocol = protocol.toLowerCase(Locale.ROOT);
        if (!"http".equals(protocol) && !"vnc".equals(protocol) && !"rdp".equals(protocol)) return;
        try {
            try {
                host.startActivity(new Intent(Intent.ACTION_VIEW, address));
                result.put("launched", true);
            } catch (ActivityNotFoundException e) {
                result.put("note", "没有可处理此协议的应用，可以复制服务地址。");
            }
        } catch (JSONException e) {
            // The result object already contains the usable address.
        }
    }

    private void sendError(WebMessagePort port, int id, String code, String message) {
        if (bridge != port) return;
        try {
            JSONObject error = new JSONObject().put("code", code).put("message", message);
            JSONObject reply = new JSONObject().put("id", id).put("ok", false).put("error", error);
            port.postMessage(new WebMessage(reply.toString()));
        } catch (JSONException e) {
            // The control envelope has no optional payload.
        }
    }

    void destroy() {
        if (bridge != null) {
            bridge.close();
            bridge = null;
        }
        worker.shutdownNow();
        // 附着的终端由核心里的终端桥在 60 秒没有读取后自动断开，远端会话继续运行（R05）。
        terminalReader.shutdownNow();
        if (view != null) {
            if (view.getParent() instanceof android.view.ViewGroup) {
                ((android.view.ViewGroup) view.getParent()).removeView(view);
            }
            view.destroy();
            view = null;
        }
    }
}
