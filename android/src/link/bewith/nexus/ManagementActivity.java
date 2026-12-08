package link.bewith.nexus;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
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
public final class ManagementActivity extends Activity {
    private static final String HOST = "appassets.androidplatform.net";
    private static final Uri ORIGIN = Uri.parse("https://" + HOST);
    private static final String PAGE = ORIGIN + "/index.html";
    /** R153：从“需要你确认”通知打开时直接到本机确认区（页面读 #confirm）。 */
    static final String EXTRA_SECTION = "section";
    private static final String CSP = "default-src 'none'; script-src 'self'; style-src 'self'; "
        + "img-src 'self'; font-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";
    private final ExecutorService worker = new ThreadPoolExecutor(
        2, 2, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<Runnable>(16));
    /** R156：终端输出的长轮询单独一个线程，不占用普通请求的两个工作线程。 */
    private final ExecutorService terminalReader = new ThreadPoolExecutor(
        1, 1, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<Runnable>(4));
    private WebView view;
    private String networkDataDir;
    private WebMessagePort bridge;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            networkDataDir = new NetworkProfiles(getFilesDir().toPath()).activeSelection().dataDir.toString();
        } catch (java.io.IOException e) {
            android.widget.Toast.makeText(this, "无法读取当前网络身份", android.widget.Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        String nativeLibDir = getApplicationInfo().nativeLibraryDir;
        if (nativeLibDir != null && !nativeLibDir.isEmpty()) {
            NexusCore.nativeSetNativeLibDir(nativeLibDir);
        }
        view = new WebView(this);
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
                if (url != null && (PAGE.equals(url) || url.startsWith(PAGE + "#")) && bridge == null) attachBridge(web);
            }
        });
        setContentView(view);
        view.loadUrl(pageFor(getIntent()));
    }

    private static String pageFor(Intent intent) {
        // R139：从“有问题要问你”通知打开时到「agent 提问」页（页面读 #questions）。
        if (intent != null && "questions".equals(intent.getStringExtra(EXTRA_SECTION))) return PAGE + "#questions";
        return intent != null && "confirm".equals(intent.getStringExtra(EXTRA_SECTION))
            ? PAGE + "#confirm" : intent != null && "enrollment".equals(intent.getStringExtra(EXTRA_SECTION))
                ? PAGE + "#enrollment" : PAGE + "#devices";
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        // 已打开时再点通知：页面已有桥，只换锚点让页面跳到确认区。
        if (view != null && "confirm".equals(intent.getStringExtra(EXTRA_SECTION))) {
            view.evaluateJavascript("location.hash = 'confirm'", null);
        } else if (view != null && "questions".equals(intent.getStringExtra(EXTRA_SECTION))) {
            view.evaluateJavascript("location.hash = 'questions'", null);
        } else if (view != null && "enrollment".equals(intent.getStringExtra(EXTRA_SECTION))) {
            view.evaluateJavascript("if (location.hash === '#enrollment') { location.reload(); } else { location.hash = 'enrollment'; }", null);
        }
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
                getAssets().open("management" + path));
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
                new NetworkProfiles(getFilesDir().toPath()).activeSelection().dataDir.toString());
        } catch (java.io.IOException e) {
            return false;
        }
    }

    private void runRequest(WebMessagePort port, int id, String kind, JSONObject request) {
        try {
            if (!stillOnSameNetwork()) {
                replyError(port, id, "state_changed", "网络已切换，请重新打开设备与服务");
                return;
            }
            String dataDir = networkDataDir;
            final String operation = request.optString("operation", "");
            String raw;
            if ("query".equals(kind)) {
                if ("android_enrollment_notice_enable".equals(operation)) {
                    raw = EnrollmentNotice.enable(this, dataDir, request.optString("signer", "")).toString();
                } else if ("android_enrollment_notice_disable".equals(operation)) {
                    EnrollmentNotice.stop();
                    raw = EnrollmentNotice.status().toString();
                } else if ("android_enrollment_notice_status".equals(operation)) {
                    raw = EnrollmentNotice.status().toString();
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
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (bridge != port) return;
                    if (!stillOnSameNetwork()) {
                        finish();
                        return;
                    }
                    if ("open".equals(kind) && reply.optBoolean("ok")) launchService(reply.optJSONObject("data"));
                    if ("query".equals(kind) && "proxy_engine_toggle".equals(operation) && reply.optBoolean("ok")
                            && NexusVpnService.isVpnRunning()) {
                        Intent rebuild = new Intent(ManagementActivity.this, NexusVpnService.class);
                        rebuild.setAction(NexusVpnService.ACTION_REBUILD);
                        startService(rebuild);
                    }
                    port.postMessage(new WebMessage(reply.toString()));
                }
            });
        } catch (JSONException | NullPointerException e) {
            replyError(port, id, "invalid_response", "本机服务没有返回可用数据");
        }
    }

    private void replyError(final WebMessagePort port, final int id, final String code, final String message) {
        runOnUiThread(new Runnable() {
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
                startActivity(new Intent(Intent.ACTION_VIEW, address));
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

    @Override
    protected void onDestroy() {
        if (bridge != null) {
            bridge.close();
            bridge = null;
        }
        worker.shutdownNow();
        // 附着的终端由核心里的终端桥在 60 秒没有读取后自动断开，远端会话继续运行（R05）。
        terminalReader.shutdownNow();
        if (view != null) {
            view.destroy();
            view = null;
        }
        super.onDestroy();
    }
}
