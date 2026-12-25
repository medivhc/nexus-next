package link.bewith.nexus;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.DownloadListener;
import android.webkit.PermissionRequest;
import android.webkit.ServiceWorkerController;
import android.webkit.ServiceWorkerWebSettings;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebStorage;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/**
 * 以访客身份打开临时分享链接（R166）。
 *
 * 入口：`nexus://share?page=…#share=…`、默认页面 bewith.link 的 https 链接（未验证的过滤器，用户可设为默认）、
 * 系统分享过来的文字、应用内「打开分享链接」的粘贴框。先确认（链接即凭据、会用掉一次次数），再在应用内 WebView 里
 * 打开同一个访客页（web/ 的 `#share=` 视图）。
 *
 * 授权面：本 Activity 跑在单独的 `:guest` 进程，不加载 Nexus 核心库、没有 JavaScript 桥，WebView 数据目录单独；
 * 只放行同源导航，离开时清空网页存储。访客不是网络成员，权限只有链接授予的那一项分享。
 */
public final class GuestShareActivity extends Activity {
    /** 访客页据此把“手机 Nexus App”卡改成“你正在 Nexus App 里”。 */
    static final String UA_MARK = " NexusGuest/1";
    // 主题 token 来自 NexusTheme（对齐 DESIGN.md，深色模式下不再写死浅底深字）。
    private int COLOR_TEXT;
    private int COLOR_WARN_BG;
    private int COLOR_WARN;
    private int COLOR_ERR;
    private int COLOR_MUTED;

    private GuestShareLink link;
    private boolean opened;
    private WebView web;

    @Override protected void onCreate(Bundle state) {
        NexusTheme.Palette p = NexusTheme.apply(this);
        COLOR_TEXT = p.text;
        COLOR_WARN_BG = p.night ? p.primarySoft : Color.rgb(0xFF, 0xF4, 0xE5);
        COLOR_WARN = p.warn;
        COLOR_ERR = p.danger;
        COLOR_MUTED = p.textSecondary;
        super.onCreate(state);
        if (Build.VERSION.SDK_INT >= 28) {
            try {
                WebView.setDataDirectorySuffix("guest-share");
            } catch (IllegalStateException alreadyUsed) {
                // 本进程里已经建过 WebView：后缀已生效。
            }
        }
        // 不在保存状态里存链接；进程被回收后按原意图重建，回到确认页，不自动再打开（会再用掉一次次数）。
        link = fromIntent(getIntent());
        render(getIntent());
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        GuestShareLink next = fromIntent(intent);
        if (next == null && !hasPayload(intent)) return;
        closeWeb();
        link = next;
        opened = false;
        render(intent);
    }

    @Override protected void onDestroy() {
        closeWeb();
        super.onDestroy();
    }

    @Override public void onBackPressed() {
        if (web != null && web.canGoBack()) {
            web.goBack();
            return;
        }
        super.onBackPressed();
    }

    private static boolean hasPayload(Intent intent) {
        return intent != null && (intent.getDataString() != null || intent.getStringExtra(Intent.EXTRA_TEXT) != null);
    }

    private static GuestShareLink fromIntent(Intent intent) {
        if (intent == null) return null;
        if (Intent.ACTION_SEND.equals(intent.getAction())) {
            CharSequence text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
            return text == null ? null : GuestShareLink.find(text.toString());
        }
        String data = intent.getDataString();
        return data == null ? null : GuestShareLink.parse(data);
    }

    private void render(Intent intent) {
        if (link != null) {
            showConfirm();
        } else if (hasPayload(intent)) {
            showEntry("这不是 Nexus 分享链接：分享链接形如 https://<站点>/#share=…&node=…&hint=…。没有发出任何请求。");
        } else {
            showEntry(null);
        }
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density);
    }

    private LinearLayout page() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(20), dp(20), dp(20));
        scroll.addView(content);
        setContentView(scroll);
        return content;
    }

    private TextView text(LinearLayout parent, String value, int size, int color) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setPadding(0, dp(6), 0, dp(6));
        parent.addView(t);
        return t;
    }

    private Button button(LinearLayout parent, String label, String desc, View.OnClickListener click) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setContentDescription(desc);
        b.setOnClickListener(click);
        parent.addView(b);
        return b;
    }

    /** 入口：粘贴分享链接。 */
    private void showEntry(String problem) {
        setTitle("打开分享链接");
        LinearLayout content = page();
        TextView title = text(content, "打开分享链接", 20, COLOR_TEXT);
        if (Build.VERSION.SDK_INT >= 28) title.setAccessibilityHeading(true);
        text(content, "把别人发给你的 Nexus 临时分享链接粘贴到这里，以访客身份打开（不需要加入网络）。"
            + "也可以在浏览器或聊天里长按链接 → 分享 → Nexus，或在分享页上点「用 Nexus App 打开」。", 14, COLOR_MUTED);
        final EditText input = new EditText(this);
        input.setHint("https://…/#share=…");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setContentDescription("r166_input");
        content.addView(input);
        final TextView error = text(content, problem == null ? "" : problem, 14, COLOR_ERR);
        error.setContentDescription(problem == null ? "" : "r166_invalid");
        LinearLayout row = new LinearLayout(this);
        button(row, "从剪贴板粘贴", "r166_paste", new View.OnClickListener() {
            @Override public void onClick(View v) {
                ClipboardManager clip = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                ClipData data = clip == null ? null : clip.getPrimaryClip();
                if (data != null && data.getItemCount() > 0 && data.getItemAt(0).getText() != null) {
                    input.setText(data.getItemAt(0).getText());
                }
            }
        });
        button(row, "打开", "r166_entry_open", new View.OnClickListener() {
            @Override public void onClick(View v) {
                GuestShareLink parsed = GuestShareLink.find(input.getText().toString());
                if (parsed == null) {
                    error.setText("这不是 Nexus 分享链接：分享链接形如 https://<站点>/#share=…&node=…&hint=…。没有发出任何请求。");
                    error.setContentDescription("r166_invalid");
                    return;
                }
                link = parsed;
                showConfirm();
            }
        });
        content.addView(row);
        button(content, "返回", "r166_back", new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
    }

    /** 打开前确认：链接即凭据、会用掉一次次数、不使用本机身份。 */
    private void showConfirm() {
        setTitle("以访客身份打开");
        LinearLayout content = page();
        TextView title = text(content, "以访客身份打开", 20, COLOR_TEXT);
        if (Build.VERSION.SDK_INT >= 28) title.setAccessibilityHeading(true);
        text(content, "来源站点：" + link.site, 16, COLOR_TEXT).setContentDescription("r166_site");
        TextView warn = text(content, "链接即凭据：持有这条链接的人都能打开，不要转发；打开会用掉一次可用次数。"
            + "有效期、次数由分享者设定，对方可随时撤销。", 14, COLOR_WARN);
        warn.setBackgroundColor(COLOR_WARN_BG);
        warn.setPadding(dp(10), dp(10), dp(10), dp(10));
        text(content, "不使用本机的 Nexus 身份，不加入网络：只能看到这一项分享。页面在 Nexus 应用里单独运行，关闭后不留访客数据。",
            14, COLOR_MUTED);
        LinearLayout row = new LinearLayout(this);
        button(row, "以访客身份打开", "r166_open", new View.OnClickListener() {
            @Override public void onClick(View v) { openGuestPage(); }
        });
        button(row, "取消", "r166_cancel", new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
        content.addView(row);
    }

    private void openGuestPage() {
        if (opened) return;
        opened = true;
        setTitle("访客 · " + link.site);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        LinearLayout banner = new LinearLayout(this);
        banner.setOrientation(LinearLayout.HORIZONTAL);
        banner.setBackgroundColor(COLOR_WARN_BG);
        banner.setPadding(dp(12), dp(4), dp(4), dp(4));
        TextView label = new TextView(this);
        label.setText("访客 · " + link.site + " · 链接即凭据");
        label.setTextColor(COLOR_WARN);
        label.setContentDescription("r166_banner");
        banner.addView(label, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        button(banner, "在浏览器打开", "r166_browser", new View.OnClickListener() {
            @Override public void onClick(View v) { openExternally(link.url()); }
        });
        button(banner, "关闭", "r166_close", new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
        root.addView(banner);

        web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setGeolocationEnabled(false);
        s.setSupportMultipleWindows(false);
        s.setJavaScriptCanOpenWindowsAutomatically(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setUserAgentString(s.getUserAgentString() + UA_MARK);
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, false);
        // 访客页用 Service Worker 在页内打开分享的网页服务（sw.js）：它的请求同样不许读本地文件/内容。
        ServiceWorkerWebSettings sw = ServiceWorkerController.getInstance().getServiceWorkerWebSettings();
        sw.setAllowFileAccess(false);
        sw.setAllowContentAccess(false);
        final String origin = link.origin();
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                String target = uri.toString();
                if (target.equals(origin) || target.startsWith(origin + "/") || target.startsWith(origin + "#")) return false;
                String scheme = uri.getScheme();
                if (request.hasGesture() && ("https".equals(scheme) || "http".equals(scheme))) openExternally(target);
                return true;
            }

            @Override public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame()) showLoadFailure(String.valueOf(error.getDescription()));
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override public void onPermissionRequest(PermissionRequest request) {
                request.deny();
            }
        });
        web.setDownloadListener(new DownloadListener() {
            @Override public void onDownloadStart(String url, String ua, String disposition, String mime, long length) {
                Toast.makeText(GuestShareActivity.this, "应用内暂不支持下载：请点顶部「在浏览器打开」再下载（会再用掉一次次数）。",
                    Toast.LENGTH_LONG).show();
            }
        });
        root.addView(web, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(root);
        web.loadUrl(link.url());
    }

    /** 访客页本身没加载出来（锚点连不上、证书不对等）：应用自己说明原因。 */
    private void showLoadFailure(String reason) {
        closeWeb();
        setTitle("打不开分享");
        LinearLayout content = page();
        TextView title = text(content, "打不开分享页面", 20, COLOR_ERR);
        if (Build.VERSION.SDK_INT >= 28) title.setAccessibilityHeading(true);
        text(content, "连不上 " + link.site + "：" + reason, 14, COLOR_TEXT).setContentDescription("r166_load_failed");
        text(content, "请检查网络，或向分享者确认链接是否完整。本机没有保存任何访客数据。", 14, COLOR_MUTED);
        button(content, "关闭", "r166_close", new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
    }

    private void openExternally(String url) {
        try {
            Intent view = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
            view.addCategory(Intent.CATEGORY_BROWSABLE);
            Intent chooser = Intent.createChooser(view, "在浏览器打开");
            // 不把自己列进候选（bewith.link 的链接本应用也能接）。
            chooser.putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS,
                new android.content.ComponentName[] {new android.content.ComponentName(this, GuestShareActivity.class)});
            startActivity(chooser);
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, "没有可用的浏览器", Toast.LENGTH_SHORT).show();
        }
    }

    private void closeWeb() {
        if (web == null) return;
        WebView w = web;
        web = null;
        w.stopLoading();
        w.loadUrl("about:blank");
        w.clearHistory();
        w.clearCache(true);
        ViewGroup parent = (ViewGroup) w.getParent();
        if (parent != null) parent.removeView(w);
        w.destroy();
        // 本进程只放访客页：清空它的网页存储与 Cookie（访客页自己在关闭时也会清一遍）。
        WebStorage.getInstance().deleteAllData();
        CookieManager.getInstance().removeAllCookies(null);
    }
}
