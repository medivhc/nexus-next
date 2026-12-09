package link.bewith.nexus;

import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 临时分享链接（R166）：`https://<锚点>/#share=<令牌>&node=<设备>&hint=<地址提示>[&hk=<SSH 主机密钥指纹>]`，
 * 或访客页“用 Nexus App 打开”给出的 `nexus://share?page=<页面地址>#share=…`。
 *
 * 只做离线的格式校验：通过的链接只会被应用内访客 WebView 打开（打开前还要用户确认），不触发任何本机动作。
 * 明文 http 只接受本机回环地址（开发锚点经 adb reverse）：别的明文地址不是安全上下文，令牌也会明文过网。
 */
final class GuestShareLink {
    private static final int MAX_LEN = 8192;
    private static final Pattern TOKEN = Pattern.compile("[0-9a-fA-F]{32}");
    private static final Pattern NODE = Pattern.compile("[0-9a-fA-F]{64}");
    private static final Pattern HINT = Pattern.compile("[0-9a-fA-F]{0,4096}");
    private static final Pattern HOST_KEY = Pattern.compile("SHA256:[A-Za-z0-9+/=]{1,128}");
    private static final Pattern PATH = Pattern.compile("(/[A-Za-z0-9._~-]*)*");
    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9.-]{1,253}|\\[[0-9a-fA-F:]{2,45}\\]");
    private static final Pattern FIND = Pattern.compile("(?:https?|nexus)://[^\\s<>\"']+", Pattern.CASE_INSENSITIVE);

    /** 访客页地址（不含 `#`），如 `https://bewith.link/`。 */
    final String page;
    /** `#` 后面的凭据部分。 */
    final String fragment;
    /** 给用户看的来源站点（主机名，非默认端口时带端口）。 */
    final String site;

    private GuestShareLink(String page, String fragment, String site) {
        this.page = page;
        this.fragment = fragment;
        this.site = site;
    }

    /** 在 WebView 里打开的完整地址。 */
    String url() {
        return page + "#" + fragment;
    }

    /** 页面的源（scheme://host[:port]），用于只放行同源导航。 */
    String origin() {
        int slash = page.indexOf('/', page.indexOf("://") + 3);
        return slash < 0 ? page : page.substring(0, slash);
    }

    /** 解析单个链接；不是合法的分享链接时返回 null。 */
    static GuestShareLink parse(String text) {
        if (text == null) return null;
        text = text.trim();
        if (text.isEmpty() || text.length() > MAX_LEN) return null;
        try {
            URI uri = new URI(text);
            String scheme = uri.getScheme();
            if (scheme == null) return null;
            scheme = scheme.toLowerCase(Locale.ROOT);
            String fragment = uri.getRawFragment();
            if ("nexus".equals(scheme)) {
                String path = uri.getRawPath();
                if (!"share".equals(uri.getRawAuthority()) || !(path == null || path.isEmpty() || "/".equals(path))) {
                    return null;
                }
                String query = uri.getRawQuery();
                if (query == null || !query.startsWith("page=") || query.indexOf('&') >= 0) return null;
                String page = URLDecoder.decode(query.substring("page=".length()), "UTF-8");
                if (page.indexOf('#') >= 0) return null;
                return build(page, fragment);
            }
            if (!"https".equals(scheme) && !"http".equals(scheme)) return null;
            int hash = text.indexOf('#');
            return build(text.substring(0, hash < 0 ? text.length() : hash), fragment);
        } catch (URISyntaxException | IllegalArgumentException | UnsupportedEncodingException malformed) {
            return null;
        }
    }

    /** 从一段文字（如系统分享过来的消息）里找第一个合法的分享链接。 */
    static GuestShareLink find(String text) {
        if (text == null || text.length() > MAX_LEN * 4) return null;
        GuestShareLink direct = parse(text);
        if (direct != null) return direct;
        Matcher m = FIND.matcher(text);
        while (m.find()) {
            GuestShareLink link = parse(m.group());
            if (link != null) return link;
        }
        return null;
    }

    private static GuestShareLink build(String pageText, String fragment) throws URISyntaxException {
        if (fragment == null || !validFragment(fragment)) return null;
        URI page = new URI(pageText);
        String scheme = page.getScheme() == null ? "" : page.getScheme().toLowerCase(Locale.ROOT);
        String host = page.getHost();
        if (host == null || page.getRawUserInfo() != null || page.getRawQuery() != null || page.getRawFragment() != null) {
            return null;
        }
        // 只认 scheme://host[:port][/path]：拒绝反斜杠、空主机等让不同解析器理解不一致的写法。
        String authority = page.getRawAuthority();
        if (authority == null || !HOST.matcher(host).matches()) return null;
        host = host.toLowerCase(Locale.ROOT);
        boolean loopback = "127.0.0.1".equals(host) || "localhost".equals(host) || "[::1]".equals(host);
        if ("http".equals(scheme)) {
            if (!loopback) return null;
        } else if (!"https".equals(scheme)) {
            return null;
        }
        int port = page.getPort();
        if (port == 0 || port > 65535) return null;
        String path = page.getRawPath();
        if (path == null || path.isEmpty()) path = "/";
        if (!PATH.matcher(path).matches() || path.contains("/../") || path.endsWith("/..") || path.contains("/./")) {
            return null;
        }
        String site = port < 0 ? host : host + ":" + port;
        return new GuestShareLink(scheme + "://" + site + path, fragment, site);
    }

    private static boolean validFragment(String fragment) {
        Set<String> seen = new HashSet<>();
        for (String kv : fragment.split("&", -1)) {
            int eq = kv.indexOf('=');
            if (eq <= 0) return false;
            String key = kv.substring(0, eq);
            String value = kv.substring(eq + 1);
            if (!seen.add(key)) return false;
            Pattern rule;
            if ("share".equals(key)) rule = TOKEN;
            else if ("node".equals(key)) rule = NODE;
            else if ("hint".equals(key)) rule = HINT;
            else if ("hk".equals(key)) rule = HOST_KEY;
            else return false;
            if (!rule.matcher(value).matches()) return false;
        }
        // 第一个字段必须是 share=（访客页按 `#share=` 判断是否进入访客视图）。
        return fragment.startsWith("share=") && seen.contains("node") && seen.contains("hint");
    }
}
