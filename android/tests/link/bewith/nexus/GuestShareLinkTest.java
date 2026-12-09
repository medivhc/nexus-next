package link.bewith.nexus;

public final class GuestShareLinkTest {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static final String TOKEN = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    private static final String NODE = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String FRAG = "share=" + TOKEN + "&node=" + NODE + "&hint=02abcd";

    public static void main(String[] args) {
        // covers: R166 — a share link only ever becomes a guest page URL; anything else is refused.
        GuestShareLink https = GuestShareLink.parse("https://bewith.link/#" + FRAG);
        check(https != null, "plain https share link");
        check(https.url().equals("https://bewith.link/#" + FRAG), "url kept: " + https.url());
        check(https.site.equals("bewith.link") && https.origin().equals("https://bewith.link"), "site/origin");

        GuestShareLink noSlash = GuestShareLink.parse("https://Anchor.Example:8443#" + FRAG);
        check(noSlash != null && noSlash.page.equals("https://anchor.example:8443/"), "default path and lowercase host");
        check(noSlash.site.equals("anchor.example:8443"), "site keeps non-default port");

        GuestShareLink sub = GuestShareLink.parse("https://a.example/nexus/#" + FRAG + "&hk=SHA256:AbC+/9");
        check(sub != null && sub.page.equals("https://a.example/nexus/"), "sub path page and SSH host key");

        GuestShareLink app = GuestShareLink.parse("nexus://share?page=https%3A%2F%2Fbewith.link%2F#" + FRAG);
        check(app != null && app.url().equals("https://bewith.link/#" + FRAG), "nexus://share form");
        GuestShareLink dev = GuestShareLink.parse("nexus://share?page=http%3A%2F%2F127.0.0.1%3A8080%2F#" + FRAG);
        check(dev != null && dev.url().equals("http://127.0.0.1:8080/#" + FRAG), "loopback dev anchor");
        check(GuestShareLink.parse("http://localhost:9/#" + FRAG) != null, "localhost http");

        GuestShareLink found = GuestShareLink.find("帮我看看 https://bewith.link/#" + FRAG + " 谢谢");
        check(found != null && found.url().equals("https://bewith.link/#" + FRAG), "find inside text");
        check(GuestShareLink.find("没有链接") == null, "no link in text");
        check(GuestShareLink.find("https://example.com/ 和 nexus://share?page=https%3A%2F%2Fa.example#" + FRAG) != null,
            "skip a non-share link and find the next one");

        String[] rejects = {
            null, "", "bewith.link/#" + FRAG,
            "http://10.0.2.2:8080/#" + FRAG,                    // 非回环明文
            "http://example.com/#" + FRAG,
            "ftp://bewith.link/#" + FRAG,
            "javascript:alert(1)//#" + FRAG,
            "file:///sdcard/x#" + FRAG,
            "https://user:pw@bewith.link/#" + FRAG,              // 带账号
            "https://bewith.link/?x=1#" + FRAG,                  // 带查询
            "https://bewith.link/a/../b#" + FRAG,                // 路径穿越
            "https://bewith.link/%2e%2e/#" + FRAG,
            "https://bewith.link/",                               // 没有凭据
            "https://bewith.link/#enroll=abc",
            "https://bewith.link/#share=abc&node=" + NODE + "&hint=00",      // 令牌长度
            "https://bewith.link/#share=" + TOKEN + "&node=xyz&hint=00",       // 设备标识
            "https://bewith.link/#share=" + TOKEN + "&hint=00",                // 缺 node
            "https://bewith.link/#share=" + TOKEN + "&node=" + NODE,           // 缺 hint
            "https://bewith.link/#" + FRAG + "&evil=1",                        // 未知字段
            "https://bewith.link/#" + FRAG + "&share=" + TOKEN,                // 重复字段
            "https://bewith.link/#" + FRAG + "&hk=SHA256:<script>",
            "https://bewith.link/#node=" + NODE + "&share=" + TOKEN + "&hint=00", // share 不在最前
            "nexus://join?invite=nxi1-ABC#" + FRAG,
            "nexus://share#" + FRAG,                                           // App 链接必须带页面地址
            "nexus://share?page=https%3A%2F%2Fbewith.link&x=1#" + FRAG,
            "nexus://share?page=javascript%3Aalert(1)#" + FRAG,
            "nexus://share?page=http%3A%2F%2Fevil.example%2F#" + FRAG,
            "nexus://share?page=https%3A%2F%2Fa.example%2F%23x#" + FRAG,
            "https://bewith.link\\@evil.example/#" + FRAG,
        };
        for (String text : rejects) {
            check(GuestShareLink.parse(text) == null, "must reject: " + text);
        }
        System.out.println("GuestShareLinkTest: ok");
    }
}
