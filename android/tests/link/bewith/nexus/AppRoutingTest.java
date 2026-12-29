package link.bewith.nexus;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class AppRoutingTest {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static List<String> pkgs(List<AppRouting.App> apps) {
        List<String> out = new ArrayList<>();
        for (AppRouting.App a : apps) out.add(a.pkg);
        return out;
    }

    /** 只回固定字节的假 SOCKS5：hello 是握手回应，reply 是 CONNECT 回应的头 4 字节加 IPv4 地址与端口。 */
    private static int fakeSocks(final byte[] hello, final byte[] reply, final String[] seenTarget) throws Exception {
        final ServerSocket server = new ServerSocket(0);
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                try (Socket c = server.accept()) {
                    InputStream in = c.getInputStream();
                    OutputStream out = c.getOutputStream();
                    byte[] greet = new byte[3];
                    int got = 0;
                    while (got < 3) got += in.read(greet, got, 3 - got);
                    out.write(hello);
                    out.flush();
                    if (reply == null) return;
                    byte[] head = new byte[5];
                    got = 0;
                    while (got < 5) got += in.read(head, got, 5 - got);
                    byte[] rest = new byte[(head[4] & 0xff) + 2];
                    got = 0;
                    while (got < rest.length) got += in.read(rest, got, rest.length - got);
                    seenTarget[0] = new String(rest, 0, rest.length - 2, "US-ASCII") + ":"
                        + (((rest[rest.length - 2] & 0xff) << 8) | (rest[rest.length - 1] & 0xff));
                    out.write(reply);
                    out.flush();
                } catch (Exception ignored) {
                    // 测试结束。
                } finally {
                    try { server.close(); } catch (Exception ignored) { }
                }
            }
        });
        t.setDaemon(true);
        t.start();
        return server.getLocalPort();
    }

    public static void main(String[] args) throws Exception {
        // covers: R167 — a list with only system apps means the ROM hid the rest (MIUI 等「读取应用列表」).
        List<AppRouting.App> onlySystem = Arrays.asList(
            new AppRouting.App("设置", "com.android.settings", true, true),
            new AppRouting.App("电话服务", "com.android.phone", true, false));
        check(AppRouting.listRestricted(onlySystem, false, false), "only system apps → restricted");
        List<AppRouting.App> withUser = new ArrayList<>(onlySystem);
        withUser.add(new AppRouting.App("Chrome", "com.android.chrome", false, true));
        check(!AppRouting.listRestricted(withUser, false, false), "a user launcher app → not restricted");
        check(AppRouting.listRestricted(withUser, true, false), "vendor permission defined but not granted → restricted");
        check(!AppRouting.listRestricted(withUser, true, true), "vendor permission granted → not restricted");
        // A non-launchable user app alone does not prove the list is complete.
        List<AppRouting.App> hiddenUser = new ArrayList<>(onlySystem);
        hiddenUser.add(new AppRouting.App("服务", "com.example.svc", false, false));
        check(AppRouting.listRestricted(hiddenUser, false, false), "no launchable user app → restricted");

        // covers: R168 — one mode per app; bypass wins because that is what the VPN actually does.
        Set<String> bypass = new HashSet<>();
        Map<String, String> routes = new HashMap<>();
        check(AppRouting.modeOf("a", bypass, routes).equals(AppRouting.RULES), "default is rules");
        routes.put("a", "exit:home");
        check(AppRouting.modeOf("a", bypass, routes).equals("exit:home"), "route shows exit");
        bypass.add("a");
        check(AppRouting.modeOf("a", bypass, routes).equals(AppRouting.DIRECT), "bypass + route → direct");

        AppRouting.apply("a", "exit:home", bypass, routes);
        check(!bypass.contains("a") && "exit:home".equals(routes.get("a")), "direct → exit clears bypass");
        AppRouting.apply("a", AppRouting.DIRECT, bypass, routes);
        check(bypass.contains("a") && !routes.containsKey("a"), "exit → direct clears route");
        AppRouting.apply("a", "socks5:127.0.0.1:7890", bypass, routes);
        check(!bypass.contains("a") && "socks5:127.0.0.1:7890".equals(routes.get("a")), "socks5");
        AppRouting.apply("a", AppRouting.RULES, bypass, routes);
        check(!bypass.contains("a") && !routes.containsKey("a"), "rules clears both");

        check(AppRouting.label(AppRouting.RULES).equals("按规则"), "label rules");
        check(AppRouting.label(AppRouting.DIRECT).equals("直连"), "label direct");
        check(AppRouting.label("exit:home").equals("出口 · home"), "label exit");
        check(AppRouting.label("socks5:h:1").equals("SOCKS5 · h:1"), "label socks5");

        // #407 / R112: shared UID may carry only an attested current-profile whole-app route.
        Map<String, String> uidRoutes = new HashMap<>();
        uidRoutes.put("shared.a", "exit:home");
        uidRoutes.put("shared.b", "exit:home");
        String[] shared = {"shared.a", "shared.b"};
        check("exit:home".equals(AppRouting.agreedLegacyRoute(true, shared, uidRoutes, "exit:home")),
            "same-profile shared UID with agreed validated route");
        check(AppRouting.agreedLegacyRoute(false, shared, uidRoutes, "exit:home") == null,
            "conflicting profile cannot borrow local package route");
        check(AppRouting.agreedLegacyRoute(true, shared, uidRoutes, null) == null,
            "unvalidated UID cannot borrow a package route");
        check(AppRouting.agreedLegacyRoute(true, shared, uidRoutes, "exit:other") == null,
            "UID route changed since validation");
        uidRoutes.put("shared.b", "socks5:proxy.lan:1080");
        check(AppRouting.agreedLegacyRoute(true, shared, uidRoutes, "exit:home") == null,
            "shared UID conflicting routes fail closed");
        uidRoutes.remove("shared.b");
        check(AppRouting.agreedLegacyRoute(true, shared, uidRoutes, "exit:home") == null,
            "configured and unconfigured shared packages disagree");
        check("".equals(AppRouting.agreedLegacyRoute(true, new String[] {"unconfigured"}, uidRoutes, null)),
            "unconfigured current-profile UID still follows rules");

        // Exit candidates: peers only, online first, then by name; plus exits already in use; no duplicates.
        List<AppRouting.Peer> peers = Arrays.asList(
            new AppRouting.Peer("pixel", true, true),
            new AppRouting.Peer("sg", false, false),
            new AppRouting.Peer("home", true, false),
            new AppRouting.Peer("alpha", true, false));
        Map<String, String> used = new HashMap<>();
        used.put("x", "exit:jp");
        used.put("y", "exit:home");
        used.put("z", "socks5:h:1");
        List<AppRouting.Peer> cands = AppRouting.exitCandidates(peers, used);
        List<String> names = new ArrayList<>();
        for (AppRouting.Peer p : cands) names.add(p.name + (p.online ? "+" : "-"));
        check(names.equals(Arrays.asList("alpha+", "home+", "jp-", "sg-")), "candidates: " + names);

        check(AppRouting.validSocks5("127.0.0.1:7890"), "socks ok");
        check(AppRouting.validSocks5("proxy.lan:1080"), "socks host ok");
        check(!AppRouting.validSocks5("127.0.0.1"), "no port");
        check(!AppRouting.validSocks5(":80"), "no host");
        check(!AppRouting.validSocks5("h:0") && !AppRouting.validSocks5("h:70000") && !AppRouting.validSocks5("h:x"), "bad port");
        check(!AppRouting.validSocks5("a b:80"), "space in host");

        // covers: R167 — default view shows launchable apps (even preinstalled) and configured ones.
        List<AppRouting.App> all = Arrays.asList(
            new AppRouting.App("Chrome", "com.android.chrome", true, true),
            new AppRouting.App("电话服务", "com.android.phone", true, false),
            new AppRouting.App("微信", "com.tencent.mm", false, true),
            new AppRouting.App("后台", "com.example.bg", false, false));
        Set<String> by = new HashSet<>(Arrays.asList("com.example.bg"));
        Map<String, String> rt = new HashMap<>();
        List<String> shownAll = pkgs(AppRouting.visible(all, AppRouting.FILTER_ALL, "", by, rt));
        check(shownAll.equals(Arrays.asList("com.example.bg", "com.android.chrome", "com.tencent.mm")),
            "all view (configured first): " + shownAll);
        List<String> shownSys = pkgs(AppRouting.visible(all, AppRouting.FILTER_SYSTEM, "", by, rt));
        check(shownSys.size() == 4, "system view shows everything: " + shownSys);
        List<String> shownSet = pkgs(AppRouting.visible(all, AppRouting.FILTER_CONFIGURED, "", by, rt));
        check(shownSet.equals(Arrays.asList("com.example.bg")), "configured view: " + shownSet);
        List<String> search = pkgs(AppRouting.visible(all, AppRouting.FILTER_ALL, "TENCENT", by, rt));
        check(search.equals(Arrays.asList("com.tencent.mm")), "search by package, case-insensitive: " + search);
        List<String> searchLabel = pkgs(AppRouting.visible(all, AppRouting.FILTER_ALL, "chr", by, rt));
        check(searchLabel.equals(Arrays.asList("com.android.chrome")), "search by label");

        rt.put("com.tencent.mm", "exit:home");
        rt.put("com.android.chrome", "socks5:h:1");
        check(AppRouting.summary(by, rt).equals("已设置 3 个应用：直连 1 · 设备出口 1 · SOCKS5 1"), AppRouting.summary(by, rt));
        check(AppRouting.summary(new HashSet<String>(), new HashMap<String, String>()).equals("还没有为单独应用设置走法，全部按规则"), "empty summary");
        // covers: R168 — SOCKS5 upstreams are added and tested first; only verified ones can be chosen.
        String[] seen = new String[1];
        byte[] okReply = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
        int okPort = fakeSocks(new byte[] {5, 0}, okReply, seen);
        check(AppRouting.probeSocks5("127.0.0.1:" + okPort, "www.gstatic.com", 80, 3000) == null, "working proxy passes");
        check("www.gstatic.com:80".equals(seen[0]), "probe connects through the proxy to the target: " + seen[0]);
        int authPort = fakeSocks(new byte[] {5, (byte) 0xff}, null, seen);
        String auth = AppRouting.probeSocks5("127.0.0.1:" + authPort, "www.gstatic.com", 80, 3000);
        check(auth != null && auth.contains("用户名密码"), "auth required is reported: " + auth);
        int refusedPort = fakeSocks(new byte[] {5, 0}, new byte[] {5, 5, 0, 1, 0, 0, 0, 0, 0, 0}, seen);
        String refused = AppRouting.probeSocks5("127.0.0.1:" + refusedPort, "www.gstatic.com", 80, 3000);
        check(refused != null && refused.contains("连接被拒绝"), "proxy-side refusal is reported: " + refused);
        ServerSocket closed = new ServerSocket(0);
        int closedPort = closed.getLocalPort();
        closed.close();
        String down = AppRouting.probeSocks5("127.0.0.1:" + closedPort, "www.gstatic.com", 80, 3000);
        check(down != null && down.contains("连接被拒绝"), "nothing listening is reported: " + down);
        int notSocks = fakeSocks(new byte[] {'H', 'T'}, null, seen);
        String http = AppRouting.probeSocks5("127.0.0.1:" + notSocks, "www.gstatic.com", 80, 3000);
        check(http != null && http.contains("不是 SOCKS5"), "non-SOCKS server is reported: " + http);
        check(AppRouting.probeSocks5("bad", "x", 80, 100) != null, "invalid address");

        List<AppRouting.Upstream> ups = new ArrayList<>();
        ups = AppRouting.upsert(ups, new AppRouting.Upstream("127.0.0.1:7890", true, 1000L, ""));
        ups = AppRouting.upsert(ups, new AppRouting.Upstream("proxy.lan:1080", false, 2000L, "连接被拒绝\t坏"));
        List<AppRouting.Upstream> round = AppRouting.parseUpstreams(AppRouting.formatUpstreams(ups));
        check(round.size() == 2 && round.get(0).ok && round.get(0).checkedAtMs == 1000L
            && !round.get(1).ok && round.get(1).error.equals("连接被拒绝 坏"), "upstreams round-trip");
        check(AppRouting.verifiedAddresses(round).equals(Arrays.asList("127.0.0.1:7890")), "only verified are selectable");
        ups = AppRouting.upsert(round, new AppRouting.Upstream("proxy.lan:1080", true, 3000L, ""));
        check(ups.size() == 2 && AppRouting.verifiedAddresses(ups).size() == 2, "retest replaces in place");
        Map<String, String> legacy = new HashMap<>();
        legacy.put("com.a", "socks5:old.lan:1080");
        legacy.put("com.b", "socks5:127.0.0.1:7890");
        legacy.put("com.c", "exit:home");
        List<AppRouting.Upstream> merged = AppRouting.withRouteUpstreams(ups, legacy);
        check(merged.size() == 3 && merged.get(2).address.equals("old.lan:1080") && !merged.get(2).ok,
            "upstreams already used by apps are listed as untested");
        check(AppRouting.appsUsing("127.0.0.1:7890", legacy).equals(Arrays.asList("com.b")), "apps using an upstream");
        check(AppRouting.remove(merged, "old.lan:1080").size() == 2, "remove upstream");
        check(AppRouting.parseUpstreams("garbage\n\n").isEmpty(), "invalid lines dropped");
        System.out.println("AppRoutingTest OK");
    }
}
