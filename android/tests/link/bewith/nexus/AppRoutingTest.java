package link.bewith.nexus;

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

    public static void main(String[] args) {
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
        System.out.println("AppRoutingTest OK");
    }
}
