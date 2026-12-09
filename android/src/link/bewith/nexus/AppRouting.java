package link.bewith.nexus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 应用分流的纯逻辑（R167、R168），不依赖 Android，便于本地 JDK 测试。
 * 存储沿用：绕过名单 `app_bypass.txt`（集合），出口 `app_route:<包名>` → `exit:<设备>` / `socks5:<主机:端口>`。
 */
final class AppRouting {
    static final String RULES = "rules";
    static final String DIRECT = "direct";
    static final String EXIT = "exit:";
    static final String SOCKS5 = "socks5:";

    static final int FILTER_CONFIGURED = 0;
    static final int FILTER_ALL = 1;
    static final int FILTER_SYSTEM = 2;

    /** 厂商 ROM（小米/HyperOS、OPPO、vivo 等）的「读取应用列表」运行时权限。 */
    static final String VENDOR_LIST_PERMISSION = "com.android.permission.GET_INSTALLED_APPS";

    static final class App {
        final String label;
        final String pkg;
        final boolean isSystem;
        final boolean launchable;

        App(String label, String pkg, boolean isSystem, boolean launchable) {
            this.label = label;
            this.pkg = pkg;
            this.isSystem = isSystem;
            this.launchable = launchable;
        }
    }

    static final class Peer {
        final String name;
        final boolean online;
        final boolean isSelf;

        Peer(String name, boolean online, boolean isSelf) {
            this.name = name;
            this.online = online;
            this.isSelf = isSelf;
        }
    }

    private AppRouting() {}

    /** 读到的列表是否被系统裁剪过：厂商权限未授予，或没有一个非系统的可启动应用。 */
    static boolean listRestricted(List<App> apps, boolean vendorPermissionDefined, boolean vendorPermissionGranted) {
        if (vendorPermissionDefined && !vendorPermissionGranted) return true;
        for (App a : apps) {
            if (!a.isSystem && a.launchable) return false;
        }
        return true;
    }

    /** 一个应用当前的走法。绕过名单优先：VPN 实际就把它排除在外。 */
    static String modeOf(String pkg, Set<String> bypass, Map<String, String> routes) {
        if (bypass.contains(pkg)) return DIRECT;
        String route = routes.get(pkg);
        if (route == null || route.isEmpty()) return RULES;
        return route;
    }

    /** 选一种走法，同时清掉另一边的设置。 */
    static void apply(String pkg, String mode, Set<String> bypass, Map<String, String> routes) {
        bypass.remove(pkg);
        routes.remove(pkg);
        if (DIRECT.equals(mode)) {
            bypass.add(pkg);
        } else if (mode != null && (mode.startsWith(EXIT) || mode.startsWith(SOCKS5))) {
            routes.put(pkg, mode);
        }
    }

    static String label(String mode) {
        if (mode == null || RULES.equals(mode)) return "按规则";
        if (DIRECT.equals(mode)) return "直连";
        if (mode.startsWith(EXIT)) return "出口 · " + mode.substring(EXIT.length());
        if (mode.startsWith(SOCKS5)) return "SOCKS5 · " + mode.substring(SOCKS5.length());
        return mode;
    }

    /** 出口候选：除本机外的设备，并入已在用的出口；在线在前，再按名字。 */
    static List<Peer> exitCandidates(List<Peer> peers, Map<String, String> routes) {
        Map<String, Peer> byName = new LinkedHashMap<>();
        for (Peer p : peers) {
            if (!p.isSelf && p.name != null && !p.name.isEmpty()) byName.put(p.name, p);
        }
        for (String route : routes.values()) {
            if (route != null && route.startsWith(EXIT)) {
                String name = route.substring(EXIT.length());
                if (!name.isEmpty() && !byName.containsKey(name)) byName.put(name, new Peer(name, false, false));
            }
        }
        List<Peer> out = new ArrayList<>(byName.values());
        Collections.sort(out, new Comparator<Peer>() {
            @Override
            public int compare(Peer a, Peer b) {
                if (a.online != b.online) return a.online ? -1 : 1;
                return a.name.compareToIgnoreCase(b.name);
            }
        });
        return out;
    }

    static boolean validSocks5(String hostPort) {
        if (hostPort == null) return false;
        int colon = hostPort.lastIndexOf(':');
        if (colon <= 0 || colon == hostPort.length() - 1) return false;
        String host = hostPort.substring(0, colon);
        for (int i = 0; i < host.length(); i++) {
            if (Character.isWhitespace(host.charAt(i))) return false;
        }
        try {
            int port = Integer.parseInt(hostPort.substring(colon + 1));
            return port >= 1 && port <= 65535;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    static boolean configured(String pkg, Set<String> bypass, Map<String, String> routes) {
        return !RULES.equals(modeOf(pkg, bypass, routes));
    }

    /** 按筛选和搜索给出要显示的应用：已设置的在前，其余按名字。 */
    static List<App> visible(List<App> apps, int filter, String query, Set<String> bypass, Map<String, String> routes) {
        String q = query == null ? "" : query.trim().toLowerCase();
        List<App> out = new ArrayList<>();
        for (App a : apps) {
            boolean conf = configured(a.pkg, bypass, routes);
            if (filter == FILTER_CONFIGURED && !conf) continue;
            if (filter == FILTER_ALL && !conf && !a.launchable) continue;
            if (!q.isEmpty() && !a.label.toLowerCase().contains(q) && !a.pkg.toLowerCase().contains(q)) continue;
            out.add(a);
        }
        final Set<String> by = bypass;
        final Map<String, String> rt = routes;
        Collections.sort(out, new Comparator<App>() {
            @Override
            public int compare(App a, App b) {
                boolean ac = configured(a.pkg, by, rt);
                boolean bc = configured(b.pkg, by, rt);
                if (ac != bc) return ac ? -1 : 1;
                return a.label.compareToIgnoreCase(b.label);
            }
        });
        return out;
    }

    static int configuredCount(Set<String> bypass, Map<String, String> routes) {
        Set<String> all = new HashSet<>(bypass);
        all.addAll(routes.keySet());
        int n = 0;
        for (String pkg : all) {
            if (configured(pkg, bypass, routes)) n++;
        }
        return n;
    }

    static String summary(Set<String> bypass, Map<String, String> routes) {
        Set<String> all = new HashSet<>(bypass);
        all.addAll(routes.keySet());
        int direct = 0, exit = 0, socks = 0;
        for (String pkg : all) {
            String m = modeOf(pkg, bypass, routes);
            if (DIRECT.equals(m)) direct++;
            else if (m.startsWith(EXIT)) exit++;
            else if (m.startsWith(SOCKS5)) socks++;
        }
        int total = direct + exit + socks;
        if (total == 0) return "还没有为单独应用设置走法，全部按规则";
        return "已设置 " + total + " 个应用：直连 " + direct + " · 设备出口 " + exit + " · SOCKS5 " + socks;
    }
}
