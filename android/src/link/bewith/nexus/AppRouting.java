package link.bewith.nexus;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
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

    /**
     * Legacy route attestation for a UID in the current profile. A nonempty
     * package route is trusted only if that exact UID was validated when the
     * VPN capture was built and every package agrees. Null means fail closed;
     * empty string means no configured legacy route, not a direct override.
     */
    static String agreedLegacyRoute(boolean sameProfile, String[] packages, Map<String, String> routes,
                                    String configured) {
        if (!sameProfile || packages == null || packages.length == 0 || packages[0] == null ||
                packages[0].isEmpty()) return null;
        String route = routes.getOrDefault(packages[0], "");
        if (route == null) return null;
        for (String pkg : packages) {
            if (pkg == null || pkg.isEmpty() || !route.equals(routes.getOrDefault(pkg, ""))) return null;
        }
        if (configured == null ? !route.isEmpty() : !configured.equals(route)) return null;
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

    // ==================== SOCKS5 上游：先添加并测试，再给应用选用（R168） ====================

    /** 测试时经上游去连的公网目标：只发起连接，不发数据。 */
    static final String PROBE_HOST = "www.gstatic.com";
    static final int PROBE_PORT = 80;

    static final class Upstream {
        final String address;
        final boolean ok;
        final long checkedAtMs;
        final String error;

        Upstream(String address, boolean ok, long checkedAtMs, String error) {
            this.address = address;
            this.ok = ok;
            this.checkedAtMs = checkedAtMs;
            this.error = error == null ? "" : error;
        }
    }

    /** 一行一个：地址、是否通过、测试时间（毫秒）、失败原因，用制表符分隔。 */
    static List<Upstream> parseUpstreams(String raw) {
        Map<String, Upstream> out = new LinkedHashMap<>();
        if (raw == null) return new ArrayList<>();
        for (String line : raw.split("\n")) {
            String[] f = line.split("\t", -1);
            if (f.length < 1 || !validSocks5(f[0].trim())) continue;
            long at = 0;
            try {
                at = f.length > 2 ? Long.parseLong(f[2]) : 0;
            } catch (NumberFormatException ignored) {
                at = 0;
            }
            String addr = f[0].trim();
            out.put(addr, new Upstream(addr, f.length > 1 && "ok".equals(f[1]), at, f.length > 3 ? f[3] : ""));
        }
        return new ArrayList<>(out.values());
    }

    static String formatUpstreams(List<Upstream> list) {
        StringBuilder sb = new StringBuilder();
        for (Upstream u : list) {
            sb.append(u.address).append('\t').append(u.ok ? "ok" : "fail").append('\t').append(u.checkedAtMs)
                .append('\t').append(u.error.replace('\t', ' ').replace('\n', ' ')).append('\n');
        }
        return sb.toString();
    }

    /** 已有应用在用、却不在名单里的 SOCKS5（旧版本设置的）列为「未测」，方便测试或删除。 */
    static List<Upstream> withRouteUpstreams(List<Upstream> list, Map<String, String> routes) {
        Map<String, Upstream> out = new LinkedHashMap<>();
        for (Upstream u : list) out.put(u.address, u);
        for (String route : routes.values()) {
            if (route != null && route.startsWith(SOCKS5)) {
                String addr = route.substring(SOCKS5.length());
                if (!out.containsKey(addr)) out.put(addr, new Upstream(addr, false, 0, ""));
            }
        }
        return new ArrayList<>(out.values());
    }

    /** 新结果替换同地址的旧结果，新地址追加在后。 */
    static List<Upstream> upsert(List<Upstream> list, Upstream u) {
        List<Upstream> out = new ArrayList<>();
        boolean replaced = false;
        for (Upstream old : list) {
            if (old.address.equals(u.address)) {
                out.add(u);
                replaced = true;
            } else {
                out.add(old);
            }
        }
        if (!replaced) out.add(u);
        return out;
    }

    static List<Upstream> remove(List<Upstream> list, String address) {
        List<Upstream> out = new ArrayList<>();
        for (Upstream u : list) {
            if (!u.address.equals(address)) out.add(u);
        }
        return out;
    }

    /** 只有测试通过的才能给应用选用。 */
    static List<String> verifiedAddresses(List<Upstream> list) {
        List<String> out = new ArrayList<>();
        for (Upstream u : list) {
            if (u.ok) out.add(u.address);
        }
        return out;
    }

    /** 正在用这个 SOCKS5 的应用。 */
    static List<String> appsUsing(String address, Map<String, String> routes) {
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, String> e : routes.entrySet()) {
            if ((SOCKS5 + address).equals(e.getValue())) out.add(e.getKey());
        }
        Collections.sort(out);
        return out;
    }

    private static void readFully(InputStream in, byte[] buf, int len) throws IOException {
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) throw new IOException("对方提前关闭了连接");
            off += n;
        }
    }

    /**
     * 测试一个 SOCKS5 上游：无认证握手，再经它连接 {@code target:targetPort}。
     * 成功返回 null，失败返回给人看的原因。在后台线程调用。
     */
    static String probeSocks5(String hostPort, String target, int targetPort, int timeoutMs) {
        if (!validSocks5(hostPort)) return "地址要写成 主机:端口（端口 1–65535）";
        int colon = hostPort.lastIndexOf(':');
        String host = hostPort.substring(0, colon);
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        int port = Integer.parseInt(hostPort.substring(colon + 1));
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            socket.setSoTimeout(timeoutMs);
            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();
            out.write(new byte[] {5, 1, 0});
            out.flush();
            byte[] hello = new byte[2];
            readFully(in, hello, 2);
            if (hello[0] != 5) return "对方不是 SOCKS5 代理";
            if ((hello[1] & 0xff) == 0xff) return "代理要求用户名密码，暂不支持";
            if (hello[1] != 0) return "代理要求的认证方式暂不支持";
            byte[] name = target.getBytes(StandardCharsets.US_ASCII);
            byte[] req = new byte[7 + name.length];
            req[0] = 5;
            req[1] = 1;
            req[2] = 0;
            req[3] = 3;
            req[4] = (byte) name.length;
            System.arraycopy(name, 0, req, 5, name.length);
            req[5 + name.length] = (byte) (targetPort >> 8);
            req[6 + name.length] = (byte) targetPort;
            out.write(req);
            out.flush();
            byte[] head = new byte[4];
            readFully(in, head, 4);
            if (head[0] != 5) return "代理回应格式不对";
            int rep = head[1] & 0xff;
            if (rep != 0) return "代理连不上 " + target + "：" + socksReply(rep);
            return null;
        } catch (java.net.SocketTimeoutException e) {
            return "超时没有回应";
        } catch (java.net.ConnectException e) {
            return "连接被拒绝（代理没在运行或端口不对）";
        } catch (java.net.UnknownHostException e) {
            return "找不到主机 " + host;
        } catch (IOException e) {
            return "连接失败：" + e.getMessage();
        } finally {
            try {
                socket.close();
            } catch (IOException ignored) {
                // 已经关了。
            }
        }
    }

    static String socksReply(int rep) {
        switch (rep) {
            case 1: return "代理内部错误";
            case 2: return "代理规则不允许";
            case 3: return "网络不可达";
            case 4: return "主机不可达";
            case 5: return "连接被拒绝";
            case 6: return "超时";
            case 7: return "不支持的命令";
            case 8: return "不支持的地址类型";
            default: return "错误码 " + rep;
        }
    }
}
