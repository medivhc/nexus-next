package link.bewith.nexus;

import java.util.Map;

/**
 * UID → PackageName 缓存解析器（R410 / F410-1，严格保留 #408 / R107 / R408 fail-closed 归属边界）。
 *
 * <ul>
 *   <li>缓存命中：0 次 {@code PackageManager} Binder IPC，但仍执行 {@link AppRouting#agreedLegacyRoute}
 *       核验当前资料（{@code sameProfile}）与 {@code configuredUids} 绑定，防止策略漂移或跨资料借用。</li>
 *   <li>严格只缓存“已验证的同资料单包 UID”：{@code uid < 0}、跨资料、空包表、共享 UID（多包）或
 *       {@code attributedPackage == null} 一律不写入缓存；非法或冲突情况返回 {@code null}（fail-closed）。</li>
 *   <li>收到包变更广播（{@code ACTION_PACKAGE_ADDED/REMOVED/REPLACED}）时立即按 UID 或全表失效。</li>
 * </ul>
 */
final class UidRouteResolver {
    interface Cache {
        String get(int uid, long nowMs);
        void insert(int uid, String packageName, long nowMs);
        void invalidate(int uid);
        void clear();
    }

    interface PackageLookup {
        String[] packagesForUid(int uid);
        String attributedPackage(int uid, String packageName);
    }

    private UidRouteResolver() {}

    static String[] resolve(int uid, boolean sameProfile, long nowMs,
                            Map<String, String> appRoutes, Map<Integer, String> configuredUids,
                            Cache cache, PackageLookup lookup) {
        if (uid < 0 || !sameProfile) {
            return null;
        }
        String configured = configuredUids == null ? null : configuredUids.get(uid);
        String cachedPkg = cache == null ? null : cache.get(uid, nowMs);
        if (cachedPkg != null && !cachedPkg.trim().isEmpty()) {
            String route = AppRouting.agreedLegacyRoute(true, new String[] { cachedPkg }, appRoutes, configured);
            if (route == null) {
                return null;
            }
            return new String[] { route, cachedPkg };
        }
        String[] packages = lookup == null ? null : lookup.packagesForUid(uid);
        String route = AppRouting.agreedLegacyRoute(true, packages, appRoutes, configured);
        if (route == null) {
            return null;
        }
        String packageName = packages.length == 1 ? lookup.attributedPackage(uid, packages[0]) : null;
        // #408: A single package that cannot be verified is not a shared UID (fail closed).
        if (packages.length == 1 && packageName == null) {
            return null;
        }
        // Only cache verified single-package same-profile UIDs. Shared UIDs (packages.length > 1) are never cached.
        if (packages.length == 1 && packageName != null && !packageName.trim().isEmpty() && cache != null) {
            cache.insert(uid, packageName, nowMs);
        }
        return new String[] { route, packageName };
    }

    /** 收到 Android 包安装/卸载/替换广播时调用：有明确 UID 立即逐项失效，否则全表清空。 */
    static void onPackageChanged(int uid, Cache cache) {
        if (cache == null) {
            return;
        }
        if (uid >= 0) {
            cache.invalidate(uid);
        } else {
            cache.clear();
        }
    }
}
