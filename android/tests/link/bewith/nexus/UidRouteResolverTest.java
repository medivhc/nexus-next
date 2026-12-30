package link.bewith.nexus;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

// covers: R410 F410-1, R408 F408-2
public final class UidRouteResolverTest {
    private static void check(boolean ok, String message) {
        if (!ok) {
            throw new AssertionError(message);
        }
    }

    private static final class FakeCache implements UidRouteResolver.Cache {
        private static final class Entry {
            final String pkg;
            final long expiresAt;
            Entry(String pkg, long expiresAt) {
                this.pkg = pkg;
                this.expiresAt = expiresAt;
            }
        }

        final Map<Integer, Entry> map = new HashMap<>();
        final long ttlMs;
        int inserts;
        int invalidates;
        int clears;

        FakeCache(long ttlMs) {
            this.ttlMs = ttlMs;
        }

        @Override
        public String get(int uid, long nowMs) {
            Entry e = map.get(uid);
            if (e == null) return null;
            if (nowMs >= e.expiresAt) {
                map.remove(uid);
                return null;
            }
            return e.pkg;
        }

        @Override
        public void insert(int uid, String packageName, long nowMs) {
            inserts++;
            map.put(uid, new Entry(packageName, nowMs + ttlMs));
        }

        @Override
        public void invalidate(int uid) {
            invalidates++;
            map.remove(uid);
        }

        @Override
        public void clear() {
            clears++;
            map.clear();
        }
    }

    private static final class FakeLookup implements UidRouteResolver.PackageLookup {
        final Map<Integer, String[]> packagesByUid = new HashMap<>();
        final Map<Integer, String> attributedByUid = new HashMap<>();
        int packageCalls;
        int attributionCalls;

        @Override
        public String[] packagesForUid(int uid) {
            packageCalls++;
            return packagesByUid.get(uid);
        }

        @Override
        public String attributedPackage(int uid, String packageName) {
            attributionCalls++;
            String expected = attributedByUid.get(uid);
            return packageName.equals(expected) ? expected : null;
        }
    }

    public static void main(String[] args) throws Exception {
        testCacheHitMissTtlAndBroadcastInvalidation();
        testFailClosedAttributionAndSharedUidGuards();
        testServiceWiringAndEgressInvariants();
        System.out.println("UidRouteResolverTest OK");
    }

    private static void testCacheHitMissTtlAndBroadcastInvalidation() {
        FakeCache cache = new FakeCache(60_000L);
        FakeLookup lookup = new FakeLookup();
        lookup.packagesByUid.put(10100, new String[] { "com.example.chat" });
        lookup.attributedByUid.put(10100, "com.example.chat");

        Map<String, String> routes = new HashMap<>();
        routes.put("com.example.chat", "exit:jp");
        Map<Integer, String> configured = new HashMap<>();
        configured.put(10100, "exit:jp");

        // 1. 首次未命中：查询 PackageManager 并写入缓存
        String[] first = UidRouteResolver.resolve(10100, true, 1_000L, routes, configured, cache, lookup);
        check(first != null && "exit:jp".equals(first[0]) && "com.example.chat".equals(first[1]),
            "first lookup resolves verified single package");
        check(lookup.packageCalls == 1 && lookup.attributionCalls == 1 && cache.inserts == 1,
            "first lookup queries PackageManager once and caches");

        // 2. 二次命中缓存：0 次 PackageManager Binder IPC
        String[] second = UidRouteResolver.resolve(10100, true, 30_000L, routes, configured, cache, lookup);
        check(second != null && "exit:jp".equals(second[0]) && "com.example.chat".equals(second[1]),
            "cache hit returns route and package");
        check(lookup.packageCalls == 1 && lookup.attributionCalls == 1,
            "cache hit performs zero PackageManager IPC");

        // 3. TTL 过期后重新查询
        String[] afterTtl = UidRouteResolver.resolve(10100, true, 62_000L, routes, configured, cache, lookup);
        check(afterTtl != null && "com.example.chat".equals(afterTtl[1]), "re-queries after TTL");
        check(lookup.packageCalls == 2, "TTL expiry triggers fresh lookup");

        // 4. 包变更广播立即失效
        UidRouteResolver.onPackageChanged(10100, cache);
        check(cache.invalidates == 1 && !cache.map.containsKey(10100), "broadcast invalidates uid");
        UidRouteResolver.onPackageChanged(-1, cache);
        check(cache.clears == 1, "unknown broadcast uid clears entire cache");
    }

    private static void testFailClosedAttributionAndSharedUidGuards() {
        FakeCache cache = new FakeCache(60_000L);
        FakeLookup lookup = new FakeLookup();
        Map<String, String> routes = new HashMap<>();
        routes.put("shared.a", "exit:home");
        routes.put("shared.b", "exit:home");
        routes.put("conflict.a", "exit:home");
        routes.put("conflict.b", "socks5:127.0.0.1:1080");
        routes.put("unverified.app", "exit:home");

        Map<Integer, String> configured = new HashMap<>();
        configured.put(10200, "exit:home");
        configured.put(10201, "exit:home");
        configured.put(10202, "exit:home");

        // 1. uid < 0 -> fail closed，零缓存、零 IPC
        check(UidRouteResolver.resolve(-1, true, 1_000L, routes, configured, cache, lookup) == null,
            "negative uid fails closed");
        check(lookup.packageCalls == 0 && cache.inserts == 0, "negative uid skips lookup and cache");

        // 2. 跨资料 (sameProfile = false) -> fail closed，零缓存
        check(UidRouteResolver.resolve(10200, false, 1_000L, routes, configured, cache, lookup) == null,
            "cross-profile uid fails closed");
        check(cache.inserts == 0, "cross-profile never cached");

        // 3. 空包表 -> fail closed
        check(UidRouteResolver.resolve(10999, true, 1_000L, routes, configured, cache, lookup) == null,
            "empty packages fails closed");
        check(cache.inserts == 0, "empty packages never cached");

        // 4. 共享 UID 策略冲突 -> fail closed，不缓存
        lookup.packagesByUid.put(10201, new String[] { "conflict.a", "conflict.b" });
        check(UidRouteResolver.resolve(10201, true, 1_000L, routes, configured, cache, lookup) == null,
            "shared uid conflicting routes fail closed");
        check(cache.inserts == 0, "conflicting shared uid never cached");

        // 5. 共享 UID 路由一致且已校验 -> 返回整应用路由但 appId=null，且绝不写入单包缓存（保留 #408）
        lookup.packagesByUid.put(10200, new String[] { "shared.a", "shared.b" });
        String[] sharedRes = UidRouteResolver.resolve(10200, true, 1_000L, routes, configured, cache, lookup);
        check(sharedRes != null && "exit:home".equals(sharedRes[0]) && sharedRes[1] == null,
            "agreed shared uid returns whole-app route without unique package identity");
        check(cache.inserts == 0, "shared uid is never inserted into single-package cache");

        // 6. 单包无法通过 attributedPackage 核验 -> fail closed（保留 #408）
        lookup.packagesByUid.put(10202, new String[] { "unverified.app" });
        check(UidRouteResolver.resolve(10202, true, 1_000L, routes, configured, cache, lookup) == null,
            "unverified single package fails closed");
        check(cache.inserts == 0, "unverified single package never cached");

        // 7. #408 校验：configuredUids 缺失但存在非空 appRoute -> fail closed（即使命中缓存也不得放行）
        cache.insert(10300, "unverified.app", 1_000L);
        check(UidRouteResolver.resolve(10300, true, 2_000L, routes, Collections.<Integer, String>emptyMap(), cache, lookup) == null,
            "cached package with unvalidated non-empty route must still fail closed");

        // 8. 缓存命中但 configuredUids 不匹配 -> fail closed
        Map<Integer, String> mismatch = Collections.singletonMap(10300, "exit:other");
        check(UidRouteResolver.resolve(10300, true, 2_000L, routes, mismatch, cache, lookup) == null,
            "cached package with mismatched configuredUid must fail closed");
    }

    private static void testServiceWiringAndEgressInvariants() throws Exception {
        String src = new String(Files.readAllBytes(
            Paths.get("android/src/link/bewith/nexus/NexusVpnService.java")), StandardCharsets.UTF_8);
        check(src.contains("UidRouteResolver.resolve("), "routeForConnection wires UidRouteResolver.resolve");
        check(src.contains("UidRouteResolver.onPackageChanged("), "package receiver wires UidRouteResolver.onPackageChanged");
        check(src.contains("addDisallowedApplication(self)"), "preserves egress.rs self exclusion invariant");
        check(src.contains("validateManagedApp"), "preserves egress.rs validateManagedApp invariant");
        check(src.contains("routeForConnection"), "preserves egress.rs routeForConnection invariant");
        check(src.contains("getApplicationInfo().uid"), "preserves egress.rs getApplicationInfo().uid invariant");
    }
}
