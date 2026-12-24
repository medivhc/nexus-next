package link.bewith.nexus;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.os.Build;
import android.view.View;

/**
 * 统一主题基础设施（阶段 1）：所有 Activity 在 onCreate 之前经 {@link #apply(Activity)} 解析主题。
 *
 * <p>偏好（跟随系统 / 日间 / 夜间）持久化在 {@code nexus_theme} SharedPreferences，默认 SYSTEM。
 * 仅 SYSTEM 模式随系统 uiMode 变化；应用内切换后由调用方 {@code recreate()}，
 * 并沿用 onSaveInstanceState 保存当前底栏/分段状态。
 *
 * <p>配色 token 对齐 docs/design/DESIGN.md §2.1 / §2.2（浅色为默认，深色为第一等伴生主题）。
 */
final class NexusTheme {
    private static final String PREFS = "nexus_theme";
    private static final String KEY_MODE = "mode";

    enum Mode { SYSTEM, LIGHT, DARK }

    /** 统一 light/dark token；颜色为 0xAARRGGBB，直接供原生 View/Canvas 使用。 */
    static final class Palette {
        final boolean night;
        final int canvas;
        final int card;
        final int surfaceSubtle;
        final int primary;
        final int primarySoft;
        final int text;
        final int textSecondary;
        final int textTertiary;
        final int border;
        final int success;
        final int warn;
        final int danger;
        final int navSelected;
        final int navInk;

        Palette(boolean night) {
            this.night = night;
            // DESIGN.md: --bg-canvas #F4F6FA / #0B0F17
            // 深色 primary 用 #3B9EFF 保证对比度（浅色 #0071E3）。
            this.canvas = night ? 0xFF0B0F17 : 0xFFF4F6FA;
            this.card = night ? 0xFF141B27 : 0xFFFFFFFF;
            this.surfaceSubtle = night ? 0xFF161E2C : 0xFFEEF2F7;
            this.primary = night ? 0xFF3B9EFF : 0xFF0071E3;
            this.primarySoft = night ? 0xFF1B2C44 : 0xFFE8F2FD;
            this.text = night ? 0xFFF1F5F9 : 0xFF0F172A;
            this.textSecondary = night ? 0xFF94A3B8 : 0xFF475569;
            this.textTertiary = 0xFF64748B;
            this.border = night ? 0xFF2A3548 : 0xFFDCE3EE;
            this.success = night ? 0xFF2DD4BF : 0xFF0D9488;
            this.warn = night ? 0xFFFBBF24 : 0xFFD97706;
            this.danger = night ? 0xFFF87171 : 0xFFDC2626;
            this.navSelected = night ? 0xFF1B2C44 : 0xFFE8F2FD;
            this.navInk = night ? 0xFF3B9EFF : 0xFF0071E3;
        }
    }

    private NexusTheme() {}

    static Mode mode(Context context) {
        String raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_MODE, "system");
        if ("light".equals(raw)) return Mode.LIGHT;
        if ("dark".equals(raw)) return Mode.DARK;
        return Mode.SYSTEM;
    }

    static void setMode(Context context, Mode mode) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_MODE, mode == Mode.LIGHT ? "light" : mode == Mode.DARK ? "dark" : "system")
            .apply();
    }

    static boolean systemIsNight(Context context) {
        return (context.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
            == Configuration.UI_MODE_NIGHT_YES;
    }

    static boolean resolvedNight(Context context) {
        Mode mode = mode(context);
        return mode == Mode.DARK || (mode == Mode.SYSTEM && systemIsNight(context));
    }

    static Palette palette(Context context) {
        return new Palette(resolvedNight(context));
    }

    /** 在 super.onCreate 之前调用：设置主题、状态栏/导航栏颜色与图标明暗。 */
    static Palette apply(Activity activity) {
        Palette p = palette(activity);
        activity.setTheme(p.night ? android.R.style.Theme_Material_NoActionBar
            : android.R.style.Theme_Material_Light_NoActionBar);
        activity.getWindow().setStatusBarColor(p.card);
        activity.getWindow().setNavigationBarColor(p.card);
        int flags = 0;
        if (!p.night && Build.VERSION.SDK_INT >= 23) flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
        if (!p.night && Build.VERSION.SDK_INT >= 26) flags |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
        activity.getWindow().getDecorView().setSystemUiVisibility(flags);
        return p;
    }

    /** 设置在 SYSTEM 模式下是否跟随系统 uiMode 变化（onResume/onConfigurationChanged 调用）。 */
    static boolean followsSystem(Context context) {
        return mode(context) == Mode.SYSTEM;
    }

    /** 主题变化后通知内嵌管理 WebView 同步；JS 侧 theme.ts 监听此事件。 */
    static void syncWebView(Activity activity, String webViewEvent) {
        if (activity == null) return;
        SharedPreferences prefs = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String mode = mode(activity).name();
        String resolved = resolvedNight(activity) ? "dark" : "light";
        prefs.edit().putString("resolved", resolved).apply();
        if (webViewEvent == null) return;
        String js = "window.dispatchEvent(new CustomEvent('" + webViewEvent + "',{detail:"
            + "{'mode':'" + mode + "','resolved':'" + resolved + "'}}))";
        if (activity instanceof MainActivity) {
            ((MainActivity) activity).evaluateManagementJavascript(js);
        }
    }
}
