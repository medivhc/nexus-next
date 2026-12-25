package link.bewith.nexus;

import android.app.Activity;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.Log;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.File;
import java.io.IOException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * 签名审批设备（R137、R138）：把这台手机登记为签名审批设备，并用硬件密钥签名放行或拒绝“需本人签名确认”的审批单。
 *
 * 密钥是 Android Keystore 里的 ECDSA P-256 密钥（优先 StrongBox），不可导出、不进备份；每次签名都要通过强生物识别
 * （BIOMETRIC_STRONG，经 BiometricPrompt 的 CryptoObject 解锁这一次签名），新增或删除指纹/面容后密钥失效，要重新登记。
 * 不支持强生物识别的设备不能登记，页面说明原因。要签名的内容由核心按审批单生成（审批单、agent、能力、资源、结局、
 * 有效期和时间），这里只负责解锁密钥、签名和把签名交回核心；目标设备验签后才放行。
 */
public final class SignedApprovalActivity extends Activity {
    static final String TAG = "NexusSignedApproval";
    static final String EXTRA_PROFILE = "profile";
    static final String EXTRA_NODE = "node";
    static final String EXTRA_ID = "id";
    static final String EXTRA_KIND = "kind";
    static final String EXTRA_TTL = "ttl_ms";
    static final String EXTRA_KEY = "key";
    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String PREFS = "signed_approval";

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private TextView status;
    private TextView capability;
    private Button enroll;
    private Button unenroll;
    private boolean busy;
    /** 通知带进来的审批单只处理一次（旋转屏幕等重建时不重复弹出生物识别）。 */
    private boolean handledIntent;

    @Override protected void onCreate(Bundle state) {
        NexusTheme.apply(this);
        super.onCreate(state);
        // 审批单的 agent、资源名属于隐私。
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        handledIntent = state != null && state.getBoolean("handled", false);
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int inset = (int) (getResources().getDisplayMetrics().density * 20);
        content.setPadding(inset, inset, inset, inset);
        scroll.addView(content);

        Button back = new Button(this);
        back.setText("返回");
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
        content.addView(back);

        TextView title = new TextView(this);
        title.setText("签名审批（本人签名确认）");
        title.setTextSize(20);
        if (Build.VERSION.SDK_INT >= 28) title.setAccessibilityHeading(true);
        content.addView(title);
        TextView hint = new TextView(this);
        hint.setText("登记后，需要本人签名确认的审批单（含标了“需本人签名释放”的 Vault 条目）只能在这台手机上用指纹或面容放行；"
            + "签名密钥不出手机，新增或删除指纹/面容后自动失效，需要重新登记。");
        content.addView(hint);

        capability = new TextView(this);
        content.addView(capability);
        status = new TextView(this);
        content.addView(status);

        enroll = new Button(this);
        enroll.setText("登记为签名审批设备");
        enroll.setContentDescription("r137_enroll");
        enroll.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startEnroll(); }
        });
        content.addView(enroll);
        unenroll = new Button(this);
        unenroll.setText("取消登记");
        unenroll.setContentDescription("r137_unenroll");
        unenroll.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startUnenroll(); }
        });
        content.addView(unenroll);
        setContentView(scroll);
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putBoolean("handled", handledIntent);
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handledIntent = false;
    }

    @Override protected void onResume() {
        super.onResume();
        renderState();
        Intent intent = getIntent();
        if (!handledIntent && intent != null && intent.getStringExtra(EXTRA_ID) != null) {
            handledIntent = true;
            startDecision(intent);
        }
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        main.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    // ---- 强生物识别能力 ----

    /** 不能登记时返回原因（一句完整的话），能登记时返回 null。 */
    private String strongBiometricProblem() {
        if (Build.VERSION.SDK_INT < 30) {
            return "不能登记为签名审批设备：系统版本低于 Android 11，无法确认每次签名都经过强生物识别。";
        }
        BiometricManager bm = getSystemService(BiometricManager.class);
        if (bm == null) {
            return "不能登记为签名审批设备：这台设备没有生物识别服务。";
        }
        int result = bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        switch (result) {
            case BiometricManager.BIOMETRIC_SUCCESS:
                return null;
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE:
                return "不能登记为签名审批设备：这台设备没有强生物识别（Class 3 指纹或面容）硬件。";
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE:
                return "不能登记为签名审批设备：生物识别硬件暂时不可用，请稍后再试。";
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED:
                return "不能登记为签名审批设备：还没有录入强生物识别（指纹或面容）。请先在系统设置里录入，再回来登记。";
            case BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED:
                return "不能登记为签名审批设备：生物识别需要系统安全更新后才能使用。";
            default:
                return "不能登记为签名审批设备：这台设备不支持强生物识别（代码 " + result + "）。";
        }
    }

    // ---- 网络身份与密钥 ----

    private static String alias(String profileId) {
        return "nexus-signed-approval-" + profileId;
    }

    /** 当前网络身份：{profileId, dataDir}。通知带进来的以通知里的为准（必须是正在运行的那个）。 */
    private String[] activeProfile(Intent intent) {
        String fromIntent = intent == null ? null : intent.getStringExtra(EXTRA_PROFILE);
        if (fromIntent != null) {
            File dir = NexusVpnService.runningProfileDirectory(fromIntent);
            return dir == null ? null : new String[] {fromIntent, dir.getAbsolutePath()};
        }
        try {
            NetworkProfiles.Selection s = new NetworkProfiles(getFilesDir().toPath()).activeSelection();
            return new String[] {s.profile.id, s.dataDir.toString()};
        } catch (IOException e) {
            return null;
        }
    }

    private SharedPreferences prefs() {
        return getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static KeyStore keyStore() throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE);
        ks.load(null);
        return ks;
    }

    private boolean hasKey(String profileId) {
        try {
            return keyStore().containsAlias(alias(profileId)) && prefs().getBoolean(alias(profileId), false);
        } catch (Exception e) {
            return false;
        }
    }

    private void deleteKey(String profileId) {
        try {
            keyStore().deleteEntry(alias(profileId));
        } catch (Exception e) {
            Log.w(TAG, "删除签名审批密钥失败", e);
        }
        prefs().edit().remove(alias(profileId)).remove(alias(profileId) + ".strongbox").apply();
    }

    /** 生成不可导出、每次使用都要强生物识别、生物识别变化后失效的 P-256 密钥。返回是否在 StrongBox 里。 */
    private boolean generateKey(String profileId) throws Exception {
        boolean wantStrongBox = Build.VERSION.SDK_INT >= 28
            && getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);
        if (wantStrongBox) {
            try {
                generate(profileId, true);
                return true;
            } catch (Exception e) {
                // StrongBox 不可用（StrongBoxUnavailableException 等）：退回 TEE。
                Log.i(TAG, "StrongBox 不可用，改用 TEE：" + e);
                try {
                    keyStore().deleteEntry(alias(profileId));
                } catch (Exception ignored) {
                    // 没有生成就没有可删的。
                }
            }
        }
        generate(profileId, false);
        return false;
    }

    private void generate(String profileId, boolean strongBox) throws Exception {
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(alias(profileId), KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            // 超时 0：每次使用都要一次强生物识别（经 BiometricPrompt 的 CryptoObject）。
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        if (strongBox) {
            b.setIsStrongBoxBacked(true);
        }
        KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE);
        g.initialize(b.build());
        KeyPair pair = g.generateKeyPair();
        // 再核对一次：密钥必须在安全硬件里、要求用户认证。
        KeyFactory factory = KeyFactory.getInstance(pair.getPrivate().getAlgorithm(), KEYSTORE);
        KeyInfo info = factory.getKeySpec(pair.getPrivate(), KeyInfo.class);
        if (!info.isUserAuthenticationRequired() || !info.isInsideSecureHardware()) {
            keyStore().deleteEntry(alias(profileId));
            throw new IllegalStateException("签名密钥不在安全硬件里或不要求生物识别");
        }
    }

    // ---- 界面状态 ----

    private void renderState() {
        String problem = strongBiometricProblem();
        capability.setText(problem == null ? "这台设备支持强生物识别。" : problem);
        String[] profile = activeProfile(null);
        if (profile == null) {
            status.setText("网络身份未就绪：请先在首页启动 Nexus。");
        } else if (hasKey(profile[0])) {
            boolean strongBox = prefs().getBoolean(alias(profile[0]) + ".strongbox", false);
            status.setText("已登记为签名审批设备（密钥在 " + (strongBox ? "StrongBox" : "TEE") + " 里）。");
        } else {
            status.setText("还没有登记为签名审批设备。");
        }
        enroll.setEnabled(!busy && problem == null);
        unenroll.setEnabled(!busy && profile != null && hasKey(profile[0]));
    }

    private void setBusy(boolean value, String text) {
        busy = value;
        if (text != null) status.setText(text);
        enroll.setEnabled(!value && strongBiometricProblem() == null);
        unenroll.setEnabled(!value);
    }

    private void showResult(final String text) {
        main.post(new Runnable() {
            @Override public void run() {
                busy = false;
                renderState();
                status.setText(text);
            }
        });
    }

    // ---- 登记 ----

    private void startEnroll() {
        String problem = strongBiometricProblem();
        if (problem != null) {
            // 不能登记：不生成密钥，说明原因。
            capability.setText(problem);
            status.setText(problem);
            return;
        }
        final String[] profile = activeProfile(null);
        if (profile == null || !NexusVpnService.isVpnRunning()) {
            status.setText("Nexus 没有运行：请先在首页启动，再登记。");
            return;
        }
        setBusy(true, "正在生成签名密钥并登记…");
        worker.execute(new Runnable() {
            @Override public void run() {
                String text;
                try {
                    deleteKey(profile[0]);
                    boolean strongBox = generateKey(profile[0]);
                    KeyStore ks = keyStore();
                    byte[] spki = ks.getCertificate(alias(profile[0])).getPublicKey().getEncoded();
                    String label = (Build.MANUFACTURER + " " + Build.MODEL).trim();
                    JSONObject v = new JSONObject(NexusCore.nativeSignerEnroll(profile[1], hex(spki), strongBox, label));
                    if (v.optBoolean("ok")) {
                        prefs().edit().putBoolean(alias(profile[0]), true)
                            .putBoolean(alias(profile[0]) + ".strongbox", strongBox).apply();
                        text = "已登记为签名审批设备：" + summary(v.optJSONArray("results"));
                    } else {
                        deleteKey(profile[0]);
                        text = "登记失败：" + v.optString("error", "未知原因") + summary(v.optJSONArray("results"));
                    }
                } catch (Exception e) {
                    Log.w(TAG, "登记失败", e);
                    deleteKey(profile[0]);
                    text = "登记失败：" + e.getMessage();
                }
                showResult(text);
            }
        });
    }

    private void startUnenroll() {
        final String[] profile = activeProfile(null);
        if (profile == null) return;
        setBusy(true, "正在取消登记…");
        worker.execute(new Runnable() {
            @Override public void run() {
                String text;
                try {
                    JSONObject v = new JSONObject(NexusCore.nativeSignerUnenroll(profile[1]));
                    text = v.optBoolean("ok") ? "已取消登记" + summary(v.optJSONArray("results"))
                        : "已删除本机密钥；部分设备没能通知到：" + v.optString("error", "") + summary(v.optJSONArray("results"));
                } catch (Exception e) {
                    text = "已删除本机密钥；通知其他设备失败：" + e.getMessage();
                }
                // 无论其他设备是否收到，本机密钥都删掉：旧密钥签不出新的裁决。
                deleteKey(profile[0]);
                showResult(text);
            }
        });
    }

    private static String summary(JSONArray results) {
        if (results == null || results.length() == 0) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < results.length(); i++) {
            JSONObject r = results.optJSONObject(i);
            if (r == null) continue;
            sb.append("\n· ").append(r.optString("node")).append("：")
                .append(r.optBoolean("ok") ? "成功" : r.optString("error", "失败"));
        }
        return sb.toString();
    }

    // ---- 签名裁决 ----

    private void startDecision(Intent intent) {
        final String[] profile = activeProfile(intent);
        final String node = intent.getStringExtra(EXTRA_NODE);
        final String id = intent.getStringExtra(EXTRA_ID);
        final String kind = intent.getStringExtra(EXTRA_KIND);
        final long ttl = intent.getLongExtra(EXTRA_TTL, 0);
        final String key = intent.getStringExtra(EXTRA_KEY);
        if (profile == null || node == null || id == null || kind == null) {
            status.setText("这条通知对应的网络没有在运行，不能裁决。");
            return;
        }
        if (!hasKey(profile[0])) {
            status.setText("这台手机还没有登记为签名审批设备，不能放行需本人签名的审批单。请先登记。");
            return;
        }
        if (strongBiometricProblem() != null) {
            status.setText(strongBiometricProblem());
            return;
        }
        setBusy(true, "正在准备签名内容…");
        worker.execute(new Runnable() {
            @Override public void run() {
                try {
                    final JSONObject p = new JSONObject(NexusCore.nativeSignedPrepare(profile[1], node, id, kind, ttl, ""));
                    if (!p.optBoolean("ok")) {
                        showResult("没能准备签名：" + p.optString("error", "未知原因"));
                        return;
                    }
                    main.post(new Runnable() {
                        @Override public void run() { prompt(profile, node, id, kind, ttl, key, p); }
                    });
                } catch (Exception e) {
                    showResult("没能准备签名：" + e.getMessage());
                }
            }
        });
    }

    private void prompt(final String[] profile, final String node, final String id, final String kind, final long ttl,
                        final String key, final JSONObject p) {
        final Signature signature;
        try {
            PrivateKey privateKey = (PrivateKey) keyStore().getKey(alias(profile[0]), null);
            if (privateKey == null) {
                deleteKey(profile[0]);
                showResult("签名密钥不见了，请重新登记为签名审批设备。");
                return;
            }
            signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(privateKey);
        } catch (KeyPermanentlyInvalidatedException e) {
            // 指纹/面容变化后密钥失效：删除密钥并通知各设备取消登记，要重新登记。
            invalidated(profile);
            return;
        } catch (Exception e) {
            showResult("签名密钥不可用：" + e.getMessage());
            return;
        }
        final byte[] message = unhex(p.optString("message_hex"));
        if (message == null) {
            showResult("签名内容编码不对");
            return;
        }
        BiometricPrompt dialog = new BiometricPrompt.Builder(this)
            .setTitle(p.optString("title", "本人签名确认"))
            .setSubtitle(p.optString("subtitle", ""))
            .setDescription(p.optString("description", ""))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButton("取消", getMainExecutor(), new android.content.DialogInterface.OnClickListener() {
                @Override public void onClick(android.content.DialogInterface d, int which) {
                    showResult("已取消：审批单仍在等待，超时按拒绝。");
                }
            })
            .build();
        dialog.authenticate(new BiometricPrompt.CryptoObject(signature), new CancellationSignal(), getMainExecutor(),
            new BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                    final byte[] signed;
                    try {
                        Signature unlocked = result.getCryptoObject().getSignature();
                        unlocked.update(message);
                        signed = unlocked.sign();
                    } catch (Exception e) {
                        showResult("签名失败：" + e.getMessage());
                        return;
                    }
                    submit(profile, node, id, kind, ttl, key, p, signed);
                }

                @Override public void onAuthenticationError(int code, CharSequence text) {
                    showResult("没有完成生物识别（" + text + "）：审批单仍在等待，超时按拒绝。");
                }
            });
    }

    private void submit(final String[] profile, final String node, final String id, final String kind, final long ttl,
                        final String key, final JSONObject p, final byte[] signed) {
        setBusy(true, "正在提交签名裁决…");
        worker.execute(new Runnable() {
            @Override public void run() {
                String text;
                try {
                    JSONObject v = new JSONObject(NexusCore.nativeSignedSubmit(profile[1], node, id, kind, ttl, "",
                        p.optLong("signed_at"), p.optLong("not_after"), hex(signed)));
                    if (v.optBoolean("ok")) {
                        text = "已签名并提交：" + v.optString("outcome");
                        if (key != null) {
                            NotificationManager nm = getSystemService(NotificationManager.class);
                            if (nm != null) nm.cancel(key, 0);
                        }
                    } else {
                        text = "目标设备没有接受这份签名裁决：" + v.optString("error", "未知原因");
                    }
                } catch (Exception e) {
                    text = "提交失败：" + e.getMessage();
                }
                showResult(text);
            }
        });
    }

    private void invalidated(final String[] profile) {
        setBusy(true, "生物识别信息已变化，签名密钥已失效…");
        worker.execute(new Runnable() {
            @Override public void run() {
                try {
                    NexusCore.nativeSignerUnenroll(profile[1]);
                } catch (Exception e) {
                    Log.w(TAG, "取消登记失败", e);
                }
                deleteKey(profile[0]);
                showResult("指纹或面容有变化，原来的签名密钥已失效、登记已取消。请重新登记为签名审批设备后再裁决。");
            }
        });
    }

    // ---- 编码 ----

    static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xf, 16)).append(Character.forDigit(b & 0xf, 16));
        }
        return sb.toString();
    }

    static byte[] unhex(String text) {
        if (text == null || text.length() % 2 != 0) return null;
        byte[] out = new byte[text.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(text.charAt(2 * i), 16);
            int lo = Character.digit(text.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
