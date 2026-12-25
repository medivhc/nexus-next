package link.bewith.nexus;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.text.DateFormat;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** 身份与配置备份（R299）：SAF 单文件加密导出/导入、摘要与覆盖二次确认。 */
public final class BackupActivity extends Activity {
    private static final int REQ_EXPORT = 2861;
    private static final int REQ_IMPORT = 2862;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private EditText exportPassword;
    private EditText exportConfirm;
    private EditText importPassword;
    private TextView status;
    private TextView error;
    private TextView vpnStatus;
    private Button stopVpnButton;
    private Button exportButton;
    private Button importButton;
    private char[] pendingPassword;
    private Uri pendingUri;
    private BackupInspection pendingInspection;
    private boolean blocked;
    private int vpnPollCount;
    private final Runnable vpnPoll = new Runnable() {
        @Override public void run() {
            if (isFinishing() || isDestroyed()) return;
            refreshVpnStatus();
            if (NexusVpnService.backupRuntimeStopped()) {
                stopVpnButton.setEnabled(true);
                return;
            }
            if (++vpnPollCount >= 80) {
                vpnStatus.setText("VPN 状态：未在 20 秒内停止，请回到首页关闭 VPN 后重试。");
                stopVpnButton.setEnabled(true);
                return;
            }
            main.postDelayed(this, 250);
        }
    };

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        BackupTransaction.RecoveryResult recovery = BackupAndroid.recover(this);
        blocked = "blocked".equals(recovery.state);
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (20 * getResources().getDisplayMetrics().density);
        content.setPadding(pad, pad, pad, pad);
        content.setBackgroundColor(0xFFF0F4F8);
        scroll.addView(content);

        Button back = new Button(this);
        back.setText("返回安全设置");
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
        content.addView(back);
        TextView title = new TextView(this);
        title.setText("身份与配置备份");
        title.setTextSize(20);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(0xFF171C1F);
        content.addView(title);

        TextView warning = new TextView(this);
        warning.setText(BackupManager.WARNING_TEXT);
        warning.setTextColor(0xFFBA1A1A);
        warning.setTypeface(Typeface.DEFAULT_BOLD);
        warning.setContentDescription("r286_backup_warning");
        content.addView(warning);
        TextView excluded = new TextView(this);
        excluded.setText(BackupManager.EXCLUDED_TEXT);
        excluded.setTextColor(0xFF434655);
        content.addView(excluded);

        if (blocked) {
            TextView blockedText = new TextView(this);
            blockedText.setText(recovery.message == null || recovery.message.isEmpty()
                ? BackupTransaction.ROLLBACK_FAILED_MESSAGE : recovery.message);
            blockedText.setTextColor(0xFFBA1A1A);
            blockedText.setContentDescription("r286_backup_blocked");
            content.addView(blockedText);
            setContentView(scroll);
            return;
        }

        TextView vpnHint = new TextView(this);
        vpnHint.setText(BackupRules.VPN_STOP_HINT);
        vpnHint.setTextColor(0xFFBA1A1A);
        vpnHint.setContentDescription("r286_vpn_hint");
        content.addView(vpnHint);
        vpnStatus = new TextView(this);
        vpnStatus.setTextColor(0xFF171C1F);
        vpnStatus.setContentDescription("r286_vpn_status");
        content.addView(vpnStatus);
        stopVpnButton = new Button(this);
        stopVpnButton.setText("停止 VPN");
        stopVpnButton.setContentDescription("r286_stop_vpn");
        stopVpnButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                stopVpnButton.setEnabled(false);
                vpnStatus.setText("VPN 状态：正在停止，请稍候。");
                startService(new Intent(BackupActivity.this, NexusVpnService.class)
                    .setAction(NexusVpnService.ACTION_STOP));
                vpnPollCount = 0;
                main.removeCallbacks(vpnPoll);
                main.postDelayed(vpnPoll, 250);
            }
        });
        content.addView(stopVpnButton);
        refreshVpnStatus();

        TextView exportTitle = new TextView(this);
        exportTitle.setText("导出加密备份");
        exportTitle.setTextSize(16);
        exportTitle.setTypeface(Typeface.DEFAULT_BOLD);
        content.addView(exportTitle);
        exportPassword = passwordField("导出备份口令（至少 12 个 UTF-8 字节）", "r286_export_password");
        content.addView(exportPassword);
        exportConfirm = passwordField("再次输入导出备份口令", "r286_export_confirm");
        content.addView(exportConfirm);
        exportButton = new Button(this);
        exportButton.setText("导出加密备份");
        exportButton.setContentDescription("r286_export_button");
        exportButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startExport(); }
        });
        content.addView(exportButton);

        TextView importTitle = new TextView(this);
        importTitle.setText("导入备份");
        importTitle.setTextSize(16);
        importTitle.setTypeface(Typeface.DEFAULT_BOLD);
        content.addView(importTitle);
        importPassword = passwordField("备份口令", "r286_import_password");
        content.addView(importPassword);
        importButton = new Button(this);
        importButton.setText("选择备份并检查");
        importButton.setContentDescription("r286_import_check");
        importButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startInspect(); }
        });
        content.addView(importButton);

        error = new TextView(this);
        error.setTextColor(0xFFBA1A1A);
        error.setContentDescription("r286_backup_error");
        error.setVisibility(View.GONE);
        content.addView(error);
        status = new TextView(this);
        status.setContentDescription("r286_backup_status");
        content.addView(status);
        setContentView(scroll);
    }

    private void refreshVpnStatus() {
        if (vpnStatus == null || stopVpnButton == null) return;
        boolean running = NexusVpnService.isVpnRunning();
        boolean stopped = NexusVpnService.backupRuntimeStopped();
        vpnStatus.setText(BackupRules.vpnStatusText(running, stopped));
        stopVpnButton.setVisibility(stopped ? View.GONE : View.VISIBLE);
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshVpnStatus();
    }

    private EditText passwordField(String hint, String desc) {
        EditText field = new EditText(this);
        field.setHint(hint);
        field.setSingleLine(true);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        field.setContentDescription(desc);
        return field;
    }

    private File activeDataDir() throws IOException {
        return new NetworkProfiles(getFilesDir().toPath()).activeSelection().dataDir.toFile();
    }

    private static char[] chars(EditText field) {
        CharSequence seq = field.getText();
        char[] out = new char[seq.length()];
        for (int i = 0; i < out.length; i++) out[i] = seq.charAt(i);
        return out;
    }

    private void clearPending() {
        if (pendingPassword != null) Arrays.fill(pendingPassword, '\0');
        pendingPassword = null;
        pendingUri = null;
        pendingInspection = null;
    }

    private void showError(String code, String message) {
        error.setText(message == null || message.isEmpty() ? code : message);
        error.setVisibility(View.VISIBLE);
        status.setText("");
    }

    private void showError(BackupException e) {
        showError(e.code, e.message);
    }

    private void startExport() {
        clearError();
        char[] first = chars(exportPassword);
        char[] second = chars(exportConfirm);
        try {
            if (!Arrays.equals(first, second)) {
                showError("password_policy", "两次输入的口令不一致。");
                return;
            }
            // 先做口令策略检查，避免选文件后才失败；实际编码由 BackupManager 再校验。
            BackupManager.encodePassword(first);
            clearPending();
            pendingPassword = first;
            final char[] password = pendingPassword;
            first = null;
            // R299 产品修复：VPN/核心已停、已初始化、无 pending、恢复状态检查必须在 SAF 选择器之前完成。
            exportButton.setEnabled(false);
            status.setText("正在检查导出条件…");
            worker.execute(new Runnable() {
                @Override public void run() {
                    BackupException failure = null;
                    try {
                        BackupManager.preflightExport(BackupActivity.this, activeDataDir());
                    } catch (BackupException e) {
                        failure = e;
                    } catch (IOException | RuntimeException e) {
                        failure = new BackupException("io", "读取或写入备份失败：无法确认当前网络");
                    }
                    final BackupException err = failure;
                    main.post(new Runnable() {
                        @Override public void run() {
                            if (isFinishing() || isDestroyed()) return;
                            exportButton.setEnabled(true);
                            status.setText("");
                            if (err != null) {
                                clearPending();
                                showError(err);
                                return;
                            }
                            if (pendingPassword != password) return;
                            launchExportPicker();
                        }
                    });
                }
            });
        } catch (BackupException e) {
            showError(e);
        } finally {
            if (first != null) Arrays.fill(first, '\0');
            Arrays.fill(second, '\0');
        }
    }

    private void launchExportPicker() {
        try {
            Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("application/octet-stream")
                .putExtra(Intent.EXTRA_TITLE,
                    "nexus-backup-" + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(new Date()) + ".nxbak");
            startActivityForResult(intent, REQ_EXPORT);
        } catch (RuntimeException e) {
            clearPending();
            showError("io", "无法打开系统文件选择器。");
        }
    }

    private void startInspect() {
        clearError();
        clearPending();
        pendingPassword = chars(importPassword);
        try {
            BackupManager.encodePassword(pendingPassword);
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*");
            startActivityForResult(intent, REQ_IMPORT);
        } catch (BackupException e) {
            clearPending();
            showError(e);
        }
    }

    private void clearError() {
        error.setVisibility(View.GONE);
        status.setText("");
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null || data.getData() == null) {
            clearPending();
            return;
        }
        final Uri uri = data.getData();
        if (requestCode == REQ_EXPORT) {
            performExport(uri);
        } else if (requestCode == REQ_IMPORT) {
            pendingUri = uri;
            performInspect(uri);
        }
    }

    private void performExport(final Uri uri) {
        final char[] password = pendingPassword;
        pendingPassword = null;
        exportButton.setEnabled(false);
        worker.execute(new Runnable() {
            @Override public void run() {
                String errorMessage = null;
                try {
                    BackupManager.exportTo(BackupActivity.this, activeDataDir(), uri, password);
                } catch (BackupException e) {
                    errorMessage = e.message;
                    BackupManager.discardFailedExport(BackupActivity.this, uri);
                } catch (IOException | RuntimeException e) {
                    errorMessage = "读取或写入备份失败：无法确认当前网络";
                    BackupManager.discardFailedExport(BackupActivity.this, uri);
                } finally {
                    if (password != null) Arrays.fill(password, '\0');
                }
                final String message = errorMessage;
                main.post(new Runnable() {
                    @Override public void run() {
                        exportButton.setEnabled(true);
                        exportPassword.setText("");
                        exportConfirm.setText("");
                        if (message != null) {
                            showError("io", message);
                        } else {
                            clearError();
                            String fileName = uri.getLastPathSegment();
                            String shown = BackupRules.EXPORT_SUCCESS_MESSAGE
                                + (fileName == null || fileName.isEmpty() ? "" : "\n文件：" + fileName);
                            status.setText(shown);
                            Toast.makeText(BackupActivity.this, BackupRules.EXPORT_SUCCESS_MESSAGE, Toast.LENGTH_LONG).show();
                            setResult(RESULT_OK);
                        }
                    }
                });
            }
        });
    }

    private void performInspect(final Uri uri) {
        final char[] password = pendingPassword;
        importButton.setEnabled(false);
        worker.execute(new Runnable() {
            @Override public void run() {
                BackupInspection inspection = null;
                BackupException failure = null;
                try {
                    inspection = BackupManager.inspect(BackupActivity.this, activeDataDir(), uri, password);
                } catch (BackupException e) {
                    failure = e;
                } catch (IOException | RuntimeException e) {
                    failure = new BackupException("io", "读取或写入备份失败：无法确认当前网络");
                }
                final BackupInspection result = inspection;
                final BackupException err = failure;
                main.post(new Runnable() {
                    @Override public void run() {
                        importButton.setEnabled(true);
                        if (err != null) {
                            clearPending();
                            Arrays.fill(password == null ? new char[0] : password, '\0');
                            showError(err);
                            return;
                        }
                        pendingInspection = result;
                        pendingPassword = password;
                        // 摘要：创建时间、源网络名、设备名、是否含根密钥；确认/覆盖警告。
                        DateFormat format = DateFormat.getDateTimeInstance();
                        String summary = "备份创建时间：" + format.format(new Date(result.createdAtMs))
                            + "\n源网络名：" + result.sourceNetworkName
                            + "\n设备名：" + result.sourceDeviceName
                            + "\n是否含根密钥：" + (result.backupHasRootKey ? "含根密钥" : "不含根密钥")
                            + "\n目标是否已入网：" + (result.targetJoined ? "是（需要两次确认）" : "否（需要一次确认）");
                        if (result.targetJoined) {
                            new AlertDialog.Builder(BackupActivity.this)
                                .setTitle("覆盖当前已入网身份")
                                .setMessage("覆盖警告：将覆盖本机当前身份、配置；不会撤销管理员端记录；其他 profile 不受影响；旧身份未备份将无法恢复。\n\n" + summary)
                                .setNegativeButton("取消", new DialogInterface.OnClickListener() {
                                    @Override public void onClick(DialogInterface dialog, int which) { clearPending(); }
                                })
                                .setPositiveButton("继续", new DialogInterface.OnClickListener() {
                                    @Override public void onClick(DialogInterface dialog, int which) { confirmSecondOverwrite(); }
                                }).show();
                        } else {
                            new AlertDialog.Builder(BackupActivity.this)
                                .setTitle("确认导入")
                                .setMessage(summary)
                                .setNegativeButton("取消", new DialogInterface.OnClickListener() {
                                    @Override public void onClick(DialogInterface dialog, int which) { clearPending(); }
                                })
                                .setPositiveButton("导入", new DialogInterface.OnClickListener() {
                                    @Override public void onClick(DialogInterface dialog, int which) { performApply(1); }
                                }).show();
                        }
                    }
                });
            }
        });
    }

    private void confirmSecondOverwrite() {
        new AlertDialog.Builder(this)
            .setTitle("确认覆盖并导入")
            .setMessage("将覆盖当前已入网身份与全部受管配置；不会撤销管理员端旧记录；旧身份未备份将无法恢复。")
            .setNegativeButton("取消", new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface dialog, int which) { clearPending(); }
            })
            .setPositiveButton("覆盖并导入", new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface dialog, int which) { performApply(2); }
            }).show();
    }

    private void performApply(final int confirmations) {
        final Uri uri = pendingUri;
        final BackupInspection inspection = pendingInspection;
        final char[] password = pendingPassword;
        pendingPassword = null;
        importButton.setEnabled(false);
        worker.execute(new Runnable() {
            @Override public void run() {
                String errorMessage = null;
                try {
                    BackupManager.applyImport(BackupActivity.this, activeDataDir(), uri, password, inspection, confirmations);
                } catch (BackupException e) {
                    errorMessage = e.message;
                } catch (IOException | RuntimeException e) {
                    errorMessage = "读取或写入备份失败：无法确认当前网络";
                } finally {
                    if (password != null) Arrays.fill(password, '\0');
                }
                final String message = errorMessage;
                main.post(new Runnable() {
                    @Override public void run() {
                        importButton.setEnabled(true);
                        importPassword.setText("");
                        clearPending();
                        if (message != null) {
                            showError("io", message);
                        } else {
                            clearError();
                            status.setText(BackupRules.IMPORT_SUCCESS_MESSAGE);
                            Toast.makeText(BackupActivity.this, BackupRules.IMPORT_SUCCESS_MESSAGE, Toast.LENGTH_LONG).show();
                            setResult(RESULT_OK);
                        }
                    }
                });
            }
        });
    }

    @Override
    protected void onDestroy() {
        main.removeCallbacks(vpnPoll);
        clearPending();
        worker.shutdownNow();
        super.onDestroy();
    }
}
