package link.bewith.nexus;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.concurrent.Executors;
import org.json.JSONObject;

/** Explicit pinned-snapshot download into the selected network's app-private data directory. */
public final class WorkspaceDownloadActivity extends Activity {
    private static final WorkspaceDownloadJob JOBS =
        new WorkspaceDownloadJob(Executors.newSingleThreadExecutor());
    private static final WorkspaceDownloadJob.Runner RUNNER = new WorkspaceDownloadJob.Runner() {
        @Override public WorkspaceDownloadJob.Result run(WorkspaceDownloadJob.Request request) throws Exception {
            return download(request);
        }
    };

    private final Handler main = new Handler(Looper.getMainLooper());
    private NetworkProfiles.Selection selection;
    private EditText path;
    private EditText commit;
    private Button start;
    private Button resume;
    private Button registeredStart, cancelRegistered;
    private EditText sourceId;
    private RegisteredWorkspaceDispatch pendingConfirmation;
    private android.app.AlertDialog confirmationDialog;
    private int preparationGeneration;
    private boolean resumed, preparing;
    private TextView state;
    private TextView detail;
    private TextView jobId;
    private ProgressBar progress;
    private WorkspaceDownloadJob.Snapshot renderedJob;
    private boolean rendered;
    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            render();
            main.postDelayed(this, 250);
        }
    };

    @Override protected void onCreate(Bundle saved) {
        NexusTheme.apply(this);
        super.onCreate(saved);
        try {
            selection = activeSelection();
        } catch (IOException error) {
            Toast.makeText(this, "无法读取当前网络身份", Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        try {
            JOBS.restore(selection.profile.id, selection.dataDir);
        } catch (IOException error) {
            // A corrupt/unreadable record must not lock the user out of a new task.
            // Existing native download directories and published files are untouched.
            Toast.makeText(this, "无法恢复旧任务记录，可重新提交新任务；旧下载文件会保留", Toast.LENGTH_LONG).show();
        }
        ScrollView scroll = new ScrollView(this);
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(dp(16), dp(16), dp(16), dp(24));
        scroll.addView(column);

        TextView heading = addText(column, "Workspace 下载");
        heading.setTextSize(24);
        String name = selection.profile.networkName;
        String device = selection.profile.deviceName;
        TextView network = addText(column, "当前网络：" + (name.isEmpty() ? "已有网络" : name)
                + (device.isEmpty() ? "" : "\n本机：" + device));
        network.setContentDescription("workspace_download_network");
        addText(column, "工作区及指定提交须已在当前网络同步。此操作不会自动 sync 或 commit。");
        addText(column, "文件或目录路径（例如 demo:/folder）");
        path = addInput(column, "workspace_download_path", "demo:/folder");
        addText(column, "固定提交（完整的 64 位十六进制提交号）");
        commit = addInput(column, "workspace_download_commit", "完整提交号");
        start = new Button(this);
        start.setAllCaps(false);
        start.setText("开始下载");
        start.setContentDescription("workspace_download_start");
        start.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { submit(); }
        });
        column.addView(start);
        resume = new Button(this);
        resume.setAllCaps(false);
        resume.setText("继续上次下载");
        resume.setContentDescription("workspace_download_resume");
        resume.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { resumeDownload(); }
        });
        column.addView(resume);
        addText(column, "已登记 HTTPS 单文件来源（可选，不会回退到其他路径）");
        sourceId = addInput(column, "workspace_download_source_id", "来源 ID");
        registeredStart = new Button(this);
        registeredStart.setText("确认来源及网络后下载");
        registeredStart.setContentDescription("workspace_download_registered_start");
        registeredStart.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { prepareRegistered(false); }
        });
        column.addView(registeredStart);
        cancelRegistered = new Button(this);
        cancelRegistered.setText("取消来源下载");
        cancelRegistered.setContentDescription("workspace_download_registered_cancel");
        cancelRegistered.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (JOBS.cancelRegistered(selection.profile.id, selection.dataDir))
                    Toast.makeText(WorkspaceDownloadActivity.this, "已请求取消，等待最终回执", Toast.LENGTH_SHORT).show();
            }
        });
        column.addView(cancelRegistered);
        Button sources = new Button(this);
        sources.setText("管理 HTTPS 来源");
        sources.setContentDescription("workspace_source_open");
        sources.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { manageSources(); }
        });
        column.addView(sources);

        addText(column, "当前网络最近一次下载");
        progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setIndeterminate(true);
        progress.setContentDescription("workspace_download_progress");
        column.addView(progress);
        state = addText(column, "");
        state.setTextSize(18);
        state.setContentDescription("workspace_download_state");
        addText(column, "任务号");
        jobId = addText(column, "—");
        jobId.setTextIsSelectable(true);
        jobId.setContentDescription("workspace_download_job");
        detail = addText(column, "");
        detail.setContentDescription("workspace_download_detail");
        addText(column, "下载到应用私有存储；此版不提供系统目录导出或文件浏览。离开页面后可继续查看本进程中的任务，应用进程结束后任务结果待确认；普通 Workspace 可手动继续，HTTPS 来源需要重新确认，不会自动执行。");
        setContentView(scroll);

        WorkspaceDownloadJob.Snapshot job = JOBS.snapshot();
        if (job != null && job.request.belongsTo(selection.profile.id, selection.dataDir)) {
            path.setText(job.request.path);
            commit.setText(job.request.commit);
            sourceId.setText(job.request.sourceId);
        }
        if (saved != null && selection.profile.id.equals(saved.getString("network_id"))) {
            path.setText(saved.getString("path", path.getText().toString()));
            commit.setText(saved.getString("commit", commit.getText().toString()));
        }
        render();
    }

    @Override protected void onResume() {
        super.onResume();
        if (selection == null) return;
        try {
            if (!sameSelection(activeSelection())) throw new IOException("网络已切换");
        } catch (IOException error) {
            Toast.makeText(this, "当前网络已变更，请重新打开下载页", Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        resumed = true;
        rendered = false;
        main.removeCallbacks(refresh);
        main.post(refresh);
    }

    @Override protected void onPause() {
        resumed = false;
        preparing = false;
        preparationGeneration++;
        if (confirmationDialog != null) confirmationDialog.dismiss();
        if (pendingConfirmation != null) { pendingConfirmation.close(); pendingConfirmation = null; }
        main.removeCallbacks(refresh);
        super.onPause();
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        if (selection != null && path != null) {
            state.putString("network_id", selection.profile.id);
            state.putString("path", path.getText().toString());
            state.putString("commit", commit.getText().toString());
        }
        super.onSaveInstanceState(state);
    }

    private NetworkProfiles.Selection activeSelection() throws IOException {
        return new NetworkProfiles(getFilesDir().toPath()).activeSelection();
    }

    private boolean sameSelection(NetworkProfiles.Selection other) {
        return selection.profile.id.equals(other.profile.id) && selection.dataDir.equals(other.dataDir);
    }

    private void submit() {
        if (preparing || pendingConfirmation != null) return;
        try {
            NetworkProfiles.Selection current = activeSelection();
            if (!sameSelection(current)) {
                Toast.makeText(this, "当前网络已变更，请重新打开下载页", Toast.LENGTH_LONG).show();
                finish();
                return;
            }
            JOBS.start(current.profile.id, current.dataDir, path.getText().toString(),
                commit.getText().toString(), RUNNER);
            render();
        } catch (IllegalArgumentException | IllegalStateException validation) {
            Toast.makeText(this, validation.getMessage(), Toast.LENGTH_LONG).show();
        } catch (IOException error) {
            Toast.makeText(this, "无法读取当前网络身份", Toast.LENGTH_LONG).show();
        }
    }

    private void resumeDownload() {
        if (preparing || pendingConfirmation != null) return;
        WorkspaceDownloadJob.Snapshot job = JOBS.snapshot();
        if (job != null && job.request.mode == WorkspaceDownloadJob.Mode.REGISTERED_SOURCE) {
            prepareRegistered(true);
            return;
        }
        try {
            NetworkProfiles.Selection current = activeSelection();
            if (!sameSelection(current)) {
                Toast.makeText(this, "当前网络已变更，请重新打开下载页", Toast.LENGTH_LONG).show();
                finish();
                return;
            }
            WorkspaceDownloadJob.Request request = JOBS.resume(current.profile.id, current.dataDir, RUNNER);
            path.setText(request.path);
            commit.setText(request.commit);
            render();
        } catch (IllegalStateException validation) {
            Toast.makeText(this, validation.getMessage(), Toast.LENGTH_LONG).show();
        } catch (IOException error) {
            Toast.makeText(this, "无法读取当前网络身份", Toast.LENGTH_LONG).show();
        }
    }

    /** No Activity reference crosses onto the worker; it reads only the pinned request. */
    private static WorkspaceDownloadJob.Result download(WorkspaceDownloadJob.Request request) throws Exception {
        String raw = NexusCore.nativeDriveDownload(request.dataDir.toString(), request.jobId,
                request.path, request.commit);
        return verifyReceipt(request, raw);
    }

    static WorkspaceDownloadJob.Result verifyReceipt(WorkspaceDownloadJob.Request request, String raw) throws Exception {
        if (raw == null) return WorkspaceDownloadJob.Result.failed("未收到下载回执");
        JSONObject receipt = new JSONObject(raw);
        if (!Boolean.TRUE.equals(receipt.opt("ok"))) {
            return WorkspaceDownloadJob.Result.failed(receipt.optString("error", "下载失败"));
        }
        // Require the native verified-and-published receipt for this exact job and snapshot.
        Path expected = request.dataDir.toRealPath().resolve("downloads").resolve(request.jobId)
                .resolve("content");
        if (!request.jobId.equals(receipt.getString("job"))
                || !request.commit.equals(receipt.getString("snapshot"))
                || !expected.equals(Paths.get(receipt.getString("path")))
                || !Files.isDirectory(expected, LinkOption.NOFOLLOW_LINKS)) {
            return WorkspaceDownloadJob.Result.failed("下载回执与当前任务不一致");
        }
        try {
            return WorkspaceDownloadJob.Result.successWithPayload(receipt.getLong("files"), receipt.getLong("bytes"),
                    receipt.has("reused_payload_bytes"), receipt.opt("reused_payload_bytes"),
                    receipt.has("materialized_payload_bytes"), receipt.opt("materialized_payload_bytes"));
        } catch (IllegalArgumentException invalid) {
            return WorkspaceDownloadJob.Result.failed("下载回执的内容字节统计无效");
        }
    }

    private void prepareRegistered(final boolean recovery) {
        if (!resumed || preparing || pendingConfirmation != null) return;
        final NetworkProfiles.Selection current;
        final WorkspaceDownloadJob.Request request;
        try {
            current = activeSelection();
            if (!sameSelection(current)) throw new IOException("网络变更");
            request = recovery
                    ? JOBS.registeredRecoveryRequest(current.profile.id, current.dataDir)
                    : new WorkspaceDownloadJob.Request(current.profile.id, current.dataDir,
                        WorkspaceDownloadJob.workspacePath(path.getText().toString()),
                        WorkspaceDownloadJob.pinnedCommit(commit.getText().toString()),
                        java.util.UUID.randomUUID().toString(), WorkspaceDownloadJob.Mode.REGISTERED_SOURCE,
                        sourceId.getText().toString().trim(), 1);
        } catch (Exception error) {
            Toast.makeText(this, "请检查固定版本、文件及已登记来源", Toast.LENGTH_LONG).show();
            return;
        }
        final int generation = ++preparationGeneration;
        preparing = true;
        rendered = false;
        render();
        new Thread(new Runnable() {
            @Override public void run() {
                RegisteredWorkspaceDispatch prepared = null;
                try { prepared = RegisteredWorkspaceDispatch.prepare(current, request); }
                catch (Exception | LinkageError ignored) { }
                final RegisteredWorkspaceDispatch result = prepared;
                main.post(new Runnable() {
                    @Override public void run() {
                        if (!resumed || generation != preparationGeneration || isFinishing()) {
                            if (result != null) result.close();
                            return;
                        }
                        preparing = false;
                        rendered = false;
                        if (result == null) {
                            render();
                            detail.setText(detail.getText() + "\n来源或网络路径尚未确认；不会回退到 Workspace。");
                            Toast.makeText(WorkspaceDownloadActivity.this, "来源或网络路径尚未确认", Toast.LENGTH_LONG).show();
                            return;
                        }
                        pendingConfirmation = result;
                        render();
                        showRegisteredConfirmation(result, recovery);
                    }
                });
            }
        }, "registered-source-confirmation").start();
    }

    private void showRegisteredConfirmation(final RegisteredWorkspaceDispatch prepared, final boolean recovery) {
        String[] choices = new String[prepared.candidates.size()];
        for (int i = 0; i < choices.length; i++) {
            WorkspaceNetworkScope.Candidate c = prepared.candidates.get(i);
            choices[i] = (c.wifi ? "Wi-Fi " : "") + (c.ethernet ? "以太网 " : "")
                    + (c.cellular ? "蜂窝 " : "") + "连接 " + c.handle
                    + (c.metered ? "（计费流量）" : "（非计费）");
        }
        final int[] selected = {-1};
        ScrollView scroll = new ScrollView(this);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(16), dp(8), dp(16), dp(8));
        scroll.addView(panel);
        addText(panel, "文件：" + prepared.request.path + "\n版本：" + prepared.request.commit
                + "\n内容：" + prepared.manifest + "\n大小：" + prepared.size + " 字节"
                + "\nHTTPS 主机：" + prepared.hostname + "\n证书 SHA-256：" + prepared.leaf
                + "\n任务：" + prepared.request.jobId
                + (recovery ? "\n重新确认原任务；不沿用旧连接许可。" : "")
                + "\n仅使用所选连接；选择蜂窝或计费连接即明确授权该路径。");
        android.widget.RadioGroup group = new android.widget.RadioGroup(this);
        group.setOrientation(LinearLayout.VERTICAL);
        for (int i = 0; i < choices.length; i++) {
            android.widget.RadioButton option = new android.widget.RadioButton(this);
            option.setId(i + 1);
            option.setText(choices[i]);
            option.setContentDescription("workspace_registered_path_" + i);
            group.addView(option);
        }
        group.setOnCheckedChangeListener(new android.widget.RadioGroup.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(android.widget.RadioGroup g, int checkedId) {
                selected[0] = checkedId - 1;
                if (confirmationDialog != null)
                    confirmationDialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setEnabled(selected[0] >= 0);
            }
        });
        panel.addView(group);
        confirmationDialog = new android.app.AlertDialog.Builder(this)
            .setTitle("确认 " + prepared.request.sourceId + " · 修订 1")
            .setView(scroll)
            .setNegativeButton("取消", null)
            .setPositiveButton("确认下载", new android.content.DialogInterface.OnClickListener() {
                @Override public void onClick(android.content.DialogInterface d, int which) {
                    if (!resumed || selected[0] < 0 || pendingConfirmation != prepared) return;
                    try {
                        if (!sameSelection(activeSelection())) throw new IOException("网络已切换");
                        WorkspaceNetworkScope.Candidate chosen = prepared.candidates.get(selected[0]);
                        WorkspaceDownloadJob.ApprovedRegistered approved =
                                prepared.confirm(chosen, chosen.metered, chosen.cellular);
                        if (recovery) JOBS.startReconfirmedRegistered(approved);
                        else JOBS.startConfirmedRegistered(approved);
                        render();
                    } catch (Exception error) {
                        Toast.makeText(WorkspaceDownloadActivity.this, "确认失效或已有任务，请重新确认", Toast.LENGTH_LONG).show();
                    }
                }
            }).create();
        confirmationDialog.setOnDismissListener(new android.content.DialogInterface.OnDismissListener() {
            @Override public void onDismiss(android.content.DialogInterface d) {
                prepared.close();
                if (pendingConfirmation == prepared) pendingConfirmation = null;
                confirmationDialog = null;
                rendered = false;
                render();
            }
        });
        confirmationDialog.show();
        confirmationDialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setEnabled(false);
    }

    /** Explicit local owner UI. Does not download or accept remote source descriptors. */
    private void manageSources() {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(16), dp(8), dp(16), dp(8));
        ScrollView scroll = new ScrollView(this);
        scroll.addView(panel);
        final NetworkProfiles.Selection approvedProfile = selection;
        final String profileLabel = approvedProfile.profile.networkName + " / "
            + approvedProfile.profile.deviceName + "（配置 " + approvedProfile.profile.id + "）";
        addText(panel, "固定配置：" + profileLabel + "\n仅登记此配置的文件来源，不访问链接。需要可信的 TLS 叶证书 SHA-256。");
        EditText id = addInput(panel, "workspace_source_id", "来源 ID");
        EditText sourcePath = addInput(panel, "workspace_source_path", "工作区文件路径");
        sourcePath.setText(path.getText().toString());
        EditText sourceCommit = addInput(panel, "workspace_source_commit", "完整提交");
        sourceCommit.setText(commit.getText().toString());
        EditText https = addInput(panel, "workspace_source_https", "HTTPS 地址（无凭据或查询）");
        EditText cert = addInput(panel, "workspace_source_cert", "TLS 叶证书 SHA-256");
        TextView result = addText(panel, "");
        result.setContentDescription("workspace_source_result");
        result.setTextIsSelectable(true);
        Button[] actions = new Button[3];
        String[] verbs = {"register", "inspect", "revoke"};
        String[] labels = {"批准登记", "查看", "撤销来源"};
        for (int i = 0; i < verbs.length; i++) {
            final String action = verbs[i];
            Button button = new Button(this);
            actions[i] = button;
            button.setText(labels[i]);
            button.setContentDescription("workspace_source_" + action);
            panel.addView(button);
            button.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    String[] args = {id.getText().toString(), sourcePath.getText().toString(),
                        sourceCommit.getText().toString(), https.getText().toString(), cert.getText().toString()};
                    // Pin the exact directory before displaying confirmation. Even if
                    // the active profile changes later, this request never redirects.
                    final android.os.ParcelFileDescriptor pinned;
                    try {
                        NetworkProfiles.Selection current = activeSelection();
                        if (!sameSelection(current)
                                || !approvedProfile.profile.networkName.equals(current.profile.networkName)
                                || !approvedProfile.profile.deviceName.equals(current.profile.deviceName))
                            throw new IOException("当前网络已变更");
                        // Android public SDK lacks O_DIRECTORY and API 26 lacks
                        // O_CLOEXEC. Native opens the selected app path atomically
                        // with both flags and verifies directory/UID on that FD.
                        int raw = NexusCore.nativeOpenDriveSourceProfile(approvedProfile.dataDir.toString());
                        if (raw < 0) throw new IOException("目录身份不符");
                        pinned = android.os.ParcelFileDescriptor.adoptFd(raw);
                    } catch (Exception error) {
                        result.setText("来源授权未确认");
                        return;
                    }
                    java.util.concurrent.atomic.AtomicBoolean taken = new java.util.concurrent.atomic.AtomicBoolean();
                    Runnable execute = new Runnable() {
                        @Override public void run() {
                            if (!taken.compareAndSet(false, true)) return;
                            for (Button item : actions) item.setEnabled(false);
                            result.setText("处理中");
                            new Thread(new Runnable() {
                                @Override public void run() {
                                    String message;
                                    try (android.os.ParcelFileDescriptor fd = pinned) {
                                        // Tighten the app-owned directory only on an explicitly
                                        // approved registration; inspect/revoke never chmod.
                                        if (action.equals("register"))
                                            android.system.Os.fchmod(fd.getFileDescriptor(), 0700);
                                        JSONObject response = new JSONObject(NexusCore.nativeDriveSource(fd.getFd(), action,
                                            args[0], args[1], args[2], args[3], args[4], !action.equals("inspect")));
                                        if (!response.optBoolean("ok")) throw new IOException("来源授权未确认");
                                        JSONObject record = response.getJSONObject("source");
                                        message = (record.getBoolean("revoked") ? "已撤销" : "已登记")
                                            + " · " + record.getString("id") + " · 修订 " + record.getLong("revision")
                                            + "\n固定配置：" + profileLabel + "\n本机身份：" + record.get("owner")
                                            + "\n" + record.getString("path") + "\n" + record.getString("commit")
                                            + "\n" + record.getString("https") + "\n" + record.getString("manifest")
                                            + "\n" + record.getString("cert_sha256")
                                            + "\n" + record.getLong("size") + " 字节";
                                    } catch (Exception error) { message = "来源授权未确认"; }
                                    final String display = message;
                                    main.post(new Runnable() {
                                        @Override public void run() {
                                            result.setText(display);
                                            for (Button item : actions) item.setEnabled(true);
                                        }
                                    });
                                }
                            }, "workspace-source-owner").start();
                        }
                    };
                    if (action.equals("inspect")) execute.run();
                    else {
                        android.app.AlertDialog confirm = new android.app.AlertDialog.Builder(WorkspaceDownloadActivity.this)
                            .setTitle(action.equals("register") ? "确认固定来源" : "永久撤销来源")
                            .setMessage("固定配置：" + profileLabel + "\n即使当前网络切换，也只处理此配置。\n"
                                + (action.equals("register")
                                ? args[0] + "\n" + args[1] + "\n" + args[2] + "\n" + args[3] + "\n" + args[4]
                                : args[0] + "\n仅撤销指定配置的修订 1，不可重用此 ID。"))
                            .setNegativeButton("取消", null)
                            .setPositiveButton("确认", new android.content.DialogInterface.OnClickListener() {
                                @Override public void onClick(android.content.DialogInterface dialog, int which) {
                                    execute.run();
                                }
                            }).create();
                        confirm.setOnDismissListener(new android.content.DialogInterface.OnDismissListener() {
                            @Override public void onDismiss(android.content.DialogInterface dialog) {
                                if (taken.compareAndSet(false, true)) {
                                    try { pinned.close(); } catch (IOException ignored) { }
                                }
                            }
                        });
                        confirm.show();
                    }
                }
            });
        }
        new android.app.AlertDialog.Builder(this).setTitle("当前网络 HTTPS 来源")
            .setView(scroll).setNegativeButton("关闭", null).show();
    }

    private void render() {
        if (selection == null || start == null) return;
        WorkspaceDownloadJob.Snapshot job = JOBS.snapshot();
        if (rendered && renderedJob == job) return;
        rendered = true;
        renderedJob = job;
        boolean running = job != null && job.result.phase == WorkspaceDownloadJob.Phase.RUNNING;
        boolean own = job != null && job.request.belongsTo(selection.profile.id, selection.dataDir);
        boolean editable = !running && !preparing && pendingConfirmation == null;
        path.setEnabled(editable);
        commit.setEnabled(editable);
        start.setEnabled(editable);
        boolean registered = own && job.request.mode == WorkspaceDownloadJob.Mode.REGISTERED_SOURCE;
        sourceId.setEnabled(editable);
        registeredStart.setEnabled(editable);
        cancelRegistered.setVisibility(running && registered ? View.VISIBLE : View.GONE);
        boolean canResume = own && job.result.phase == WorkspaceDownloadJob.Phase.FAILED;
        resume.setText(registered ? "重新确认并继续上次下载" : "继续上次下载");
        resume.setContentDescription(registered ? "workspace_download_registered_resume" : "workspace_download_resume");
        resume.setEnabled(canResume && editable);
        resume.setVisibility(canResume ? View.VISIBLE : View.GONE);
        progress.setVisibility(running && own ? View.VISIBLE : View.GONE);
        if (!own) {
            state.setText("等待下载");
            jobId.setText("—");
            detail.setText(running ? "其他网络已有下载正在运行，请等待完成。" : "尚未提交本网络的下载任务。");
            return;
        }
        jobId.setText(job.request.jobId);
        String pinned = "路径：" + job.request.path + "\n提交：" + job.request.commit;
        switch (job.result.phase) {
        case RUNNING:
            state.setText("正在下载并校验");
            detail.setText(pinned + "\n完成校验前内容不会发布。");
            break;
        case SUCCEEDED:
            state.setText("下载完成");
            detail.setText(pinned + "\n已校验 " + job.result.files + " 个文件，"
                    + job.result.bytes + " 字节。已写入应用私有存储。" + job.result.payloadSummary());
            break;
        default:
            state.setText(registered && job.result.error.startsWith("上次任务状态待确认") ? "上次任务状态待确认" : "下载失败");
            detail.setText(pinned + "\n" + job.result.error + (registered ? "\n需要重新确认来源和连接；不会自动重试。" : "\n可以继续原任务，或重新提交一个新任务。"));
        }
    }

    private TextView addText(LinearLayout column, String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setPadding(0, dp(8), 0, dp(4));
        column.addView(view);
        return view;
    }

    private EditText addInput(LinearLayout column, String description, String hint) {
        EditText field = new EditText(this);
        field.setSingleLine(true);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        field.setContentDescription(description);
        field.setHint(hint);
        column.addView(field);
        return field;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
