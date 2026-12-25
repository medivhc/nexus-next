# Android 覆盖升级连续性与身份备份（R297–R300）

需求条目见 `FEATURES.md`；本文件记录可判定验收条件、实查证据与各环境测试结论。
仅 App 私有数据与构建/发布脚本相关；不改包名 `link.bewith.nexus`、不改 `allowBackup=false`、不改 VPN/TUN 或线上 wire 协议。

## R297 固定发布签名与版本号自动派生

来源：基线 `tools/build-android.sh` 在 CI 新 runner 上现场生成 debug keystore，导致每个版本签名不同、Android 拒绝覆盖安装；`AndroidManifest.xml` 手写版本号，`release.yml` 不注入签名材料。一次性代价：0.6.12 及之前是临时 debug 签名，装第一个固定签名版前仍必须卸载一次（清空数据且 0.6.12 无备份功能）；之后同签名版本才能覆盖升级。

功能点与验收：

- **F297-1 固定签名与硬失败**
  - Given release 模式缺少 `NEXUS_ANDROID_KEYSTORE_PATH`/`NEXUS_ANDROID_KEY_ALIAS`/`NEXUS_ANDROID_KEYSTORE_PASSWORD`/`NEXUS_ANDROID_KEY_PASSWORD`/`NEXUS_ANDROID_CERT_SHA256`、keystore 不存在、相对路径/符号链接/目录/仓库内/权限过宽、alias 不存在或口令错误；When 运行 `tools/build-android.sh`；Then 在编译前退出非零（缺材料/参数类退出 2），错误不打印秘密，不生成 `debug.keystore`，不写任何 APK 最终产物。
  - 覆盖：`tools/test_android_release.py`（`covers: R297 F297-1 F297-2 F297-3`）与发布 workflow 静态断言。
- **F297-2 版本号派生注入**
  - Given `Cargo.toml` 的 workspace 版本；When 运行 `python3 tools/android_release.py version-info --cargo-toml Cargo.toml`；Then 输出单行 JSON `{"version":"0.6.12","version_code":6012}`；钉住值：0.6.13→6013、0.7.0→7000、0.10.0→10000、0.99.999→99999、1.0.0→1000000、2000.999.999→2000999999；非法输入（`v0.6.12`、`0.6`、`0.6.12-rc.1`、`0.6.12+meta`、`00.6.12`、`0.1000.0`、`2001.0.0`、空串）非零失败并给原因。
  - `AndroidManifest.xml` 不再手写版本；APK `aapt2 dump badging` 与注入值一致。
  - 交付要求：首个固定签名版必须先递增 `Cargo.toml` 版本号（示例 `0.6.13`）再打对应 tag，不得重发/复用 `v0.6.12`；面向终端用户的升级公告模板见 `docs/android-upgrade-announcement.md`（卸载一次、清空数据、0.6.12 无法先备份、之后同签名可覆盖升级），由交付清单与文档引用。
  - 覆盖：`tools/test_android_release.py`。
- **F297-3 debug/release 隔离与输出**
  - Given 未设置 `NEXUS_ANDROID_SIGNING`；When 构建 debug；Then 只产生 `target/android/nexus-debug.apk`，日志声明 `signing=debug`；显式空串/`prod` 退出 2；release 只产生 `nexus-release.apk`；旧 `target/android/ 下的旧 nexus.apk` 不再产生且活动文件不得引用（路径守卫 + self-test 负向用例）。
  - 发布 workflow 的 `build-android` 自身校验 tag 与 Cargo 版本、secrets/变量名与格式、临时 keystore 600/清理、`verify-apk` 指纹与版本、`apksigner verify --print-certs` 日志、只上传 release APK。
  - 覆盖：`tools/test_android_release.py`、`tools/check.py` / `--self-test`。

验证记录：
- 本地单测/静态门见最终交付报告；真实发布密钥生成、GitHub secrets/vars 注入、tag 发布、真机卸载后覆盖升级链：`NOT_RUN`。

## R298 新装默认中继与碰头预置

来源：Android 默认中继是公共 `default`、默认碰头是 `dns.iroh.link`；现网需预置出厂中继/碰头候选但保持普通可编辑配置。设计稿：Stitch MCP 在本环境不可用，受影响 Android M1「我的网络」及新「中继与碰头」页标 **设计待更新**；保留旧 R180 稿 `56599fbf78ba4e75855fa3fb307f8e5c` 作历史，待有设计稿后再登记新屏幕 ID，不宣称已对齐。

功能点与验收：

- **F298-1 首次预置**
  - Given 清空应用数据的新装（无 `nexus_relay`、`nexus_connection`、身份/入网文件）；When 首次启动/读取连接设置；Then 持久化 JSON 严格为默认值（中继 `https://signal.bewith.link`、`relay_public_fallback=true`，碰头两条按序、`rendezvous_public_fallback=false`，`seeded=true`），`effectiveRelays()` 含 `default`、`effectiveRendezvous()` 为两条；`commit()` 成功；用户仍可关闭中继公共后备，已保存的显式 `false` 重读/升级后保持 `false` 不被默认值覆盖（R291 同步）。
  - 覆盖：`ConnectionSettingsTest.java`、`ConnectionStoreTest.java`（`covers: R298 F298-1 F298-2 F298-3`）。
- **F298-2 既有迁移与不重种**
  - Given 旧 `nexus_relay` 的 `selected`/`custom`；When ensureInitialized；Then 有效选择为 URL 时迁移为 `[selected]+旧列表其余` 且 relay fallback=false；有效选择 default 时旧列表 + relay fallback=true；碰头空 + public fallback=true；保留旧 prefs；之后清空不重种。
  - Given 已有 core 文件 / legacy-only `network-profiles.properties` / UUID profile 目录与索引；Then 不注入 signal 默认，保存空候选 + 公共后备 true，已有 `connectivity-v1.bin` 字节不变。
  - 覆盖：`ConnectionStoreTest.java`。
- **F298-3 编辑/清空及核心生效**
  - Given 首次预置；When UI 编辑/删除/清空候选并关闭两个公共后备保存；Then 新 JSON 落盘 `seeded=true`，空态显示「不使用中继（仅能直连）」/「不使用碰头服务（短加入码不可用）」，VPN 运行时发送带 JSON 的 `ACTION_RELAY` 重建，核心收到 `disabled` 而非 signal。
  - 候选校验器拒绝 query/fragment/userinfo/控制字符/非法端口且保留 `/ping`；规范化后重复候选在 `fromJson`/load 为 `reason=field` 损坏、Rust 解析拒绝且 `seeded=false` 拒绝；保存 `commit()` 失败/IOException 不改变原磁盘设置且 UI 回滚。损坏配置不覆写，Java 传 `publicFallbackOnly().toJson()`，Rust 接受并记录 `default`；直接向核心传非法 JSON 拒绝。
  - Rust `start_transport` 按序构造中继池、碰头主/额外候选，自动化 override 仅覆盖对应侧；桌面/CLI 默认不变。
  - 设置页提供「恢复预置候选」入口（`r285_restore_presets`）：只把预置中继/碰头候选填入表单并保留公共后备开关，不自动保存，用户点「保存并应用」才落盘生效。
  - 覆盖：`ConnectionSettingsTest.java`、`ConnectionStoreTest.java`、`crates/nexus-android/src/lib.rs` 测试、`tools/android_upgrade_continuity_e2e.py --connection`（模拟器 e2e `NOT_RUN`）、`RelayChoiceTest`（未改 R180 行为）。

测试命令（本地实际执行见交付报告）；真实手机公网 signal/碰头地址可达性与短码往返：`NOT_RUN`。

## R299 身份与配置口令加密导出/导入

来源：Android 卸载会清空身份/名册/连接/代理配置；R298 `ConnectionSettings`/`ConnectionStore` 为前置依赖。设计稿：Stitch MCP 不可用，Android M7「安全设置 → 身份与配置备份」与导出/导入确认页标 **设计待更新**，不宣称对齐。

功能点与验收：

- **F299-1 导出范围与无明文临时文件**
  - Given 已入网且含根密钥/连接/代理订阅/App 设置的当前 profile 且 VPN 完全停止；When 导出到 SAF；Then 单个 `NEXUSBKP` v1 容器，解密后含 payload schema 全部要求字段与白名单文件；`.backup-work/` 清理后/缓存中无明文 `device_key`/`root_key`/订阅内容/口令，日志无秘密；SAF 中途失败清理私有临时文件且目标仅可能残留 ciphertext 前缀（S17）。
  - 导出前置检查（VPN/核心已停、已初始化、无 pending、无未恢复事务）在打开 SAF 选择器之前完成；页面顶部显示 VPN 状态与「导出/导入前需先停止 VPN」提示并提供一键停止 VPN；任何导出失败路径 best-effort 删除/截断已创建目标，不留 0 字节 `.nxbak`。
  - 覆盖：`crates/nexus-core-proto/src/backup.rs` 测试、`crates/nexus-android/src/backup.rs` 测试、`BackupTransactionTest.java`、`BackupPayloadTest.java`（清理接缝 fake 与前置检查顺序守卫）。
- **F299-2 加密格式/错误**
  - Given 固定 salt/nonce；When `seal_backup`/`open_backup`；Then C1 checksum 为 header 后 32 字节 `SHA-256(ciphertext||tag)` 且 AAD 为 `0..(14+H)`；header 参数严格、重复 key → `corrupt`；错误口令（checksum 合法）→ `bad_password`；翻转 header/checksum/密文/tag/截断 → `corrupt`；outer version 2 → `unsupported_version`；>16 MiB/17 MiB 错 magic 按 S14 → `too_large`；口令 11/12/1024/1025 UTF-8 字节边界及 4 中文字符（12 字节）通过。
  - 覆盖：`crates/nexus-core-proto/src/backup.rs`、`crates/nexus-android/src/backup.rs`、`BackupPayloadTest.java`。
- **F299-3 导入语义与确认**
  - Given 未入网目标导入已入网备份；Then `overwriteConfirmationsRequired=1`，0 次确认 `confirm_required` 且无变化，1 次成功恢复 device_key/roster/根/入网/连接/代理/App 设置，节点号与原备份一致；已入网目标显示覆盖警告并要求两次确认，一次/取消不修改，两次成功且其他 profile 不变（S16）。inspect 后切换 profile 返回 `target_changed`，源文件变化返回 `backup_changed`（C12/S12）。
  - 覆盖：`BackupTransactionTest.java`、`BackupPayloadTest.java`、`tools/android_upgrade_continuity_e2e.py --backup`（模拟器/真机 `NOT_RUN`）。
- **F299-4 原子提交/恢复**
  - Given `BackupTransaction` 注入 staging/files/labels/prefs/proxy_cleanup/commit 各步失败；Then 完整回滚旧文件/prefs/labels，legacy 无索引时删除新建 `network-profiles.properties`，已有索引恢复原始字节/active（C13）；journal=`applying` 模拟被杀后下次 `recoverIfNeeded` 回滚旧状态并可继续，`committed` 清理并保留新状态；损坏 journal/版本/字段/targets/缺 backup 文件 fail-closed `blocked/corrupt_journal` 且保留证据；回滚失败 `blocked/rollback_failed`；`.backup-work` 残留恢复后清空（C2）。
  - 覆盖：`BackupTransactionTest.java`。
- **F299-5 保密边界与文档**
  - `BackupActivity` 顶部固定警告文案与排除项；导出成功提示口令遗失无法恢复/离线保存/建议验证恢复；导入成功与文档提醒旧设备停用/清除数据，避免同身份双机；`docs/android.md`/`docs/manual.md` 说明备份等同身份私钥、排除项、前置检查与一次性停 VPN、失败清理目标与口令丢失后果；JNI 签名只收 `byte[]`、不含 `GetStringUTFChars` 读密码；口令解码严格 UTF-8 拒绝未配对代理项、NUL 字节不截断。真实手机 SAF 导出/卸载重装恢复/覆盖确认/代理启动全部 `NOT_RUN`。
  - 覆盖：`crates/nexus-android/src/backup.rs`、`BackupPayloadTest.java`、`docs/feature-points/android-upgrade-continuity.md`。
