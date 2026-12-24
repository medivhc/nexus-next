# Android 覆盖升级连续性与身份备份（R284–R287）

需求条目见 `FEATURES.md`；本文件记录可判定验收条件、实查证据与各环境测试结论。
仅 App 私有数据与构建/发布脚本相关；不改包名 `link.bewith.nexus`、不改 `allowBackup=false`、不改 VPN/TUN 或线上 wire 协议。

## R284 固定发布签名与版本号自动派生

来源：基线 `tools/build-android.sh` 在 CI 新 runner 上现场生成 debug keystore，导致每个版本签名不同、Android 拒绝覆盖安装；`AndroidManifest.xml` 手写版本号，`release.yml` 不注入签名材料。一次性代价：0.6.12 及之前是临时 debug 签名，装第一个固定签名版前仍必须卸载一次（清空数据且 0.6.12 无备份功能）；之后同签名版本才能覆盖升级。

功能点与验收：

- **F284-1 固定签名与硬失败**
  - Given release 模式缺少 `NEXUS_ANDROID_KEYSTORE_PATH`/`NEXUS_ANDROID_KEY_ALIAS`/`NEXUS_ANDROID_KEYSTORE_PASSWORD`/`NEXUS_ANDROID_KEY_PASSWORD`/`NEXUS_ANDROID_CERT_SHA256`、keystore 不存在、相对路径/符号链接/目录/仓库内/权限过宽、alias 不存在或口令错误；When 运行 `tools/build-android.sh`；Then 在编译前退出非零（缺材料/参数类退出 2），错误不打印秘密，不生成 `debug.keystore`，不写任何 APK 最终产物。
  - 覆盖：`tools/test_android_release.py`（`covers: R284 F284-1 F284-2 F284-3`）与发布 workflow 静态断言。
- **F284-2 版本号派生注入**
  - Given `Cargo.toml` 的 workspace 版本；When 运行 `python3 tools/android_release.py version-info --cargo-toml Cargo.toml`；Then 输出单行 JSON `{"version":"0.6.12","version_code":6012}`；钉住值：0.6.13→6013、0.7.0→7000、0.10.0→10000、0.99.999→99999、1.0.0→1000000、2000.999.999→2000999999；非法输入（`v0.6.12`、`0.6`、`0.6.12-rc.1`、`0.6.12+meta`、`00.6.12`、`0.1000.0`、`2001.0.0`、空串）非零失败并给原因。
  - `AndroidManifest.xml` 不再手写版本；APK `aapt2 dump badging` 与注入值一致。
  - 覆盖：`tools/test_android_release.py`。
- **F284-3 debug/release 隔离与输出**
  - Given 未设置 `NEXUS_ANDROID_SIGNING`；When 构建 debug；Then 只产生 `target/android/nexus-debug.apk`，日志声明 `signing=debug`；显式空串/`prod` 退出 2；release 只产生 `nexus-release.apk`；旧 `target/android/ 下的旧 nexus.apk` 不再产生且活动文件不得引用（路径守卫 + self-test 负向用例）。
  - 发布 workflow 的 `build-android` 自身校验 tag 与 Cargo 版本、secrets/变量名与格式、临时 keystore 600/清理、`verify-apk` 指纹与版本、`apksigner verify --print-certs` 日志、只上传 release APK。
  - 覆盖：`tools/test_android_release.py`、`tools/check.py` / `--self-test`。

验证记录：
- 本地单测/静态门见最终交付报告；真实发布密钥生成、GitHub secrets/vars 注入、tag 发布、真机卸载后覆盖升级链：`NOT_RUN`。
