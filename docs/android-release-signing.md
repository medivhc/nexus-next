# Android 发布签名与版本号交付清单（R297）

本清单供发布维护者执行；仓库、Issue、PR、日志和聊天里都不保存真实 keystore、口令或 base64。
`tools/build-android.sh` 在本地默认是 **debug 签名**，只产出 `target/android/nexus-debug.apk`；
只有显式 `NEXUS_ANDROID_SIGNING=release` 且材料齐全时才产出 `target/android/nexus-release.apk`。
发布 workflow 缺少任何 secret/变量都会在构建前失败，这是设计行为，不是 CI 故障。

> **一次性卸载明示（不可绕过的事实）**
>
> 现有 0.6.12 及之前版本使用随 CI runner 销毁的临时 debug 签名。安装第一个固定 release 签名的版本前，
> 用户**必须先卸载旧版**（Android 会因签名不同拒绝覆盖安装），这会清空旧版身份、名册、连接与代理配置。
> 0.6.12 本身没有备份功能，无法在卸载前导出备份。只有装上了第一个固定签名版本之后，后续由同一发布密钥
> 签名的版本才能覆盖安装；R299 的身份与配置加密备份也只能从包含 R299 的版本开始创建。
> **不得宣称“换成固定签名后可直接覆盖升级”。**
>
> **首个固定签名版版本号（强制）**：发布前必须先把 `Cargo.toml` 的 `[workspace.package] version` 递增为新的版本号
> （例如从当前基线 `0.6.12` 递增到 `0.6.13`），再推送与该版本一致的 tag（如 `v0.6.13`）。
> **不得重发、复用或重打 `v0.6.12` / tag `v0.6.12`**：同名同版本号会让用户无法分辨自己装的是旧 debug 版还是
> 首个固定签名版，且已存在的 tag 会冲突。本仓库当前 `Cargo.toml` 仍保持 `0.6.12`，版本号只在发布时递增，
> 本清单不代改 `Cargo.toml`。
>
> **面向终端用户的公告**：发布前必须按 [Android 首个固定签名版本升级公告模板](android-upgrade-announcement.md)
> 填写实际版本号，并同步到下载页/群公告等用户渠道；公告必须明确写出“必须卸载旧版一次、卸载会清空数据、
> 0.6.12 无法先备份、之后同签名版本可覆盖升级”。

## 1. 在离线可信机器生成发布 keystore

口令由 `keytool` 交互输入（不要写进命令、shell 历史、脚本或仓库），使用密码管理器生成的强随机值；
PKCS12 的 key 口令与 store 口令相同。不要使用 `123456`、仓库路径或测试口令。

```sh
keytool -genkeypair -v -storetype PKCS12 \
  -keystore nexus-release.p12 -alias nexus-release \
  -keyalg RSA -keysize 4096 -validity 10000 \
  -dname "CN=Nexus Android Release, O=Nexus"
```

把 `nexus-release.p12` 保存在受控离线位置；绝不把 `.p12`/`.jks` 或口令提交到 git、Issue、PR、聊天或 CI 日志。

## 2. 查看并登记公开指纹

```sh
keytool -list -v -keystore nexus-release.p12 -alias nexus-release
```

复制 `SHA256:` 后的 64 位十六进制（去掉冒号），在 GitHub 仓库
**Settings → Secrets and variables → Actions → Variables** 新建 **`ANDROID_CERT_SHA256`**。
它是公开值（不是 secret），但修改需要仓库管理员权限；发布/变更记录必须写明其值用于审计。
初始未设置时 `build-android` job 会硬失败并提示设置，不会跳过验证。

## 3. 配置 GitHub Actions secrets

生成单行无换行的 base64：

```sh
base64 -w0 nexus-release.p12        # macOS: base64 -i nexus-release.p12 | tr -d '\n'
```

在 **Settings → Secrets and variables → Actions → Secrets** 新建：

| 名称 | 值 |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | 上面的单行 base64 |
| `ANDROID_KEYSTORE_PASSWORD` | store 口令 |
| `ANDROID_KEY_ALIAS` | `nexus-release` |
| `ANDROID_KEY_PASSWORD` | key 口令 |

不要在仓库中保存这些值。若怀疑泄露，按第 6 节处置。

## 4. 离线备份

至少制作 **两份独立离线加密备份**（不同物理介质/离线保险箱），每份包含 `.p12`。口令保存在独立的
密码管理器/纸质保险柜，不与 keystore 同处。定期在另一台离线机器演练恢复：

```sh
keytool -list -alias nexus-release -keystore <离线副本路径>
```

确认能恢复后锁存。该备份是后续升级唯一信任根；丢失或泄露的后果见第 6 节。

## 5. 发布与验证

1. **先递增版本号，再推送 tag**：首个固定签名版必须先把 `Cargo.toml` 的 `[workspace.package] version` 从 `0.6.12`
   递增为新版本（例如 `0.6.13`），然后推送与递增后版本一致的 tag（例如 `v0.6.13` ↔ `0.6.13`）；**不得重发、复用
   或重打 `v0.6.12` / tag `v0.6.12`**。后续每次发布同样先递增版本再打对应 tag；远程 secrets/vars 必须已设置。
   `release.yml` 的 `build-android` job 自身会校验 tag 与 Cargo 版本，不一致时不构建、不产出 APK。
   发布前还要把 [升级公告模板](android-upgrade-announcement.md) 填入实际版本号并同步到面向用户的渠道。
2. 发布 workflow 在构建前校验 secrets/变量存在与 `ANDROID_CERT_SHA256` 格式；把 `ANDROID_KEYSTORE_BASE64`
   解码到 `$RUNNER_TEMP` 的 `0600` 文件并用 `keytool -list -alias` 验证，再以
   `NEXUS_ANDROID_SIGNING=release tools/build-android.sh arm64-v8a x86_64` 构建。
3. 打包前运行 `tools/android_release.py verify-apk` 并额外保留 `apksigner verify --print-certs` 日志：
   校验 v2/v3 签名、唯一签名者、证书 DER SHA-256 等于 `ANDROID_CERT_SHA256`、包名/版本名/版本号、
   label `Nexus`、minSdk 26 / targetSdk 34、非 debuggable、ABI 本地库。失败即 job 失败，不复制到 `dist`、不发布。
4. 发布后下载 APK，在本地核对：

```sh
apksigner verify --print-certs nexus-<版本>-android.apk
aapt2 dump badging nexus-<版本>-android.apk
```

对照 `ANDROID_CERT_SHA256`、versionCode/versionName 与 ABI。
5. 版本号唯一来源是 `Cargo.toml` 的 `workspace.package.version`；`AndroidManifest.xml` 不再手写版本。
   `versionCode = major*1_000_000 + minor*1_000 + patch`（当前基线 0.6.12 → 6012；首个固定签名版示例 0.6.13 → 6013）；非法版本（前导零、预发布/构建后缀、
   超界等）使本地/发布构建在编译前失败。
6. 临时解码的 keystore 无论成功失败都由 `if: always()` 清理步骤删除，不缓存、不上传。

## 6. 丢失/泄露处置

- **丢失 keystore 或口令**：无法再为 `link.bewith.nexus` 发布可覆盖升级的同签名版本；只能让所有用户
  卸载旧版安装新签名版本（身份/配置全部丢失，除非用户已用 R299 导出备份并能在重装后恢复），
  或长期更换包名/分发渠道。没有恢复后门或找回承诺。
- **泄露 keystore/口令**：视为发布签名完全失陷，攻击者可伪造可安装更新。立即从 GitHub 删除/轮换
  secrets/vars、停止发布，通知用户并评估迁移包名/卸载重装；同一包名无法靠“换新 key”自动修复。

## 7. 本地构建区分

- 调试：不设置 `NEXUS_ANDROID_SIGNING`（或显式设为 `debug`），读取/生成 `target/android/debug.keystore`
  （alias `debug`，仅开发用口令），只产出 `target/android/nexus-debug.apk`；标准错误明确打印 debug 警告，
  且忽略任何发布签名环境变量。显式空串或其它值是错误（退出 2），空串不当作 debug。
- 发布：`NEXUS_ANDROID_SIGNING=release`，必须提供 `NEXUS_ANDROID_KEYSTORE_PATH`（绝对路径、仓库外、普通文件、
  非符号链接、组/其他无权限如 `0600`）、`NEXUS_ANDROID_KEY_ALIAS`、`NEXUS_ANDROID_KEYSTORE_PASSWORD`、
  `NEXUS_ANDROID_KEY_PASSWORD`、`NEXUS_ANDROID_CERT_SHA256`（64 hex，可带冒号）；缺项/非法在编译前退出 2，
  绝不生成密钥、绝不回退 debug，只产出 `target/android/nexus-release.apk`。
- 旧的 `target/android/ 下的旧 nexus.apk` 混合路径已废弃，脚本开始时删除遗留文件并断言不再产生；
  现有测试/脚本默认使用 `target/android/nexus-debug.apk`。本地 debug 包禁止用于覆盖发布版。
