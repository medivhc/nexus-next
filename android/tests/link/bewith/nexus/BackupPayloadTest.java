package link.bewith.nexus;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

// covers: R286 F286-1 F286-2 F286-5
public final class BackupPayloadTest {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        miniJsonStrictAndRoundTrip();
        bindingAndConfirmationRules();
        backupWarningAndMessages();
        passwordPolicyPure();
        System.out.println("BackupPayloadTest OK");
    }

    private static void miniJsonStrictAndRoundTrip() {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("a", 1L);
        root.put("b", Arrays.asList("x", true, null));
        root.put("c", "quote\"\n控制");
        String text = MiniJson.stringify(root);
        Map<String, Object> parsed = MiniJson.parseObject(text);
        check(((Long) parsed.get("a")) == 1L, "整数往返");
        check(MiniJson.stringify(parsed).equals(text), "JSON 往返一致");
        for (String bad : new String[] {"{\"a\":1,\"a\":2}", "{} tail", "[1]", "", "{\"a\":01}"}) {
            boolean threw = false;
            try { MiniJson.parseObject(bad); } catch (MiniJson.ParseException e) { threw = true; }
            check(threw, "严格 JSON 拒绝：" + bad);
        }
    }

    private static void bindingAndConfirmationRules() throws Exception {
        // C12：inspect 后切换 active profile -> target_matches=false
        check(BackupRules.targetMatches("legacy", "/a/files", "legacy", "/a/files"), "同目标匹配");
        check(!BackupRules.targetMatches("legacy", "/a/files", "legacy", "/a/files/other"), "canonical path 变化拒绝");
        check(!BackupRules.targetMatches("id1", "/a", "id2", "/a"), "profile id 变化拒绝");
        // S16：未入网 1 次、已入网 2 次；不足抛 confirm_required
        check(BackupRules.overwriteConfirmationsRequired(false) == 1, "未入网一次");
        check(BackupRules.overwriteConfirmationsRequired(true) == 2, "已入网两次");
        try {
            BackupRules.requireConfirmations(false, 0);
            throw new AssertionError("未入网 0 次应拒绝");
        } catch (BackupException e) {
            check("confirm_required".equals(e.code) && e.message.equals("导入备份需要确认一次。"), "未入网确认文案");
        }
        BackupRules.requireConfirmations(false, 1);
        try {
            BackupRules.requireConfirmations(true, 1);
            throw new AssertionError("已入网 1 次应拒绝");
        } catch (BackupException e) {
            check("confirm_required".equals(e.code) && e.message.equals("覆盖当前已入网身份需要两次确认。"), "已入网确认文案");
        }
        BackupRules.requireConfirmations(true, 2);
        // S12：源文件变化 -> backup_changed 固定文案
        try {
            BackupRules.requireSameSource("aa", "bb");
            throw new AssertionError("源文件变化应拒绝");
        } catch (BackupException e) {
            check("backup_changed".equals(e.code) && e.message.equals("备份文件已变化，请重新检查。"), "backup_changed 文案");
        }
        BackupRules.requireSameSource("aa", "aa");
    }

    private static void backupWarningAndMessages() throws Exception {
        // BackupManager 是 Android 类，JDK 测试从源码读取固定文案做逐字断言。
        String src = new String(Files.readAllBytes(java.nio.file.Paths.get("android/src/link/bewith/nexus/BackupManager.java")), StandardCharsets.UTF_8)
            + new String(Files.readAllBytes(java.nio.file.Paths.get("android/src/link/bewith/nexus/BackupTransaction.java")), StandardCharsets.UTF_8);
        for (String needle : new String[] {
            "备份文件可恢复本机设备身份、网络根材料、代理订阅等秘密，等同于身份私钥；只应保存在可信离线位置，不要发给不可信的人。",
            "不包含 Vault、工作区、诊断日志、Android Keystore 签名审批硬件密钥和推送登记；VPN_ENABLED 不会恢复，导入后不会自动启动 VPN。",
            "当前还没有设备身份；请先启动一次 Nexus 再导出。",
            "请先断开 VPN，等它完全停止后再备份或恢复。",
            "有进行中的入网申请，请先完成或放弃后再备份或恢复。",
            "备份文件超过大小上限（16 MiB）。",
            "备份口令需要 12 到 1024 个 UTF-8 字节。",
            "备份口令错误，或文件已被篡改。",
            "备份文件损坏或不完整。",
            "当前网络已切换，请重新检查备份后再导入。",
            "备份文件已变化，请重新检查。",
            "覆盖当前已入网身份需要两次确认。",
            "导入备份需要确认一次。",
            "导入恢复记录损坏，VPN 已保持停止；请保留应用数据并重新导入合法备份。",
            "恢复失败且未能完整还原，VPN 已保持停止；请重启应用后重试，或重新导入合法备份。"
        }) check(src.contains(needle), "固定文案缺失：" + needle);
    }

    private static void passwordPolicyPure() {
        // 口令策略与字节边界在 BackupManager.encodePassword 与 Rust backup 层；此处钉住固定文案。
        String src = new String(readSource(), StandardCharsets.UTF_8);
        check(src.contains("备份口令需要 12 到 1024 个 UTF-8 字节。"), "password_policy 文案");
        check(src.contains("CodingErrorAction.REPORT"), "严格 UTF-8 编码拒绝未配对代理项");
    }

    private static byte[] readSource() {
        try {
            return Files.readAllBytes(java.nio.file.Paths.get("android/src/link/bewith/nexus/BackupManager.java"));
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }
}