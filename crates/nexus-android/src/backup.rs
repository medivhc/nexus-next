//! R286 Android JNI 备份文件读写：口令/payload 用 byte[]，不落明文临时文件。
use jni::objects::{JByteArray, JClass, JString, JThrowable, JValue};
use jni::sys::jbyteArray;
use jni::JNIEnv;
use nexus_core_proto::backup::{
    open_backup, seal_backup, validate_payload, BackupError, MAX_ENVELOPE_BYTES, NONCE_BYTES, SALT_BYTES,
};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;

use crate::string;

#[derive(Debug, PartialEq, Eq)]
pub enum NativeError {
    Backup(BackupError),
    Io(String),
}

impl NativeError {
    pub fn code(&self) -> &'static str {
        match self {
            NativeError::Backup(e) => e.code(),
            NativeError::Io(_) => "io",
        }
    }

    pub fn message(&self) -> String {
        match self {
            NativeError::Backup(e) => e.message().to_string(),
            NativeError::Io(reason) => format!("读取或写入备份失败：{reason}"),
        }
    }
}

fn map_backup(e: BackupError) -> NativeError {
    NativeError::Backup(e)
}

/// 在 JNI 层生成随机 salt/nonce 并加密写新文件（create_new + 0600）；失败删除部分文件。
pub fn seal_to_file(output: &Path, password: &[u8], payload_json: &[u8]) -> Result<(), NativeError> {
    // 与导入同一 validate_payload：不合 schema 的本地状态不得导出“成功但无法导入”的备份。
    validate_payload(payload_json).map_err(map_backup)?;
    let mut salt = [0u8; SALT_BYTES];
    let mut nonce = [0u8; NONCE_BYTES];
    getrandom::fill(&mut salt).map_err(|e| NativeError::Io(format!("随机源不可用：{e}")))?;
    getrandom::fill(&mut nonce).map_err(|e| NativeError::Io(format!("随机源不可用：{e}")))?;
    let envelope = seal_backup(password, payload_json, salt, nonce).map_err(map_backup)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = match options.open(output) {
        Ok(file) => file,
        Err(e) => return Err(NativeError::Io(format!("创建输出文件失败：{}", e.kind()))),
    };
    let write_result = file.write_all(&envelope).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(output);
        return Err(NativeError::Io(format!("写入输出文件失败：{}", e.kind())));
    }
    Ok(())
}

/// 读入最多 MAX_ENVELOPE_BYTES+1 字节，解密并校验 payload，内存返回明文 JSON；
/// 不写任何临时/明文文件。失败不返回明文。
pub fn open_from_file(input: &Path, password: &[u8]) -> Result<Vec<u8>, NativeError> {
    let mut file = std::fs::File::open(input).map_err(|e| NativeError::Io(format!("打开备份文件失败：{}", e.kind())))?;
    let mut envelope = Vec::new();
    let limit = MAX_ENVELOPE_BYTES as u64 + 1;
    std::io::Read::take(&mut file, limit)
        .read_to_end(&mut envelope)
        .map_err(|e| NativeError::Io(format!("读取备份文件失败：{}", e.kind())))?;
    if envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(map_backup(BackupError::TooLarge));
    }
    let plain = open_backup(password, &envelope).map_err(map_backup)?;
    validate_payload(&plain).map_err(map_backup)?;
    Ok(plain)
}

fn throw_backup(env: &mut JNIEnv, error: NativeError) {
    let code = error.code();
    let message = error.message();
    let (Ok(code_str), Ok(message_str)) = (env.new_string(code), env.new_string(message)) else {
        let _ = env.throw_new("java/lang/IllegalStateException", "备份失败");
        return;
    };
    let Ok(class) = env.find_class("link/bewith/nexus/BackupException") else {
        let _ = env.throw_new("java/lang/IllegalStateException", "备份失败");
        return;
    };
    let Ok(obj) = env.new_object(
        class,
        "(Ljava/lang/String;Ljava/lang/String;)V",
        &[JValue::Object(&code_str), JValue::Object(&message_str)],
    ) else {
        let _ = env.throw_new("java/lang/IllegalStateException", "备份失败");
        return;
    };
    let throwable = JThrowable::from(obj);
    let _ = env.throw(throwable);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeBackupSeal(
    mut env: JNIEnv,
    _class: JClass,
    output_path: JString,
    password: JByteArray,
    payload_json: JByteArray,
) {
    let path = string(&mut env, &output_path);
    let mut password = match env.convert_byte_array(&password) {
        Ok(v) => v,
        Err(_) => {
            throw_backup(&mut env, NativeError::Io("读取口令参数失败".into()));
            return;
        }
    };
    let mut payload = match env.convert_byte_array(&payload_json) {
        Ok(v) => v,
        Err(_) => {
            password.fill(0);
            throw_backup(&mut env, NativeError::Io("读取内容参数失败".into()));
            return;
        }
    };
    let result = seal_to_file(Path::new(&path), &password, &payload);
    password.fill(0);
    payload.fill(0);
    if let Err(e) = result {
        throw_backup(&mut env, e);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeBackupOpen(
    mut env: JNIEnv,
    _class: JClass,
    input_path: JString,
    password: JByteArray,
) -> jbyteArray {
    let path = string(&mut env, &input_path);
    let mut password = match env.convert_byte_array(&password) {
        Ok(v) => v,
        Err(_) => {
            throw_backup(&mut env, NativeError::Io("读取口令参数失败".into()));
            return std::ptr::null_mut();
        }
    };
    let result = open_from_file(Path::new(&path), &password);
    password.fill(0);
    match result {
        Ok(mut plain) => match env.byte_array_from_slice(&plain) {
            Ok(array) => {
                plain.fill(0);
                array.into_raw()
            }
            Err(_) => {
                plain.fill(0);
                throw_backup(&mut env, NativeError::Io("返回解密内容失败".into()));
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            throw_backup(&mut env, e);
            std::ptr::null_mut()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core_proto::connection_settings::ConnectionSettings;
    use std::os::unix::fs::PermissionsExt;

    fn temp_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("nexus-android-backup-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("backup.nxbak")
    }

    fn payload_json() -> Vec<u8> {
        let device = [7u8; 32];
        let b64 = |b: &[u8]| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(b)
        };
        let settings = ConnectionSettings::default();
        serde_json::to_vec(&serde_json::json!({
            "format": "nexus-backup-payload", "version": 1, "created_at_ms": 1,
            "source": {"platform": "android", "app_version": "0.6.12", "profile_id": "legacy"},
            "identity": {"network_name": "", "device_name": "", "files": {"device_key.bin": b64(&device)}},
            "connection": {"files": {}, "settings": settings},
            "proxy_engine": {"files": {}},
            "app_settings": {"vpn_prefs": {}, "power_mode": "balanced", "bypass_packages": [], "policy_notice_enabled": true}
        }))
        .unwrap()
    }

    // covers: R286 F286-1 F286-2 F286-4
    #[test]
    fn native_seal_open_roundtrip_bytes_and_file_rules() {
        let path = temp_path("roundtrip");
        let payload = payload_json();
        let password = "口令😀\0abc".as_bytes(); // multi-byte, emoji 4 bytes, NUL byte, >12 bytes
        assert!(password.len() >= 12);
        seal_to_file(&path, password, &payload).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        // create_new: 再写同一路径失败且不覆盖已有文件
        let before = std::fs::read(&path).unwrap();
        assert!(matches!(seal_to_file(&path, password, &payload), Err(NativeError::Io(_))));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // 正确口令还原同一 payload；含 NUL/emoji 不截断
        let opened = open_from_file(&path, password).unwrap();
        assert_eq!(opened, payload);
        // 错误口令 -> bad_password，不返回明文
        assert_eq!(open_from_file(&path, b"wrong password 1234").unwrap_err().code(), "bad_password");
        // 损坏/截断 -> corrupt
        let mut corrupt = before.clone();
        corrupt[0] ^= 1;
        std::fs::write(&path, &corrupt).unwrap();
        assert_eq!(open_from_file(&path, password).unwrap_err().code(), "corrupt");
        // 超限 -> too_large（17 MiB）
        let big = vec![0u8; MAX_ENVELOPE_BYTES + 1];
        std::fs::write(&path, &big).unwrap();
        assert_eq!(open_from_file(&path, password).unwrap_err().code(), "too_large");
        // 口令策略 -> password_policy
        let path2 = temp_path("policy");
        let err = seal_to_file(&path2, b"short", &payload).unwrap_err();
        assert_eq!(err.code(), "password_policy");
        assert!(!path2.exists());
        // 输出目录不存在失败不留下文件
        let missing = std::path::Path::new("/tmp/nexus-no-such-dir-xyz/out.nxbak");
        assert_eq!(seal_to_file(missing, password, &payload).unwrap_err().code(), "io");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        let _ = std::fs::remove_dir_all(path2.parent().unwrap());
    }

    #[test]
    fn native_seal_rejects_invalid_payload_before_output() {
        let path = temp_path("invalid-payload");
        let mut bad: serde_json::Value = serde_json::from_slice(&payload_json()).unwrap();
        bad["connection"]["settings"]["seeded"] = serde_json::json!(false);
        let bytes = serde_json::to_vec(&bad).unwrap();
        let err = seal_to_file(&path, b"correct password", &bytes).unwrap_err();
        assert_eq!(err.code(), "invalid_payload");
        assert!(!path.exists(), "非法 payload 不得创建输出文件");
        // 未知字段 / 重复候选同样在 seal 前拒绝
        let mut dup: serde_json::Value = serde_json::from_slice(&payload_json()).unwrap();
        dup["connection"]["settings"]["relay_candidates"] =
            serde_json::json!(["https://a.example", "https://a.example"]);
        let dup_bytes = serde_json::to_vec(&dup).unwrap();
        let err = seal_to_file(&path, b"correct password", &dup_bytes).unwrap_err();
        assert_eq!(err.code(), "invalid_payload");
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn native_password_policy_utf8_bytes() {
        let payload = payload_json();
        // 4 个中文字符 = 12 UTF-8 字节合法
        let path = temp_path("cn");
        seal_to_file(&path, "中文口令".as_bytes(), &payload).unwrap();
        assert!(open_from_file(&path, "中文口令".as_bytes()).is_ok());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
