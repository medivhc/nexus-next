//! `nexus join` 的文字输出（R62、R63、R199）。
//!
//! 在交互式终端里，加入码下面再打印一个二维码（R199）：内容与 Android 加入页的二维码相同，
//! 是长加入码的大写形式（R80）。手机或其他设备扫出的文字可以直接粘进管理界面「用加入码批准」（R198）
//! 或交给 `nexus device approve`。
//!
//! 二维码用上半格、下半格字符画，每个字符占两行模块；用终端颜色固定成白底黑块，
//! 深色或浅色终端背景下都能扫。输出不是终端（重定向到文件、管道）或设置了 `NO_COLOR` 时不打印二维码，
//! 免得颜色控制字符混进文本。

use crate::app::{qr, qr_text};

/// 二维码四周的白边（模块数）。
const QUIET_ZONE: usize = 2;
/// 白底黑字；结尾恢复终端的默认颜色。
const PAINT: &str = "\x1b[30;107m";
const RESET: &str = "\x1b[0m";

/// 终端里可以直接扫的二维码。每行以颜色设置开头、以恢复默认颜色结尾。
pub fn terminal_qr(text: &str) -> Result<String, String> {
    let code = qr(text)?;
    let side = code.size + 2 * QUIET_ZONE;
    let dark = |x: usize, y: usize| {
        x >= QUIET_ZONE && y >= QUIET_ZONE && code.dark(x - QUIET_ZONE, y - QUIET_ZONE)
    };
    let mut out = String::new();
    for y in (0..side).step_by(2) {
        out.push_str(PAINT);
        for x in 0..side {
            out.push(match (dark(x, y), y + 1 < side && dark(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push_str(RESET);
        out.push('\n');
    }
    Ok(out)
}

/// `nexus join`（`via_gateway` 时为 `nexus join --via`）的文字输出。`show_qr` 为真时在末尾附二维码。
pub fn join_code_text(
    code: &str,
    short_code: Option<&str>,
    short_code_error: Option<&str>,
    via_gateway: bool,
    show_qr: bool,
) -> String {
    let lead = if via_gateway { "加入请求已交给网关。加入码（10 分钟内有效）：" } else { "加入码（10 分钟内有效）：" };
    let mut out = match short_code {
        Some(short) => format!(
            "{lead}\n\n    {short}\n\n在管理设备上运行：nexus device approve {short}\n\
             或在管理界面「入网审批」里粘贴加入码批准。\n\n\
             管理设备连不上碰头服务时，改用长加入码：\n{code}\n"
        ),
        None => format!(
            "{lead}\n\n{code}\n\n在管理设备上运行：nexus device approve <加入码>\n\
             或在管理界面「入网审批」里粘贴加入码批准。\n\n\
             只能用长加入码：{}\n",
            short_code_error.unwrap_or_default()
        ),
    };
    if show_qr {
        match terminal_qr(&qr_text(code)) {
            Ok(picture) => {
                out.push_str("\n也可以扫这个二维码，扫出的文字就是长加入码：\n\n");
                out.push_str(&picture);
            }
            Err(e) => out.push_str(&format!("\n（二维码没能生成：{e}）\n")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_code() -> String {
        nexus_wire::JoinCode {
            node_id: nexus_core_proto::NodeId([7; 32]),
            nonce: [9; 16],
            name: "home-pc".into(),
            addr: "0a0b0c0d".repeat(8),
        }
        .encode()
    }

    /// 把终端里的字符画读回模块矩阵（去掉颜色控制字符）。
    fn read_back(picture: &str) -> Vec<Vec<bool>> {
        let mut rows = Vec::new();
        for line in picture.lines() {
            let body = line.strip_prefix(PAINT).and_then(|l| l.strip_suffix(RESET)).expect("每行都设颜色、恢复颜色");
            let (mut top, mut bottom) = (Vec::new(), Vec::new());
            for c in body.chars() {
                let (t, b) = match c {
                    '█' => (true, true),
                    '▀' => (true, false),
                    '▄' => (false, true),
                    ' ' => (false, false),
                    other => panic!("意外的字符 {other:?}"),
                };
                top.push(t);
                bottom.push(b);
            }
            rows.push(top);
            rows.push(bottom);
        }
        rows
    }

    #[test]
    fn terminal_qr_draws_exactly_the_same_modules_with_a_white_border() {
        // covers: R199
        let text = qr_text(&sample_code());
        let code = qr(&text).unwrap();
        let rows = read_back(&terminal_qr(&text).unwrap());
        let side = code.size + 2 * QUIET_ZONE;
        assert!(rows.len() >= side && rows.len() <= side + 1, "{} 行，边长 {side}", rows.len());
        for (y, row) in rows.iter().enumerate() {
            assert_eq!(row.len(), side);
            for (x, &dark) in row.iter().enumerate() {
                let inside = (QUIET_ZONE..QUIET_ZONE + code.size).contains(&x) && (QUIET_ZONE..QUIET_ZONE + code.size).contains(&y);
                let want = inside && code.dark(x - QUIET_ZONE, y - QUIET_ZONE);
                assert_eq!(dark, want, "({x}, {y})");
            }
        }
        // 一般的长加入码在 80 列的终端里放得下。
        assert!(side <= 80, "宽 {side}");

        // 独立的识读库从这幅字符画（按画出来的样子放大成像素）读出的文字就是长加入码的大写形式。
        let scale = 4;
        let (w, h) = (side * scale, rows.len() * scale);
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| {
            if rows[y / scale][x / scale] { 0 } else { 255 }
        });
        let grids = img.detect_grids();
        assert_eq!(grids.len(), 1, "应当识别出一个二维码");
        assert_eq!(grids[0].decode().expect("二维码无法解码").1, text);
    }

    #[test]
    fn join_text_shows_the_qr_only_when_asked() {
        // covers: R199, R198
        let code = sample_code();
        let plain = join_code_text(&code, Some("7KQ4M-9XZ21"), None, false, false);
        assert!(plain.contains("nexus device approve 7KQ4M-9XZ21"), "{plain}");
        assert!(plain.contains("管理界面「入网审批」里粘贴加入码批准"), "{plain}");
        assert!(plain.contains(&code));
        assert!(!plain.contains('\x1b') && !plain.contains('▀') && !plain.contains("二维码"), "{plain}");

        let with_qr = join_code_text(&code, Some("7KQ4M-9XZ21"), None, false, true);
        assert!(with_qr.starts_with(&plain), "二维码只附在原文字之后");
        let picture = with_qr.split_once("就是长加入码：\n\n").expect("有二维码说明").1;
        assert_eq!(picture, terminal_qr(&qr_text(&code)).unwrap());

        let gateway = join_code_text(&code, None, Some("没有碰头服务"), true, false);
        assert!(gateway.starts_with("加入请求已交给网关。"), "{gateway}");
        assert!(gateway.contains("只能用长加入码：没有碰头服务"), "{gateway}");
    }
}
