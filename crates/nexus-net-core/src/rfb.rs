//! VNC（RFB 协议，RFC 6143）的客户端一侧（M11.6，R78）：网页里看远程桌面时，浏览器里的网页节点就是查看器。
//! 这里只有协议的拼装与解析，是纯函数和状态机：读到的字节喂给 [`RfbClient::feed`]，得到要发出的字节和画面事件。
//!
//! 支持的范围：协议 3.3、3.7、3.8；认证“无”和“VNC 密码”；编码 Raw、CopyRect 和 DesktopSize（伪编码）。
//! 像素格式由客户端指定为 32 位真彩色（小端，红绿蓝各 8 位），画面事件里给出 RGBA。
//! 对方发来的一切都当作不可信的：尺寸、长度都有上限，矩形必须在画面以内，不认识的消息直接报错断开。
//!
//! [`TestServer`] 是一个最小的服务端，只给测试用（仿真服务和测试工具里的假 VNC 服务端）。

use des::cipher::{Array, BlockCipherEncrypt, KeyInit};

/// 画面最大的宽和高。
pub const MAX_DIMENSION: u16 = 8192;
/// 桌面名字、错误原因最长多少字节。
const MAX_TEXT: usize = 4096;
/// 剪贴板文字最长多少字节。
const MAX_CUT_TEXT: usize = 1 << 20;

pub const SECURITY_NONE: u8 = 1;
pub const SECURITY_VNC: u8 = 2;

const ENCODING_RAW: i32 = 0;
const ENCODING_COPY_RECT: i32 = 1;
const ENCODING_DESKTOP_SIZE: i32 = -223;

/// 画面事件，以及要发给服务端的字节。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RfbEvent {
    /// 把这些字节发给服务端。
    Send(Vec<u8>),
    /// 握手完成：画面尺寸和桌面名字。
    Ready { width: u16, height: u16, name: String },
    /// 一块画面，RGBA，每行 `width * 4` 字节。
    Pixels { x: u16, y: u16, width: u16, height: u16, rgba: Vec<u8> },
    /// 把画面上 (`src_x`,`src_y`) 开始的一块复制到 (`x`,`y`)。
    Copy { x: u16, y: u16, width: u16, height: u16, src_x: u16, src_y: u16 },
    /// 画面尺寸变了（之后的画面按新尺寸）。
    Resize { width: u16, height: u16 },
    /// 一次画面更新结束。
    UpdateDone,
    Bell,
    /// 服务端的剪贴板文字。
    CutText(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RfbError {
    /// 服务端要密码，但没有给。
    NeedPassword,
    /// 服务端拒绝了认证（密码不对等），带服务端给的原因。
    AuthFailed(String),
    /// 服务端只提供不支持的认证方式或协议版本。
    Unsupported(String),
    /// 服务端发来的不是合法的 RFB。
    Protocol(String),
}

impl std::fmt::Display for RfbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RfbError::NeedPassword => write!(f, "远程桌面要密码"),
            RfbError::AuthFailed(r) if r.is_empty() => write!(f, "远程桌面拒绝了认证（密码不对？）"),
            RfbError::AuthFailed(r) => write!(f, "远程桌面拒绝了认证：{r}"),
            RfbError::Unsupported(m) => write!(f, "远程桌面用了不支持的方式：{m}"),
            RfbError::Protocol(m) => write!(f, "远程桌面的回应不对：{m}"),
        }
    }
}

fn proto(msg: impl Into<String>) -> RfbError {
    RfbError::Protocol(msg.into())
}

/// VNC 密码认证：用密码（最多 8 字节，不足补 0，每个字节位序颠倒）作 DES 密钥加密 16 字节的挑战。
pub fn vnc_auth_response(password: &str, challenge: &[u8; 16]) -> [u8; 16] {
    let mut key = [0u8; 8];
    for (k, b) in key.iter_mut().zip(password.bytes()) {
        *k = b.reverse_bits();
    }
    let cipher = des::Des::new(&Array::from(key));
    let mut out = [0u8; 16];
    for (i, chunk) in challenge.chunks(8).enumerate() {
        let mut block = Array::from(<[u8; 8]>::try_from(chunk).unwrap_or_default());
        cipher.encrypt_block(&mut block);
        out[i * 8..i * 8 + 8].copy_from_slice(&block);
    }
    out
}

/// 客户端要的像素格式：32 位、深度 24、小端、真彩色，红绿蓝在第 0、1、2 字节。
pub const PIXEL_FORMAT: [u8; 16] = [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0];

pub fn set_pixel_format() -> Vec<u8> {
    let mut m = vec![0, 0, 0, 0];
    m.extend_from_slice(&PIXEL_FORMAT);
    m
}

pub fn set_encodings() -> Vec<u8> {
    let encodings = [ENCODING_COPY_RECT, ENCODING_RAW, ENCODING_DESKTOP_SIZE];
    let mut m = vec![2, 0];
    m.extend_from_slice(&(encodings.len() as u16).to_be_bytes());
    for e in encodings {
        m.extend_from_slice(&e.to_be_bytes());
    }
    m
}

pub fn update_request(incremental: bool, x: u16, y: u16, width: u16, height: u16) -> Vec<u8> {
    let mut m = vec![3, u8::from(incremental)];
    for v in [x, y, width, height] {
        m.extend_from_slice(&v.to_be_bytes());
    }
    m
}

/// 键盘事件：`keysym` 是 X11 的键码（字母数字就是它的 Unicode 码位）。
pub fn key_event(down: bool, keysym: u32) -> Vec<u8> {
    let mut m = vec![4, u8::from(down), 0, 0];
    m.extend_from_slice(&keysym.to_be_bytes());
    m
}

/// 鼠标事件：`buttons` 的第 0 位是左键，1 中键，2 右键，3、4 滚轮上下。
pub fn pointer_event(buttons: u8, x: u16, y: u16) -> Vec<u8> {
    let mut m = vec![5, buttons];
    m.extend_from_slice(&x.to_be_bytes());
    m.extend_from_slice(&y.to_be_bytes());
    m
}

/// 客户端的剪贴板文字（RFB 规定是 Latin-1：其他字符换成 `?`）。
pub fn client_cut_text(text: &str) -> Vec<u8> {
    let bytes: Vec<u8> = text.chars().map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?')).collect();
    let mut m = vec![6, 0, 0, 0];
    m.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    m.extend_from_slice(&bytes);
    m
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Version,
    /// 3.3：服务端直接给出认证方式（u32）。
    SecurityChosen,
    /// 3.7 及以后：服务端列出认证方式。
    SecurityList,
    /// 失败原因（u32 长度 + 文字），`auth` 为真时是认证失败，否则是连接被拒绝。
    Reason { auth: bool },
    Challenge,
    SecurityResult,
    ServerInit,
    Normal,
}

/// RFB 客户端的状态机。
pub struct RfbClient {
    password: Option<String>,
    stage: Stage,
    /// 协议的次版本：3、7 或 8。
    minor: u8,
    buf: Vec<u8>,
    width: u16,
    height: u16,
    /// 当前这次画面更新里还剩几个矩形没读。
    rects_left: u16,
}

impl RfbClient {
    pub fn new(password: Option<String>) -> Self {
        Self { password, stage: Stage::Version, minor: 8, buf: Vec::new(), width: 0, height: 0, rects_left: 0 }
    }

    /// 画面尺寸（握手完成以前是 0）。
    pub fn size(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    /// 握手是否完成。
    pub fn ready(&self) -> bool {
        self.stage == Stage::Normal
    }

    /// 喂进读到的字节，返回依次发生的事件。出错以后不应再用。
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<RfbEvent>, RfbError> {
        let mut buf = std::mem::take(&mut self.buf);
        buf.extend_from_slice(data);
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(used) = self.step(&buf[at..], &mut out)? {
            at += used;
        }
        buf.drain(..at);
        self.buf = buf;
        Ok(out)
    }

    /// 处理一段：够一个完整的单元时返回用掉的字节数，不够时 `None`。
    fn step(&mut self, b: &[u8], out: &mut Vec<RfbEvent>) -> Result<Option<usize>, RfbError> {
        match self.stage {
            Stage::Version => {
                if b.len() < 12 {
                    return Ok(None);
                }
                let v = &b[..12];
                if &v[..4] != b"RFB " || v[7] != b'.' || v[11] != b'\n' {
                    return Err(proto("开头不是 RFB 的版本"));
                }
                let num = |s: &[u8]| std::str::from_utf8(s).ok().and_then(|s| s.parse::<u16>().ok());
                let (Some(major), Some(minor)) = (num(&v[4..7]), num(&v[8..11])) else { return Err(proto("版本号不对")) };
                if major != 3 || minor < 3 {
                    return Err(RfbError::Unsupported(format!("协议版本 {major}.{minor}")));
                }
                // 3.4、3.6 之类（有的服务端这么说）按 3.3 处理；3.8 以上按 3.8。
                self.minor = match minor {
                    8.. => 8,
                    7 => 7,
                    _ => 3,
                };
                out.push(RfbEvent::Send(format!("RFB 003.00{}\n", self.minor).into_bytes()));
                self.stage = if self.minor == 3 { Stage::SecurityChosen } else { Stage::SecurityList };
                Ok(Some(12))
            }
            Stage::SecurityChosen => {
                if b.len() < 4 {
                    return Ok(None);
                }
                match u32_at(b, 0) {
                    0 => self.stage = Stage::Reason { auth: false },
                    1 => self.after_none(out),
                    2 => self.stage = self.need_password()?,
                    t => return Err(RfbError::Unsupported(format!("认证方式 {t}"))),
                }
                Ok(Some(4))
            }
            Stage::SecurityList => {
                let Some(&n) = b.first() else { return Ok(None) };
                if n == 0 {
                    self.stage = Stage::Reason { auth: false };
                    return Ok(Some(1));
                }
                let n = usize::from(n);
                if b.len() < 1 + n {
                    return Ok(None);
                }
                let types = &b[1..1 + n];
                if types.contains(&SECURITY_NONE) {
                    out.push(RfbEvent::Send(vec![SECURITY_NONE]));
                    if self.minor >= 8 {
                        self.stage = Stage::SecurityResult;
                    } else {
                        self.after_none(out);
                    }
                } else if types.contains(&SECURITY_VNC) {
                    self.stage = self.need_password()?;
                    out.push(RfbEvent::Send(vec![SECURITY_VNC]));
                } else {
                    return Err(RfbError::Unsupported(format!("认证方式 {types:?}（只支持无认证和 VNC 密码）")));
                }
                Ok(Some(1 + n))
            }
            Stage::Reason { auth } => {
                if b.len() < 4 {
                    return Ok(None);
                }
                let len = u32_at(b, 0) as usize;
                if len > MAX_TEXT {
                    return Err(proto("失败原因太长"));
                }
                if b.len() < 4 + len {
                    return Ok(None);
                }
                let reason = latin1(&b[4..4 + len]);
                Err(if auth { RfbError::AuthFailed(reason) } else { RfbError::Unsupported(format!("服务端拒绝连接：{reason}")) })
            }
            Stage::Challenge => {
                if b.len() < 16 {
                    return Ok(None);
                }
                let challenge: [u8; 16] = b[..16].try_into().unwrap_or_default();
                let password = self.password.as_deref().unwrap_or_default();
                out.push(RfbEvent::Send(vnc_auth_response(password, &challenge).to_vec()));
                self.stage = Stage::SecurityResult;
                Ok(Some(16))
            }
            Stage::SecurityResult => {
                if b.len() < 4 {
                    return Ok(None);
                }
                match u32_at(b, 0) {
                    0 => self.after_none(out),
                    // 3.8 才带原因。
                    _ if self.minor >= 8 => self.stage = Stage::Reason { auth: true },
                    _ => return Err(RfbError::AuthFailed(String::new())),
                }
                Ok(Some(4))
            }
            Stage::ServerInit => {
                if b.len() < 24 {
                    return Ok(None);
                }
                let (width, height) = (u16_at(b, 0), u16_at(b, 2));
                let len = u32_at(b, 20) as usize;
                if len > MAX_TEXT {
                    return Err(proto("桌面名字太长"));
                }
                if b.len() < 24 + len {
                    return Ok(None);
                }
                self.resize(width, height)?;
                out.push(RfbEvent::Ready { width, height, name: String::from_utf8_lossy(&b[24..24 + len]).into_owned() });
                let mut init = set_pixel_format();
                init.extend(set_encodings());
                init.extend(update_request(false, 0, 0, width, height));
                out.push(RfbEvent::Send(init));
                self.stage = Stage::Normal;
                Ok(Some(24 + len))
            }
            Stage::Normal => self.message(b, out),
        }
    }

    fn need_password(&self) -> Result<Stage, RfbError> {
        if self.password.is_none() {
            return Err(RfbError::NeedPassword);
        }
        Ok(Stage::Challenge)
    }

    /// 认证通过：发 ClientInit（共享桌面，不踢掉别的查看器）。
    fn after_none(&mut self, out: &mut Vec<RfbEvent>) {
        out.push(RfbEvent::Send(vec![1]));
        self.stage = Stage::ServerInit;
    }

    fn resize(&mut self, width: u16, height: u16) -> Result<(), RfbError> {
        if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
            return Err(proto(format!("画面尺寸不合理：{width}x{height}")));
        }
        (self.width, self.height) = (width, height);
        Ok(())
    }

    fn inside(&self, x: u16, y: u16, w: u16, h: u16) -> Result<(), RfbError> {
        if u32::from(x) + u32::from(w) > u32::from(self.width) || u32::from(y) + u32::from(h) > u32::from(self.height) {
            return Err(proto(format!("矩形 {w}x{h}+{x}+{y} 超出画面 {}x{}", self.width, self.height)));
        }
        Ok(())
    }

    fn message(&mut self, b: &[u8], out: &mut Vec<RfbEvent>) -> Result<Option<usize>, RfbError> {
        if self.rects_left > 0 {
            return self.rect(b, out);
        }
        let Some(&kind) = b.first() else { return Ok(None) };
        match kind {
            0 => {
                if b.len() < 4 {
                    return Ok(None);
                }
                self.rects_left = u16_at(b, 2);
                if self.rects_left == 0 {
                    self.update_done(out);
                }
                Ok(Some(4))
            }
            1 => {
                if b.len() < 6 {
                    return Ok(None);
                }
                // 调色板：真彩色用不到，跳过。
                let n = usize::from(u16_at(b, 4));
                Ok((b.len() >= 6 + n * 6).then_some(6 + n * 6))
            }
            2 => {
                out.push(RfbEvent::Bell);
                Ok(Some(1))
            }
            3 => {
                if b.len() < 8 {
                    return Ok(None);
                }
                let len = u32_at(b, 4) as usize;
                if len > MAX_CUT_TEXT {
                    return Err(proto("剪贴板文字太长"));
                }
                if b.len() < 8 + len {
                    return Ok(None);
                }
                out.push(RfbEvent::CutText(latin1(&b[8..8 + len])));
                Ok(Some(8 + len))
            }
            k => Err(proto(format!("不认识的消息 {k}"))),
        }
    }

    fn update_done(&mut self, out: &mut Vec<RfbEvent>) {
        out.push(RfbEvent::UpdateDone);
        out.push(RfbEvent::Send(update_request(true, 0, 0, self.width, self.height)));
    }

    fn rect(&mut self, b: &[u8], out: &mut Vec<RfbEvent>) -> Result<Option<usize>, RfbError> {
        if b.len() < 12 {
            return Ok(None);
        }
        let (x, y, w, h) = (u16_at(b, 0), u16_at(b, 2), u16_at(b, 4), u16_at(b, 6));
        let encoding = u32_at(b, 8) as i32;
        let used = match encoding {
            ENCODING_RAW => {
                self.inside(x, y, w, h)?;
                let len = usize::from(w) * usize::from(h) * 4;
                if b.len() < 12 + len {
                    return Ok(None);
                }
                let mut rgba = b[12..12 + len].to_vec();
                for px in rgba.chunks_mut(4) {
                    px[3] = 255;
                }
                out.push(RfbEvent::Pixels { x, y, width: w, height: h, rgba });
                12 + len
            }
            ENCODING_COPY_RECT => {
                if b.len() < 16 {
                    return Ok(None);
                }
                let (src_x, src_y) = (u16_at(b, 12), u16_at(b, 14));
                self.inside(x, y, w, h)?;
                self.inside(src_x, src_y, w, h)?;
                out.push(RfbEvent::Copy { x, y, width: w, height: h, src_x, src_y });
                16
            }
            ENCODING_DESKTOP_SIZE => {
                self.resize(w, h)?;
                out.push(RfbEvent::Resize { width: w, height: h });
                12
            }
            e => return Err(proto(format!("不支持的编码 {e}"))),
        };
        self.rects_left -= 1;
        if self.rects_left == 0 {
            self.update_done(out);
        }
        Ok(Some(used))
    }
}

/// 内存里的画面（RGBA）：把画面事件依次用上去。页面用画布，测试和没有画布的地方用它。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Framebuffer {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

impl Framebuffer {
    pub fn apply(&mut self, ev: &RfbEvent) {
        match ev {
            RfbEvent::Ready { width, height, .. } | RfbEvent::Resize { width, height } => {
                let mut next = Framebuffer { width: *width, height: *height, rgba: vec![0; usize::from(*width) * usize::from(*height) * 4] };
                next.blit(0, 0, self.width.min(*width), self.height.min(*height), |x, y| self.pixel(x, y).unwrap_or_default());
                *self = next;
            }
            RfbEvent::Pixels { x, y, width, height, rgba } => {
                let w = usize::from(*width);
                self.blit(*x, *y, *width, *height, |px, py| {
                    let i = (usize::from(py - y) * w + usize::from(px - x)) * 4;
                    rgba.get(i..i + 4).and_then(|p| p.try_into().ok()).unwrap_or_default()
                });
            }
            RfbEvent::Copy { x, y, width, height, src_x, src_y } => {
                let src = self.clone();
                self.blit(*x, *y, *width, *height, |px, py| src.pixel(px - x + src_x, py - y + src_y).unwrap_or_default());
            }
            _ => {}
        }
    }

    fn blit(&mut self, x: u16, y: u16, w: u16, h: u16, f: impl Fn(u16, u16) -> [u8; 4]) {
        for py in y..y.saturating_add(h).min(self.height) {
            for px in x..x.saturating_add(w).min(self.width) {
                let i = (usize::from(py) * usize::from(self.width) + usize::from(px)) * 4;
                self.rgba[i..i + 4].copy_from_slice(&f(px, py));
            }
        }
    }

    /// 一个点的 RGBA；在画面以外时 `None`。
    pub fn pixel(&self, x: u16, y: u16) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let i = (usize::from(y) * usize::from(self.width) + usize::from(x)) * 4;
        self.rgba.get(i..i + 4).and_then(|p| p.try_into().ok())
    }
}

/// 只读观看的转发过滤（R160）：分享设备在访客与 VNC 服务端之间转发时使用，访客一侧的客户端不可信。
///
/// 访客发往服务端的字节逐条解析：握手（版本、认证方式选择、VNC 密码应答、ClientInit）原样放行，
/// 但 ClientInit 的“共享”标志强制为 1（访客连上时不把分享者自己的查看器挤掉）；之后只放行
/// SetPixelFormat、SetEncodings、FramebufferUpdateRequest，丢掉 KeyEvent、PointerEvent、ClientCutText；
/// 认不出的消息或不支持的认证方式（如 VeNCrypt、TLS：之后的字节无法解析）一律报错，调用方断开连接（失败即关闭）。
/// 协议 3.3 由服务端决定认证方式，所以服务端发来的前 16 字节（版本 + 认证方式）要交给 [`ViewOnlyFilter::server`] 观察。
pub struct ViewOnlyFilter {
    stage: FilterStage,
    buf: Vec<u8>,
    /// 服务端发来的前 16 字节（版本 12 + 3.3 的认证方式 4）。
    server_head: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterStage {
    Version,
    /// 3.3：等服务端给出的认证方式。
    ServerChosen,
    /// 3.7 及以后：访客选一种认证方式（1 字节）。
    Choice,
    /// VNC 密码应答（16 字节）。
    AuthResponse,
    ClientInit,
    Normal,
}

impl Default for ViewOnlyFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl ViewOnlyFilter {
    pub fn new() -> Self {
        Self { stage: FilterStage::Version, buf: Vec::new(), server_head: Vec::new() }
    }

    /// 观察服务端发来的字节（不修改，只看前 16 字节）。
    pub fn server(&mut self, data: &[u8]) {
        let want = 16usize.saturating_sub(self.server_head.len());
        self.server_head.extend_from_slice(&data[..want.min(data.len())]);
    }

    /// 过滤访客发来的字节，返回应当转发给服务端的部分。出错后不应再用（断开连接）。
    pub fn client(&mut self, data: &[u8]) -> Result<Vec<u8>, RfbError> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(used) = self.step(at, &mut out)? {
            at += used;
        }
        self.buf.drain(..at);
        if self.buf.len() > MAX_CUT_TEXT + 8 {
            return Err(proto("访客发来的消息太长"));
        }
        Ok(out)
    }

    fn after_auth_type(&mut self, t: u32) -> Result<(), RfbError> {
        self.stage = match t {
            1 => FilterStage::ClientInit,
            2 => FilterStage::AuthResponse,
            other => return Err(RfbError::Unsupported(format!("只读观看只支持无认证和 VNC 密码，不支持认证方式 {other}"))),
        };
        Ok(())
    }

    fn step(&mut self, at: usize, out: &mut Vec<u8>) -> Result<Option<usize>, RfbError> {
        let b = &self.buf[at..];
        match self.stage {
            FilterStage::Version => {
                if b.len() < 12 {
                    return Ok(None);
                }
                let v = &b[..12];
                if &v[..4] != b"RFB " || v[7] != b'.' || v[11] != b'\n' {
                    return Err(proto("访客发来的不是 RFB 版本"));
                }
                let minor = std::str::from_utf8(&v[8..11]).ok().and_then(|s| s.parse::<u16>().ok()).ok_or_else(|| proto("版本号不对"))?;
                out.extend_from_slice(v);
                self.stage = if minor >= 7 { FilterStage::Choice } else { FilterStage::ServerChosen };
                Ok(Some(12))
            }
            FilterStage::ServerChosen => {
                if self.server_head.len() < 16 {
                    return Ok(None);
                }
                let t = u32_at(&self.server_head, 12);
                if t == 0 {
                    // 服务端拒绝连接：之后不会再有访客的消息需要放行。
                    return Err(RfbError::Unsupported("服务端拒绝连接".into()));
                }
                self.after_auth_type(t)?;
                Ok(Some(0))
            }
            FilterStage::Choice => {
                let Some(&t) = b.first() else { return Ok(None) };
                out.push(t);
                self.after_auth_type(u32::from(t))?;
                Ok(Some(1))
            }
            FilterStage::AuthResponse => {
                if b.len() < 16 {
                    return Ok(None);
                }
                out.extend_from_slice(&b[..16]);
                self.stage = FilterStage::ClientInit;
                Ok(Some(16))
            }
            FilterStage::ClientInit => {
                if b.is_empty() {
                    return Ok(None);
                }
                out.push(1);
                self.stage = FilterStage::Normal;
                Ok(Some(1))
            }
            FilterStage::Normal => {
                let Some(&kind) = b.first() else { return Ok(None) };
                let (len, pass) = match kind {
                    0 => (20, true),
                    2 => {
                        if b.len() < 4 {
                            return Ok(None);
                        }
                        (4 + 4 * usize::from(u16_at(b, 2)), true)
                    }
                    3 => (10, true),
                    4 => (8, false),
                    5 => (6, false),
                    6 => {
                        if b.len() < 8 {
                            return Ok(None);
                        }
                        let n = u32_at(b, 4) as usize;
                        if n > MAX_CUT_TEXT {
                            return Err(proto("访客的剪贴板文字太长"));
                        }
                        (8 + n, false)
                    }
                    other => return Err(proto(format!("只读观看不放行访客的消息 {other}"))),
                };
                if b.len() < len {
                    return Ok(None);
                }
                if pass {
                    out.extend_from_slice(&b[..len]);
                }
                Ok(Some(len))
            }
        }
    }
}

/// 测试用的最小 VNC 服务端（协议 3.8）。画面是一整块颜色：每收到一次按下的键，颜色换成由键码决定的颜色；
/// 每次按下鼠标左键，在那个位置画一个点。客户端请求更新时把变化发过去。
pub struct TestServer {
    password: Option<String>,
    challenge: [u8; 16],
    stage: u8,
    buf: Vec<u8>,
    pub width: u16,
    pub height: u16,
    /// 当前的颜色（R、G、B）。
    pub color: [u8; 3],
    /// 画过的点。
    pub dots: Vec<(u16, u16)>,
    /// 收到的按键（键码，按下为真）。
    pub keys: Vec<(u32, bool)>,
    /// 还没发出去的变化：整个画面。
    dirty: bool,
    /// 客户端在等更新。
    wanted: bool,
}

impl TestServer {
    /// 第一段话就是版本，调用方在连接建立时先发 [`TestServer::greeting`]。
    pub fn new(password: Option<String>, width: u16, height: u16) -> Self {
        Self {
            password,
            challenge: *b"nexus-challenge!",
            stage: 0,
            buf: Vec::new(),
            width,
            height,
            color: [0, 0, 255],
            dots: Vec::new(),
            keys: Vec::new(),
            dirty: true,
            wanted: false,
        }
    }

    pub fn greeting() -> &'static [u8] {
        b"RFB 003.008\n"
    }

    /// 键码决定的颜色（测试里用来确认按键到了）。
    pub fn color_for(keysym: u32) -> [u8; 3] {
        let k = keysym.to_le_bytes();
        [k[0], k[1].wrapping_add(0x40), 0x80]
    }

    /// 喂进客户端发来的字节，返回要回的字节。客户端发了不对的东西时 `Err`（应当断开）。
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            let b = &self.buf;
            let used = match self.stage {
                0 if b.len() >= 12 => {
                    if &b[..12] != b"RFB 003.008\n" {
                        return Err("只支持 3.8".into());
                    }
                    out.push(1);
                    out.push(if self.password.is_some() { SECURITY_VNC } else { SECURITY_NONE });
                    self.stage = 1;
                    12
                }
                1 if !b.is_empty() => {
                    match (b[0], &self.password) {
                        (SECURITY_NONE, None) => {
                            out.extend(0u32.to_be_bytes());
                            self.stage = 3;
                        }
                        (SECURITY_VNC, Some(_)) => {
                            out.extend(self.challenge);
                            self.stage = 2;
                        }
                        _ => return Err("认证方式不对".into()),
                    }
                    1
                }
                2 if b.len() >= 16 => {
                    let expect = vnc_auth_response(self.password.as_deref().unwrap_or_default(), &self.challenge);
                    if b[..16] != expect {
                        let reason = b"bad password";
                        out.extend(1u32.to_be_bytes());
                        out.extend((reason.len() as u32).to_be_bytes());
                        out.extend(reason);
                        self.stage = 9;
                    } else {
                        out.extend(0u32.to_be_bytes());
                        self.stage = 3;
                    }
                    16
                }
                3 if !b.is_empty() => {
                    out.extend(self.width.to_be_bytes());
                    out.extend(self.height.to_be_bytes());
                    out.extend(PIXEL_FORMAT);
                    let name = b"nexus-test";
                    out.extend((name.len() as u32).to_be_bytes());
                    out.extend(name);
                    self.stage = 4;
                    1
                }
                4 => match Self::client_message(b)? {
                    Some((n, msg)) => {
                        let msg = msg.to_vec();
                        self.handle(&msg);
                        n
                    }
                    None => break,
                },
                9 if !b.is_empty() => return Err("认证失败后不该再发".into()),
                _ => break,
            };
            self.buf.drain(..used);
        }
        if self.wanted && self.dirty {
            self.wanted = false;
            self.dirty = false;
            out.extend(self.frame());
        }
        Ok(out)
    }

    fn client_message(b: &[u8]) -> Result<Option<(usize, &[u8])>, String> {
        let Some(&kind) = b.first() else { return Ok(None) };
        let len = match kind {
            0 => 20,
            2 if b.len() >= 4 => 4 + usize::from(u16_at(b, 2)) * 4,
            2 => return Ok(None),
            3 => 10,
            4 => 8,
            5 => 6,
            6 if b.len() >= 8 => 8 + u32_at(b, 4) as usize,
            6 => return Ok(None),
            k => return Err(format!("不认识的消息 {k}")),
        };
        Ok((b.len() >= len).then(|| (len, &b[..len])))
    }

    fn handle(&mut self, m: &[u8]) {
        match m[0] {
            3 => {
                self.wanted = true;
                if m[1] == 0 {
                    self.dirty = true;
                }
            }
            4 => {
                let (down, keysym) = (m[1] != 0, u32_at(m, 4));
                self.keys.push((keysym, down));
                if down {
                    self.color = Self::color_for(keysym);
                    self.dirty = true;
                }
            }
            5 => {
                let (buttons, x, y) = (m[1], u16_at(m, 2), u16_at(m, 4));
                if buttons & 1 != 0 && x < self.width && y < self.height && !self.dots.contains(&(x, y)) {
                    self.dots.push((x, y));
                    self.dirty = true;
                }
            }
            _ => {}
        }
    }

    /// 整个画面（Raw），点是白色。
    fn frame(&self) -> Vec<u8> {
        let mut out = vec![0, 0];
        out.extend(1u16.to_be_bytes());
        for v in [0, 0, self.width, self.height] {
            out.extend(v.to_be_bytes());
        }
        out.extend(ENCODING_RAW.to_be_bytes());
        for y in 0..self.height {
            for x in 0..self.width {
                let [r, g, b] = if self.dots.contains(&(x, y)) { [255, 255, 255] } else { self.color };
                out.extend([r, g, b, 0]);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 让客户端和测试服务端对话，直到没有新的字节。返回客户端得到的画面事件（不含 Send）。
    fn converse(c: &mut RfbClient, s: &mut TestServer, first: &[u8]) -> Result<Vec<RfbEvent>, RfbError> {
        let mut to_client = first.to_vec();
        let mut events = Vec::new();
        for _ in 0..20 {
            if to_client.is_empty() {
                break;
            }
            let mut to_server = Vec::new();
            for e in c.feed(&std::mem::take(&mut to_client))? {
                match e {
                    RfbEvent::Send(b) => to_server.extend(b),
                    other => events.push(other),
                }
            }
            to_client = s.feed(&to_server).expect("服务端不应出错");
        }
        Ok(events)
    }

    #[test]
    fn handshake_without_password_and_first_frame() {
        let mut s = TestServer::new(None, 4, 2);
        let mut c = RfbClient::new(None);
        let events = converse(&mut c, &mut s, TestServer::greeting()).unwrap();
        assert_eq!(events[0], RfbEvent::Ready { width: 4, height: 2, name: "nexus-test".into() });
        let RfbEvent::Pixels { width: 4, height: 2, rgba, .. } = &events[1] else { panic!("{events:?}") };
        assert_eq!(&rgba[..4], &[0, 0, 255, 255]);
        assert_eq!(events[2], RfbEvent::UpdateDone);
        assert!(c.ready());

        // 按键改变颜色，点击画点：都经增量更新回来。
        let mut to_server = key_event(true, 'a' as u32);
        to_server.extend(key_event(false, 'a' as u32));
        let reply = s.feed(&to_server).unwrap();
        let ev = converse(&mut c, &mut s, &reply).unwrap();
        let RfbEvent::Pixels { rgba, .. } = &ev[0] else { panic!("{ev:?}") };
        let [r, g, b] = TestServer::color_for('a' as u32);
        assert_eq!(&rgba[..4], &[r, g, b, 255]);
        assert_eq!(s.keys, [('a' as u32, true), ('a' as u32, false)]);
        let reply = s.feed(&pointer_event(1, 3, 1)).unwrap();
        let ev = converse(&mut c, &mut s, &reply).unwrap();
        let RfbEvent::Pixels { rgba, .. } = &ev[0] else { panic!("{ev:?}") };
        assert_eq!(&rgba[(4 + 3) * 4..(4 + 3) * 4 + 4], &[255, 255, 255, 255]);
    }

    #[test]
    fn vnc_password() {
        // ECB：两块相同的挑战加密结果相同；密码只取前 8 字节。
        let r = vnc_auth_response("password", &[0; 16]);
        assert_eq!(r[..8], r[8..]);
        assert_eq!(vnc_auth_response("password", &[7; 16]), vnc_auth_response("password-longer", &[7; 16]));
        assert_ne!(vnc_auth_response("passwore", &[7; 16]), vnc_auth_response("password", &[7; 16]));
        let mut s = TestServer::new(Some("secret".into()), 2, 2);
        let mut c = RfbClient::new(Some("secret".into()));
        let ev = converse(&mut c, &mut s, TestServer::greeting()).unwrap();
        assert!(matches!(ev[0], RfbEvent::Ready { .. }), "{ev:?}");

        let mut s = TestServer::new(Some("secret".into()), 2, 2);
        let mut c = RfbClient::new(Some("wrong".into()));
        assert_eq!(converse(&mut c, &mut s, TestServer::greeting()), Err(RfbError::AuthFailed("bad password".into())));

        let mut c = RfbClient::new(None);
        let mut s = TestServer::new(Some("secret".into()), 2, 2);
        assert_eq!(converse(&mut c, &mut s, TestServer::greeting()), Err(RfbError::NeedPassword));
    }

    #[test]
    fn older_versions_and_byte_by_byte() {
        // 3.3：服务端直接给出认证方式；逐字节喂也一样。
        let mut c = RfbClient::new(None);
        let mut sent = Vec::new();
        let mut input = b"RFB 003.003\n".to_vec();
        input.extend(1u32.to_be_bytes());
        input.extend([0, 2, 0, 1]);
        input.extend(PIXEL_FORMAT);
        input.extend(1u32.to_be_bytes());
        input.push(b'x');
        let mut events = Vec::new();
        for b in input {
            for e in c.feed(&[b]).unwrap() {
                match e {
                    RfbEvent::Send(s) => sent.extend(s),
                    e => events.push(e),
                }
            }
        }
        assert!(sent.starts_with(b"RFB 003.003\n\x01"), "{sent:?}");
        assert_eq!(events, [RfbEvent::Ready { width: 2, height: 1, name: "x".into() }]);
    }

    #[test]
    fn hostile_input_is_rejected() {
        let ready = |w: u16, h: u16| {
            let mut c = RfbClient::new(None);
            let mut input = b"RFB 003.008\n".to_vec();
            input.extend([1, 1]);
            input.extend(0u32.to_be_bytes());
            input.extend(w.to_be_bytes());
            input.extend(h.to_be_bytes());
            input.extend(PIXEL_FORMAT);
            input.extend(0u32.to_be_bytes());
            (c.feed(&input), c)
        };
        assert!(ready(0, 10).0.is_err());
        assert!(ready(9000, 10).0.is_err());
        let (r, mut c) = ready(10, 10);
        assert!(r.is_ok() && c.ready());
        // 矩形超出画面
        let mut m = vec![0, 0, 0, 1];
        for v in [8u16, 0, 4, 1] {
            m.extend(v.to_be_bytes());
        }
        m.extend(0i32.to_be_bytes());
        assert!(matches!(c.feed(&m), Err(RfbError::Protocol(_))));
        // 不认识的消息、编码
        assert!(matches!(ready(10, 10).1.feed(&[99]), Err(RfbError::Protocol(_))));
        let mut m = vec![0, 0, 0, 1];
        m.extend([0; 8]);
        m.extend(7i32.to_be_bytes());
        assert!(matches!(ready(10, 10).1.feed(&m), Err(RfbError::Protocol(_))));
        // 剪贴板长度太大
        let mut m = vec![3, 0, 0, 0];
        m.extend(u32::MAX.to_be_bytes());
        assert!(matches!(ready(10, 10).1.feed(&m), Err(RfbError::Protocol(_))));
        // 不是 RFB、只给不支持的认证方式、服务端拒绝并说明原因
        assert!(matches!(RfbClient::new(None).feed(b"SSH-2.0-Open"), Err(RfbError::Protocol(_))));
        let mut m = b"RFB 003.008\n".to_vec();
        m.extend([1, 16]);
        assert!(matches!(RfbClient::new(None).feed(&m), Err(RfbError::Unsupported(_))));
        let mut m = b"RFB 003.008\n".to_vec();
        m.push(0);
        m.extend(4u32.to_be_bytes());
        m.extend(b"busy");
        assert_eq!(RfbClient::new(None).feed(&m), Err(RfbError::Unsupported("服务端拒绝连接：busy".into())));
    }

    #[test]
    fn copy_rect_and_desktop_size() {
        let mut c = RfbClient::new(None);
        let mut input = b"RFB 003.008\n".to_vec();
        input.extend([1, 1]);
        input.extend(0u32.to_be_bytes());
        input.extend([0, 8, 0, 8]);
        input.extend(PIXEL_FORMAT);
        input.extend(0u32.to_be_bytes());
        c.feed(&input).unwrap();
        let mut m = vec![0, 0, 0, 2];
        for v in [4u16, 4, 2, 2] {
            m.extend(v.to_be_bytes());
        }
        m.extend(1i32.to_be_bytes());
        m.extend([0, 0, 0, 0]);
        for v in [0u16, 0, 16, 4] {
            m.extend(v.to_be_bytes());
        }
        m.extend((-223i32).to_be_bytes());
        let ev: Vec<RfbEvent> = c.feed(&m).unwrap().into_iter().filter(|e| !matches!(e, RfbEvent::Send(_))).collect();
        assert_eq!(
            ev,
            [
                RfbEvent::Copy { x: 4, y: 4, width: 2, height: 2, src_x: 0, src_y: 0 },
                RfbEvent::Resize { width: 16, height: 4 },
                RfbEvent::UpdateDone
            ]
        );
        assert_eq!(c.size(), (16, 4));
    }

    /// 经只读过滤对话：客户端发出的字节过一遍过滤器，服务端发出的字节交给过滤器观察。
    fn converse_filtered(c: &mut RfbClient, s: &mut TestServer, f: &mut ViewOnlyFilter, first: &[u8]) -> Result<Vec<RfbEvent>, RfbError> {
        let mut to_client = first.to_vec();
        f.server(first);
        let mut events = Vec::new();
        for _ in 0..20 {
            if to_client.is_empty() {
                break;
            }
            let mut to_server = Vec::new();
            for e in c.feed(&std::mem::take(&mut to_client))? {
                match e {
                    RfbEvent::Send(b) => to_server.extend(b),
                    other => events.push(other),
                }
            }
            let passed = f.client(&to_server)?;
            to_client = s.feed(&passed).expect("服务端不应出错");
            f.server(&to_client);
        }
        Ok(events)
    }

    #[test]
    fn view_only_filter_drops_input_and_keeps_the_picture() {
        for password in [None, Some("secret".to_string())] {
            let mut s = TestServer::new(password.clone(), 4, 2);
            let mut c = RfbClient::new(password);
            let mut f = ViewOnlyFilter::new();
            let events = converse_filtered(&mut c, &mut s, &mut f, TestServer::greeting()).unwrap();
            assert_eq!(events[0], RfbEvent::Ready { width: 4, height: 2, name: "nexus-test".into() });
            assert!(c.ready());
            // 访客的键盘、鼠标、剪贴板到不了服务端；更新请求照常放行。
            let mut input = key_event(true, 'a' as u32);
            input.extend(pointer_event(1, 1, 1));
            input.extend(client_cut_text("hi"));
            input.extend(update_request(false, 0, 0, 4, 2));
            let passed = f.client(&input).unwrap();
            assert_eq!(passed, update_request(false, 0, 0, 4, 2));
            let reply = s.feed(&passed).unwrap();
            assert!(!reply.is_empty(), "非增量更新请求应当得到画面");
            assert!(s.keys.is_empty());
        }
    }

    #[test]
    fn view_only_filter_forces_shared_and_handles_split_bytes() {
        // 3.3、无认证：服务端的认证方式要先观察到；ClientInit 的共享标志强制为 1；逐字节喂也一样。
        let mut f = ViewOnlyFilter::new();
        f.server(b"RFB 003.003\n");
        let mut out = Vec::new();
        for b in b"RFB 003.003\n\x00" {
            out.extend(f.client(&[*b]).unwrap());
        }
        assert_eq!(out, b"RFB 003.003\n", "认证方式未知时先不放行 ClientInit");
        f.server(&1u32.to_be_bytes());
        out.extend(f.client(&[]).unwrap());
        assert_eq!(out, b"RFB 003.003\n\x01");
        let msg = set_encodings();
        let mut got = Vec::new();
        for b in &msg {
            got.extend(f.client(&[*b]).unwrap());
        }
        assert_eq!(got, msg);
    }

    #[test]
    fn view_only_filter_fails_closed() {
        // 不支持的认证方式（VeNCrypt 19）：之后的字节无法解析，断开。
        let mut f = ViewOnlyFilter::new();
        assert!(matches!(f.client(b"RFB 003.008\n\x13"), Err(RfbError::Unsupported(_))));
        // 不认识的消息
        let mut f = ViewOnlyFilter::new();
        f.client(b"RFB 003.008\n\x01\x00").unwrap();
        assert!(matches!(f.client(&[200]), Err(RfbError::Protocol(_))));
        // 不是 RFB
        assert!(ViewOnlyFilter::new().client(b"SSH-2.0-OpenSSH\r\n").is_err());
        // 剪贴板长度过大
        let mut f = ViewOnlyFilter::new();
        f.client(b"RFB 003.008\n\x01\x00").unwrap();
        let mut m = vec![6, 0, 0, 0];
        m.extend(u32::MAX.to_be_bytes());
        assert!(f.client(&m).is_err());
    }

    #[test]
    fn framebuffer_applies_events() {
        let mut fb = Framebuffer::default();
        fb.apply(&RfbEvent::Ready { width: 3, height: 2, name: String::new() });
        fb.apply(&RfbEvent::Pixels { x: 1, y: 0, width: 1, height: 1, rgba: vec![9, 8, 7, 255] });
        assert_eq!(fb.pixel(1, 0), Some([9, 8, 7, 255]));
        fb.apply(&RfbEvent::Copy { x: 0, y: 1, width: 2, height: 1, src_x: 0, src_y: 0 });
        assert_eq!(fb.pixel(1, 1), Some([9, 8, 7, 255]));
        fb.apply(&RfbEvent::Resize { width: 1, height: 1 });
        assert_eq!((fb.pixel(0, 0), fb.pixel(1, 0)), (Some([0, 0, 0, 0]), None));
    }
}
