//! 设备间测速（R196，协议 19.30）。见 docs/feature-points/home-speedtest.md。
//!
//! 回应 `Ok` 之后：对端发 `Vec<u8>` 填充帧满时长再发空帧（下载），调用方同样发满时长再发空帧（上传）；
//! 每个方向都由**接收方**从第一帧到空帧计时，字节数不含第一帧，发送方缓冲里的字节不会把速率算高。

use crate::ProbeMode;
use crate::{drain, err, Node, OpenError};
use nexus_fabric::{read_response, write_response, Transport};
use nexus_sys::System;
use nexus_wire::{
    AgentCredential, CtlResponse, ErrorCode, Request, Response, SpeedTestReport, WireError,
    SPEED_TEST_CHUNK, SPEED_TEST_DEFAULT_SECS, SPEED_TEST_MAX_MS, SPEED_TEST_MIN_MS,
};
use std::cell::Cell;
use std::io;
use std::rc::Rc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

/// 任一方向超过时长再加这么久还没结束，就放弃这次测速。
const GRACE: Duration = Duration::from_secs(15);
/// 结束帧：一个空的 `Vec<u8>`（帧长 1，内容是长度 0）。
const END_FRAME: [u8; 5] = [1, 0, 0, 0, 0];
/// 对端版本太旧、不认识测速请求时给人看的原因。
pub(crate) const TOO_OLD: &str = "对方版本太旧，不支持测速";

/// 对端实际采用的时长：限制在 1–10 秒。
pub(crate) fn clamp_duration(duration_ms: u32) -> Duration {
    Duration::from_millis(u64::from(
        duration_ms.clamp(SPEED_TEST_MIN_MS, SPEED_TEST_MAX_MS),
    ))
}

/// 一台设备同时只服务一次测速：拿到这个占位才开始，结束（包括中途断开）时释放。
pub(crate) struct SpeedSlot(Rc<Cell<bool>>);

impl SpeedSlot {
    pub(crate) fn take(busy: &Rc<Cell<bool>>) -> Option<Self> {
        (!busy.replace(true)).then(|| Self(busy.clone()))
    }
}

impl Drop for SpeedSlot {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// 打开测速流失败时给人看的错误：旧对端不认识请求时说清楚。
pub(crate) fn open_error(device: &str, e: OpenError) -> WireError {
    match e {
        OpenError::Remote(e) if e.code == ErrorCode::UnsupportedVersion => {
            err(ErrorCode::UnsupportedVersion, TOO_OLD)
        }
        OpenError::Remote(e) => e,
        OpenError::StaleRoster => err(
            ErrorCode::Unreachable,
            format!("和 {device} 的名册不一致，请稍后再试"),
        ),
        OpenError::Io(e) => err(ErrorCode::Unreachable, format!("连不上 {device}：{e}")),
    }
}

/// 连续发填充帧，满 `duration` 后发结束帧。
async fn send_for<W: AsyncWrite + Unpin>(wr: &mut W, duration: Duration) -> io::Result<()> {
    let frame = nexus_wire::encode(&vec![0x5au8; SPEED_TEST_CHUNK])
        .map_err(|e| io::Error::other(e.to_string()))?;
    let start = Instant::now();
    while start.elapsed() < duration {
        wr.write_all(&frame).await?;
    }
    wr.write_all(&END_FRAME).await?;
    wr.flush().await
}

/// 收到结束帧为止：返回（不含第一帧的字节数，第一帧到结束帧的时长）。
async fn receive<R: AsyncRead + Unpin>(rd: &mut R) -> io::Result<(u64, Duration)> {
    let mut buf = Vec::new();
    let mut first: Option<Instant> = None;
    let mut bytes = 0u64;
    loop {
        let mut header = [0u8; 4];
        rd.read_exact(&mut header).await?;
        let len = nexus_wire::body_len(header)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        buf.resize(len, 0);
        rd.read_exact(&mut buf).await?;
        if buf == [0] {
            return Ok((bytes, first.map(|f| f.elapsed()).unwrap_or_default()));
        }
        match first {
            None => first = Some(Instant::now()),
            Some(_) => bytes += len as u64,
        }
    }
}

fn lost(what: &str) -> WireError {
    err(
        ErrorCode::Unreachable,
        format!("测速{what}时连接中断或超时"),
    )
}

impl<T: Transport, S: System> Node<T, S> {
    /// 对端一侧：先发后收，最后回应收到多少、用了多久。
    pub(crate) async fn serve_speed_test<St: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: St,
        duration: Duration,
        slot: SpeedSlot,
    ) {
        if write_response(&mut stream, &Response::Ok).await.is_err() {
            return;
        }
        let limit = duration + GRACE;
        if !matches!(
            tokio::time::timeout(limit, send_for(&mut stream, duration)).await,
            Ok(Ok(()))
        ) {
            return;
        }
        let Ok(Ok((bytes, elapsed))) = tokio::time::timeout(limit, receive(&mut stream)).await
        else {
            return;
        };
        drop(slot);
        let resp = Response::SpeedTestReceived {
            bytes,
            elapsed_us: u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
        };
        if write_response(&mut stream, &resp).await.is_ok() {
            let _ = stream.shutdown().await;
            drain(&mut stream).await;
        }
    }

    /// 本机控制：对一台设备测下载与上传。
    pub(crate) async fn ctl_speed_test(
        &self,
        device: Option<&str>,
        seconds: u32,
        agent: Option<&AgentCredential>,
    ) -> Result<CtlResponse, WireError> {
        let seconds = if seconds == 0 {
            SPEED_TEST_DEFAULT_SECS
        } else {
            seconds
        };
        let duration_ms = seconds.saturating_mul(1000);
        let duration = clamp_duration(duration_ms);
        let (target, rtt_ms, path) = match device {
            Some(name) => {
                let target = self.resolve(name)?;
                if target.node_id == self.me() {
                    return Err(err(ErrorCode::InvalidInput, "不能对本机测速"));
                }
                let report = self.probe(&target, ProbeMode::Explicit).await?;
                if !report.online {
                    return Err(err(
                        ErrorCode::Unreachable,
                        format!("{} 不在线", target.name),
                    ));
                }
                (target, report.rtt_ms, report.path)
            }
            None => {
                let list = self.list(agent, ProbeMode::Explicit).await;
                let best = nexus_wire::lowest_rtt_peer(&list)
                    .ok_or_else(|| err(ErrorCode::NotFound, "没有在线的其他设备可以测速"))?;
                let target = self
                    .roster()
                    .and_then(|r| r.device(best.report.node_id).cloned())
                    .ok_or_else(|| {
                        err(
                            ErrorCode::UnknownNode,
                            format!("不认识节点 {}", best.report.name),
                        )
                    })?;
                (target, best.report.rtt_ms, best.report.path)
            }
        };
        let body = Request::SpeedTest { duration_ms };
        let mut stream = match self.open_stream(&target, body.clone(), agent).await {
            Ok(stream) => stream,
            Err(OpenError::StaleRoster) => {
                self.push_roster(target.node_id)
                    .await
                    .map_err(|e| err(ErrorCode::Unreachable, e.to_string()))?;
                self.open_stream(&target, body, agent)
                    .await
                    .map_err(|e| open_error(&target.name, e))?
            }
            Err(e) => return Err(open_error(&target.name, e)),
        };
        let limit = duration + GRACE;
        let (down_bytes, down) = match tokio::time::timeout(limit, receive(&mut stream)).await {
            Ok(Ok(r)) => r,
            _ => return Err(lost("下载")),
        };
        if !matches!(
            tokio::time::timeout(limit, send_for(&mut stream, duration)).await,
            Ok(Ok(()))
        ) {
            return Err(lost("上传"));
        }
        let (up_bytes, up_us) = match tokio::time::timeout(limit, read_response(&mut stream)).await
        {
            Ok(Ok(Response::SpeedTestReceived { bytes, elapsed_us })) => (bytes, elapsed_us),
            Ok(Ok(Response::Error(e))) => return Err(e),
            Ok(Ok(other)) => {
                return Err(err(
                    ErrorCode::Internal,
                    format!("对方的回应无法理解：{other:?}"),
                ))
            }
            _ => return Err(lost("上传")),
        };
        let _ = stream.shutdown().await;
        drain(&mut stream).await;
        Ok(CtlResponse::SpeedTest(SpeedTestReport {
            device: target.name,
            path,
            rtt_ms,
            down_bytes,
            down_ms: u64::try_from(down.as_millis()).unwrap_or(u64::MAX),
            up_bytes,
            up_ms: up_us / 1000,
        }))
    }
}

#[cfg(test)]
mod tests {
    // covers: R196
    use super::*;

    // FP-R196-05：对端按 1–10 秒处理。
    #[test]
    fn duration_is_clamped_to_one_to_ten_seconds() {
        assert_eq!(clamp_duration(0), Duration::from_secs(1));
        assert_eq!(clamp_duration(500), Duration::from_secs(1));
        assert_eq!(clamp_duration(4_000), Duration::from_secs(4));
        assert_eq!(clamp_duration(30_000), Duration::from_secs(10));
        assert_eq!(clamp_duration(u32::MAX), Duration::from_secs(10));
    }

    // FP-R196-06：旧对端回应「不认识」时说清楚。
    #[test]
    fn old_peer_is_reported_as_too_old() {
        let old = OpenError::Remote(err(
            ErrorCode::UnsupportedVersion,
            "home 的版本较旧（协议 19.28），不认识这个请求",
        ));
        let e = open_error("home", old);
        assert_eq!(e.code, ErrorCode::UnsupportedVersion);
        assert_eq!(e.message, TOO_OLD);
        let busy = open_error(
            "home",
            OpenError::Remote(err(
                ErrorCode::InvalidState,
                "home 正在进行另一次测速，请稍后再试",
            )),
        );
        assert!(busy.message.contains("正在进行另一次测速"));
        let io = open_error(
            "home",
            OpenError::Io(io::Error::new(io::ErrorKind::TimedOut, "超时")),
        );
        assert_eq!(io.code, ErrorCode::Unreachable);
        assert!(io.message.contains("home"));
    }

    #[test]
    fn only_one_slot_at_a_time() {
        let busy = Rc::new(Cell::new(false));
        let first = SpeedSlot::take(&busy).expect("第一次拿得到");
        assert!(SpeedSlot::take(&busy).is_none());
        drop(first);
        assert!(SpeedSlot::take(&busy).is_some());
        assert!(!busy.get(), "占位释放后空闲");
    }

    // 接收方计时：不含第一帧，结束帧之后停止。
    #[tokio::test]
    async fn receiver_counts_bytes_after_the_first_frame() {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let sender = tokio::spawn(async move {
            send_for(&mut a, Duration::from_millis(20)).await.unwrap();
            a
        });
        let (bytes, elapsed) = receive(&mut b).await.unwrap();
        let _ = sender.await.unwrap();
        let body = (SPEED_TEST_CHUNK + 3) as u64;
        assert!(bytes > 0, "收到了数据");
        assert_eq!(bytes % body, 0, "按整帧计数（不含第一帧）");
        assert!(elapsed <= Duration::from_secs(5), "{elapsed:?}");
    }

    #[tokio::test]
    async fn only_end_frame_means_nothing_measured() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&END_FRAME).await.unwrap();
        assert_eq!(receive(&mut b).await.unwrap(), (0, Duration::ZERO));
    }
}
