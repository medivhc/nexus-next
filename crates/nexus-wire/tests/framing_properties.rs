//! R279 配套属性测试：帧头/增量解码器对任意字节不 panic，编码可往返。

use nexus_wire::{body_len, encode, FrameDecoder, MAX_FRAME};
use proptest::prelude::*;

proptest! {
    #[test]
    fn arbitrary_headers_never_panic(header in any::<[u8; 4]>()) {
        let _ = body_len(header);
    }

    #[test]
    fn arbitrary_bytes_never_panic_in_decoder(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut decoder = FrameDecoder::default();
        decoder.push(&bytes);
        let _ = decoder.next_frame::<u64>();
    }

    #[test]
    fn u64_roundtrips_through_frame(value in any::<u64>()) {
        let frame = encode(&value).expect("u64 编码不会超过帧上限");
        let header = [frame[0], frame[1], frame[2], frame[3]];
        let len = body_len(header).expect("刚落盘的帧头必须合法");
        prop_assert!(len <= MAX_FRAME);
        prop_assert_eq!(len, frame.len() - 4);
        let mut decoder = FrameDecoder::default();
        decoder.push(&frame);
        let decoded: Option<u64> = decoder.next_frame().expect("合法帧应能解码");
        prop_assert_eq!(decoded, Some(value));
    }
}
