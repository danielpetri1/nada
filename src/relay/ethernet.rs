//! CONNECT-Ethernet carries the destination MAC through the last byte before
//! the FCS, including any VLAN tags (draft-ietf-masque-connect-ethernet §6).

pub const HEADER_LEN: usize = 14;
const TAG_LEN: usize = 4;
pub const MAX_FRAME: usize = u16::MAX as usize + 2 * TAG_LEN;

/// TAP MTU excludes the Ethernet header and VLAN tags. Keep the tags intact
/// and reject truncated headers, truncated reads and oversize payloads.
pub fn is_frame(frame: &[u8], mtu: usize) -> bool {
    if !(HEADER_LEN..=MAX_FRAME).contains(&frame.len()) {
        return false;
    }
    let mut header_len = HEADER_LEN;
    while matches!(
        &frame[header_len - 2..header_len],
        [0x81, 0x00] | [0x88, 0xa8]
    ) {
        header_len += TAG_LEN;
        if header_len > frame.len() {
            return false;
        }
    }
    frame.len() - header_len <= mtu
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_the_payload_mtu_after_complete_vlan_headers() {
        let mut frame = vec![0; HEADER_LEN];
        assert!(!is_frame(&frame[..HEADER_LEN - 1], 1280));
        for tag in [None, Some([0x81, 0x00]), Some([0x88, 0xa8])] {
            if let Some(tag) = tag {
                frame.splice(12..12, [tag[0], tag[1], 0, 7]);
                assert!(!is_frame(&frame[..frame.len() - 1], 1280));
            }
            assert!(is_frame(&frame, 1280));
            let mut full = frame.clone();
            full.extend([0; 1280]);
            assert!(is_frame(&full, 1280));
            assert!(!is_frame(&full, 1279));
        }
        assert!(!is_frame(&vec![0; MAX_FRAME + 1], usize::MAX));
    }
}
