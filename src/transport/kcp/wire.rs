//! Xray-core v25.12.8 mKCP, header none and no seed.
//! Reference commit: 81f8f398c7b2b845853b1e85087c6122acc6db0b.
//! The checksum/XOR wrapper is not cryptographic authentication or encryption.

pub(super) const ACK: u8 = 0;
pub(super) const DATA: u8 = 1;
pub(super) const TERMINATE: u8 = 2;
pub(super) const PING: u8 = 3;
pub(super) const CLOSE: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Segment {
    Data {
        conv: u16,
        option: u8,
        timestamp: u32,
        number: u32,
        sending_next: u32,
        payload: Vec<u8>,
    },
    Ack {
        conv: u16,
        option: u8,
        receiving_window: u32,
        receiving_next: u32,
        timestamp: u32,
        numbers: Vec<u32>,
    },
    Command {
        conv: u16,
        option: u8,
        command: u8,
        sending_next: u32,
        receiving_next: u32,
        peer_rto: u32,
    },
}

impl Segment {
    pub(super) fn conv(&self) -> u16 {
        match self {
            Self::Data { conv, .. } | Self::Ack { conv, .. } | Self::Command { conv, .. } => *conv,
        }
    }

    pub(super) fn option(&self) -> u8 {
        match self {
            Self::Data { option, .. } | Self::Ack { option, .. } | Self::Command { option, .. } => *option,
        }
    }

    /// Encode one segment, including the legacy six-byte packet protection.
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut plain = self.conv().to_be_bytes().to_vec();
        plain.push(match self {
            Self::Data { .. } => DATA,
            Self::Ack { .. } => ACK,
            Self::Command { command, .. } => *command,
        });
        plain.push(self.option());
        match self {
            Self::Data {
                timestamp,
                number,
                sending_next,
                payload,
                ..
            } => {
                assert!(!payload.is_empty() && payload.len() <= u16::MAX as usize - 18);
                for value in [timestamp, number, sending_next] {
                    plain.extend(value.to_be_bytes());
                }
                plain.extend((payload.len() as u16).to_be_bytes());
                plain.extend(payload);
            }
            Self::Ack {
                receiving_window,
                receiving_next,
                timestamp,
                numbers,
                ..
            } => {
                assert!(numbers.len() <= u8::MAX as usize);
                for value in [receiving_window, receiving_next, timestamp] {
                    plain.extend(value.to_be_bytes());
                }
                plain.push(numbers.len() as u8);
                for value in numbers {
                    plain.extend(value.to_be_bytes());
                }
            }
            Self::Command {
                command,
                sending_next,
                receiving_next,
                peer_rto,
                ..
            } => {
                assert!(matches!(*command, PING | TERMINATE));
                for value in [sending_next, receiving_next, peer_rto] {
                    plain.extend(value.to_be_bytes());
                }
            }
        }
        protect(&plain)
    }
}

fn checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0x811c9dc5_u32, |hash, byte| (hash ^ u32::from(*byte)).wrapping_mul(0x01000193))
}

fn protect(plain: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 4];
    packet.extend((plain.len() as u16).to_be_bytes());
    packet.extend(plain);
    let hash = checksum(&packet[4..]);
    packet[..4].copy_from_slice(&hash.to_be_bytes());
    // Upstream pads to a word boundary for its assembly implementation, then
    // truncates again. Padding cannot affect any transmitted prefix byte.
    for i in 4..packet.len() {
        packet[i] ^= packet[i - 4];
    }
    packet
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let value = bytes.get(..N)?.try_into().ok()?;
    *bytes = &bytes[N..];
    Some(value)
}

fn read_u32(bytes: &mut &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(take(bytes)?))
}

/// Reject the entire datagram on malformed protection, segments or trailing bytes.
/// Unlike upstream's permissive prefix parser, no valid prefix is accepted alone.
pub(super) fn decode(packet: &[u8]) -> Option<Vec<Segment>> {
    if packet.len() <= 6 || packet.len() - 6 > u16::MAX as usize {
        return None;
    }
    let mut plain = packet.to_vec();
    for i in (4..plain.len()).rev() {
        plain[i] ^= plain[i - 4];
    }
    if u32::from_be_bytes(plain[..4].try_into().ok()?) != checksum(&plain[4..])
        || usize::from(u16::from_be_bytes(plain[4..6].try_into().ok()?)) != plain.len() - 6
    {
        return None;
    }
    let mut bytes = &plain[6..];
    let mut segments = Vec::new();
    while !bytes.is_empty() {
        let conv = u16::from_be_bytes(take(&mut bytes)?);
        let [command, option] = take(&mut bytes)?;
        let segment = match command {
            DATA => {
                let timestamp = read_u32(&mut bytes)?;
                let number = read_u32(&mut bytes)?;
                let sending_next = read_u32(&mut bytes)?;
                let length = usize::from(u16::from_be_bytes(take(&mut bytes)?));
                // Upstream DataSegment.parse requires at least one payload byte.
                if length == 0 {
                    return None;
                }
                let payload = bytes.get(..length)?.to_vec();
                bytes = &bytes[length..];
                Segment::Data {
                    conv,
                    option,
                    timestamp,
                    number,
                    sending_next,
                    payload,
                }
            }
            ACK => {
                let receiving_window = read_u32(&mut bytes)?;
                let receiving_next = read_u32(&mut bytes)?;
                let timestamp = read_u32(&mut bytes)?;
                let [count] = take(&mut bytes)?;
                let mut numbers = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    numbers.push(read_u32(&mut bytes)?);
                }
                Segment::Ack {
                    conv,
                    option,
                    receiving_window,
                    receiving_next,
                    timestamp,
                    numbers,
                }
            }
            PING | TERMINATE => Segment::Command {
                conv,
                option,
                command,
                sending_next: read_u32(&mut bytes)?,
                receiving_next: read_u32(&mut bytes)?,
                peer_rto: read_u32(&mut bytes)?,
            },
            _ => return None,
        };
        segments.push(segment);
    }
    Some(segments)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn matches_fixed_wire_vectors() {
        let fixtures = [
            "data3 123401000102030400000005000000020003616263 7cfd1e1b7ce80c2f7de80d2d7eec0d2d7ee90d2d7eeb0d2e1f896e",
            "ack 0001000000000002000000030000000a050000000100000003000000050000000700000009 0f13fb6c0f36fb6d0f36fb6d0f34fb6d0f37fb6d0f3dfe6d0f3dff6d0f3dfc6d0f3df96d0f3dfe6d0f3df7",
            "ping-close 000103010000000b0000000d0000000f 19c4ae2119d4ae201ad5ae201adeae201ad3ae201adc",
        ];
        for line in fixtures {
            let fields: Vec<_> = line.split_whitespace().collect();
            let plain = unhex(fields[1]);
            let protected = unhex(fields[2]);
            assert_eq!(protect(&plain), protected, "{}", fields[0]);
            let segments = decode(&protected).unwrap();
            match fields[0] {
                "data3" => assert_eq!(
                    segments,
                    vec![Segment::Data {
                        conv: 0x1234,
                        option: 0,
                        timestamp: 0x01020304,
                        number: 5,
                        sending_next: 2,
                        payload: b"abc".to_vec(),
                    }]
                ),
                "ack" => assert_eq!(
                    segments,
                    vec![Segment::Ack {
                        conv: 1,
                        option: 0,
                        receiving_window: 2,
                        receiving_next: 3,
                        timestamp: 10,
                        numbers: vec![1, 3, 5, 7, 9],
                    }]
                ),
                "ping-close" => assert_eq!(
                    segments,
                    vec![Segment::Command {
                        conv: 1,
                        option: CLOSE,
                        command: PING,
                        sending_next: 11,
                        receiving_next: 13,
                        peer_rto: 15,
                    }]
                ),
                _ => {}
            }
            if segments.len() == 1 {
                assert_eq!(segments[0].encode(), protected, "{}", fields[0]);
            }
        }
    }

    #[test]
    fn rejects_corruption_truncation_and_malformed_segments() {
        let segment = Segment::Command {
            conv: 1,
            option: CLOSE,
            command: PING,
            sending_next: 11,
            receiving_next: 13,
            peer_rto: 15,
        };
        let packet = segment.encode();
        for length in 0..packet.len() {
            assert!(decode(&packet[..length]).is_none());
        }
        for index in 0..packet.len() {
            let mut corrupt = packet.clone();
            corrupt[index] ^= 1;
            assert!(decode(&corrupt).is_none());
        }
        for plain in [vec![0, 1, 255, 0], vec![0, 1, DATA, 0], vec![0, 1, ACK, 0]] {
            assert!(decode(&protect(&plain)).is_none());
        }
        let mut plain = vec![0, 1, PING, 0];
        plain.extend([0; 12]);
        plain.push(0);
        assert!(decode(&protect(&plain)).is_none());
    }
}
