//! Big-endian (network order, most significant bit first) bit access.

/// The largest value a field of `bits` bits can hold.
pub(crate) fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Read `bits` bits (1..=64) starting at `bit_off`. `None` if they run past the end of `data`.
pub(crate) fn read_bits(data: &[u8], bit_off: usize, bits: u32) -> Option<u64> {
    let end = bit_off.checked_add(bits as usize)?;
    if bits == 0 || bits > 64 || end > data.len().checked_mul(8)? {
        return None;
    }
    let mut v: u64 = 0;
    for i in bit_off..end {
        let bit = (data[i / 8] >> (7 - (i % 8))) & 1;
        v = (v << 1) | u64::from(bit);
    }
    Some(v)
}

/// Write the low `bits` bits of `value` at `bit_off`, growing `buf` with zeros as needed.
pub(crate) fn write_bits(buf: &mut Vec<u8>, bit_off: usize, bits: u32, value: u64) {
    let end = bit_off + bits as usize;
    let need = end.div_ceil(8);
    if buf.len() < need {
        buf.resize(need, 0);
    }
    for k in 0..bits as usize {
        let i = bit_off + k;
        let bit = (value >> (bits as usize - 1 - k)) & 1;
        let m = 1u8 << (7 - (i % 8));
        if bit == 1 {
            buf[i / 8] |= m;
        } else {
            buf[i / 8] &= !m;
        }
    }
}

/// RFC 1071 Internet checksum (ones'-complement of the ones'-complement sum of 16-bit words; an
/// odd trailing byte is padded with zero).
pub(crate) fn internet_checksum(parts: &[&[u8]]) -> u16 {
    // u64 cannot overflow: it would take 2^48 words, far beyond any frame.
    let mut sum: u64 = 0;
    let mut carry: Option<u8> = None;
    for part in parts {
        for &b in *part {
            match carry.take() {
                Some(hi) => sum += u64::from(u16::from_be_bytes([hi, b])),
                None => carry = Some(b),
            }
        }
    }
    if let Some(hi) = carry {
        sum += u64::from(u16::from_be_bytes([hi, 0]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_round_trip_at_odd_offsets() {
        let mut buf = Vec::new();
        write_bits(&mut buf, 3, 13, 0x1abc);
        assert_eq!(read_bits(&buf, 3, 13), Some(0x1abc));
        write_bits(&mut buf, 0, 3, 0b101);
        assert_eq!(read_bits(&buf, 0, 3), Some(0b101));
        assert_eq!(read_bits(&buf, 3, 13), Some(0x1abc));
        assert_eq!(read_bits(&buf, 0, 17), None);
    }

    #[test]
    fn rfc1071_example() {
        // RFC 1071 §3 example words 0001 f203 f4f5 f6f7 sum to 0xddf2 → checksum 0x220d.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&[&data]), 0x220d);
        // Split across parts at an odd boundary gives the same answer.
        assert_eq!(internet_checksum(&[&data[..3], &data[3..]]), 0x220d);
    }
}
