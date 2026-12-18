//! Bounds-checked little-endian and big-endian integer reads.

pub(crate) fn u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let slice = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

pub(crate) fn u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let slice = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub(crate) fn u64_le(data: &[u8], offset: usize) -> Option<u64> {
    let slice = data.get(offset..offset.checked_add(8)?)?;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    Some(u64::from_le_bytes(bytes))
}

pub(crate) fn u16_be(data: &[u8], offset: usize) -> Option<u16> {
    let slice = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

pub(crate) fn u32_be(data: &[u8], offset: usize) -> Option<u32> {
    let slice = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub(crate) fn u64_be(data: &[u8], offset: usize) -> Option<u64> {
    let slice = data.get(offset..offset.checked_add(8)?)?;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    Some(u64::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::{u16_be, u16_le, u32_le, u64_be, u64_le};

    #[test]
    fn reads_within_bounds() {
        let data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(u16_le(&data, 0), Some(0x0201));
        assert_eq!(u32_le(&data, 0), Some(0x0403_0201));
        assert_eq!(u64_le(&data, 0), Some(0x0807_0605_0403_0201));
        assert_eq!(u64_be(&data, 0), Some(0x0102_0304_0506_0708));
        assert_eq!(u16_be(&data, 0), Some(0x0102));
    }

    #[test]
    fn rejects_out_of_bounds() {
        let data = [0u8; 4];
        assert_eq!(u16_le(&data, 3), None);
        assert_eq!(u32_le(&data, 1), None);
        assert_eq!(u64_le(&data, 0), None);
        assert_eq!(u16_le(&data, usize::MAX), None);
    }
}
