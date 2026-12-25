use crate::hashing::shannon_entropy;

// packer section names we see alot in windows exes not an auto hit since legit apps use upx too
const PACKER_SECTIONS: &[&[u8]] = &[
    b"UPX0",
    b"UPX1",
    b"UPX2",
    b".aspack",
    b".adata",
    b".vmp",
    b".vmp0",
    b".vmp1",
    b"Themida",
    b".themida",
    b".petite",
    b"FSG!",
    b".enigma",
];

const SECTION_HEADER_SIZE: usize = 40;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct PeInfo {
    pub is_pe: i32,
    pub is_64bit: i32,
    pub num_sections: u32,
    pub entry_point: u64,
    pub packer_sections: u32,
    pub max_section_entropy: f64,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let bytes = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let bytes = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

// quick dos to nt to section check safe on just first few kb entropy only counts bytes we actualy read
pub fn inspect_pe(data: &[u8]) -> PeInfo {
    let mut info = PeInfo::default();

    if data.len() < 64 || data[0] != b'M' || data[1] != b'Z' {
        return info;
    }

    // e_lfanew sits at 0x3c in dos header
    let pe_off = match read_u32_le(data, 0x3C) {
        Some(v) => v as usize,
        None => return info,
    };

    let pe_sig = match pe_off.checked_add(4).and_then(|end| data.get(pe_off..end)) {
        Some(s) => s,
        None => return info,
    };
    if pe_sig != b"PE\0\0" {
        return info;
    }

    info.is_pe = 1;

    let file_hdr = pe_off + 4;
    let num_sections = match read_u16_le(data, file_hdr + 2) {
        Some(v) => v as usize,
        None => return info,
    };
    let opt_size = match read_u16_le(data, file_hdr + 16) {
        Some(v) => v as usize,
        None => return info,
    };
    info.num_sections = num_sections as u32;

    let opt_hdr = file_hdr + 20;
    if opt_size >= 2 {
        if let Some(magic) = read_u16_le(data, opt_hdr) {
            info.is_64bit = if magic == 0x20B { 1 } else { 0 };
        }
    }
    // entry point offset is +16 in optional header for both 32 and 64 bit weirdly enough
    if opt_size >= 20 {
        if let Some(ep) = read_u32_le(data, opt_hdr + 16) {
            info.entry_point = ep as u64;
        }
    }

    let sec_table = match opt_hdr.checked_add(opt_size) {
        Some(off) => off,
        None => return info,
    };

    let mut packer_hits = 0u32;
    let mut max_ent = 0.0f64;

    for i in 0..num_sections {
        let sh = match sec_table.checked_add(i * SECTION_HEADER_SIZE) {
            Some(off) => off,
            None => break,
        };
        if sh.checked_add(SECTION_HEADER_SIZE).map_or(true, |e| e > data.len()) {
            break;
        }

        let raw_name = &data[sh..sh + 8];
        let name = match raw_name.iter().position(|&b| b == 0) {
            Some(pos) => &raw_name[..pos],
            None => raw_name,
        };
        if PACKER_SECTIONS.iter().any(|p| name.eq_ignore_ascii_case(p)) {
            packer_hits += 1;
        }

        let size_raw = read_u32_le(data, sh + 16).unwrap_or(0) as usize;
        let ptr_raw = read_u32_le(data, sh + 20).unwrap_or(0) as usize;

        if size_raw > 0 && ptr_raw < data.len() {
            let end = ptr_raw.saturating_add(size_raw).min(data.len());
            if end > ptr_raw {
                let ent = shannon_entropy(&data[ptr_raw..end]);
                if ent > max_ent {
                    max_ent = ent;
                }
            }
        }
    }

    info.packer_sections = packer_hits;
    info.max_section_entropy = max_ent;
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fake_pe(section_name: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3C] = 0x80; // fake e_lfanew offset 128

        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        // 1 section only keepin it simple
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        // optional header size just big enuf for the test
        buf[0x94..0x96].copy_from_slice(&0x70u16.to_le_bytes());

        // pe32+ magic 0x20b and fake entry point 0x1000
        let opt = 0x84 + 20;
        buf[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());

        // fake section header right after optional header
        let sh = opt + 0x70;
        let len = section_name.len().min(8);
        buf[sh..sh + len].copy_from_slice(&section_name[..len]);
        buf[sh + 16..sh + 20].copy_from_slice(&64u32.to_le_bytes()); // raw size
        buf[sh + 20..sh + 24].copy_from_slice(&0x180u32.to_le_bytes()); // raw ptr

        // randomish bytes at 0x180 so entropy isnt zero
        for (idx, byte) in buf[0x180..0x1C0].iter_mut().enumerate() {
            *byte = (idx as u8).wrapping_mul(4);
        }
        buf
    }

    #[test]
    fn non_pe_and_short_buffers() {
        assert_eq!(inspect_pe(b"").is_pe, 0);
        assert_eq!(inspect_pe(b"just plain text").is_pe, 0);
    }

    #[test]
    fn bad_lfanew_does_not_panic() {
        let mut buf = vec![0u8; 64];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(inspect_pe(&buf).is_pe, 0);
    }

    #[test]
    fn detects_pe64_and_upx_section() {
        let data = make_fake_pe(b"UPX0");
        let info = inspect_pe(&data);
        assert_eq!(info.is_pe, 1);
        assert_eq!(info.is_64bit, 1);
        assert_eq!(info.num_sections, 1);
        assert_eq!(info.entry_point, 0x1000);
        assert_eq!(info.packer_sections, 1);
        assert!(info.max_section_entropy > 5.0);
    }
}
