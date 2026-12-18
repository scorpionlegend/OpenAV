//! Hand-built binary headers used by analyzer tests.
//!
//! Fixtures are deliberately minimal but structurally valid, so parser tests
//! do not depend on external sample files.

const PE_OFFSET: usize = 0x40;
const PE_OPTIONAL_SIZE: usize = 0xe0;
const PE_RAW_BASE: usize = 0x200;
const PE_RAW_SIZE: usize = 0x1000;

pub(crate) fn pe_executable() -> Vec<u8> {
    let section_table = PE_OFFSET + 4 + 20 + PE_OPTIONAL_SIZE;
    let mut data = vec![0u8; PE_RAW_BASE + PE_RAW_SIZE * 3];

    data[..2].copy_from_slice(b"MZ");
    data[0x3c..0x40].copy_from_slice(&(PE_OFFSET as u32).to_le_bytes());
    data[PE_OFFSET..PE_OFFSET + 4].copy_from_slice(b"PE\0\0");

    let coff = PE_OFFSET + 4;
    data[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    data[coff + 2..coff + 4].copy_from_slice(&3u16.to_le_bytes());
    data[coff + 16..coff + 18].copy_from_slice(&(PE_OPTIONAL_SIZE as u16).to_le_bytes());
    data[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

    let optional = PE_OFFSET + 24;
    data[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    data[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    data[optional + 24..optional + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    data[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes());

    write_pe_section(
        &mut data,
        section_table,
        ".text",
        0x1000,
        PE_RAW_BASE,
        0x6000_0020,
    );
    write_pe_section(
        &mut data,
        section_table + 40,
        ".data",
        0x2000,
        PE_RAW_BASE + PE_RAW_SIZE,
        0xc000_0040,
    );
    write_pe_section(
        &mut data,
        section_table + 80,
        ".evil",
        0x3000,
        PE_RAW_BASE + PE_RAW_SIZE * 2,
        0xe000_0020,
    );

    for (index, byte) in data[PE_RAW_BASE..PE_RAW_BASE + PE_RAW_SIZE]
        .iter_mut()
        .enumerate()
    {
        *byte = (index % 7) as u8;
    }
    for (index, byte) in data[PE_RAW_BASE + PE_RAW_SIZE..PE_RAW_BASE + PE_RAW_SIZE * 2]
        .iter_mut()
        .enumerate()
    {
        *byte = (index % 11) as u8;
    }
    for (index, byte) in data[PE_RAW_BASE + PE_RAW_SIZE * 2..PE_RAW_BASE + PE_RAW_SIZE * 3]
        .iter_mut()
        .enumerate()
    {
        *byte = (index % 256) as u8;
    }

    data
}

fn write_pe_section(
    data: &mut [u8],
    offset: usize,
    name: &str,
    virtual_address: u32,
    raw_pointer: usize,
    characteristics: u32,
) {
    let name_bytes = name.as_bytes();
    data[offset..offset + name_bytes.len()].copy_from_slice(name_bytes);
    data[offset + 8..offset + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    data[offset + 12..offset + 16].copy_from_slice(&virtual_address.to_le_bytes());
    data[offset + 16..offset + 20].copy_from_slice(&(PE_RAW_SIZE as u32).to_le_bytes());
    data[offset + 20..offset + 24].copy_from_slice(&(raw_pointer as u32).to_le_bytes());
    data[offset + 36..offset + 40].copy_from_slice(&characteristics.to_le_bytes());
}

pub(crate) fn elf64_with_wx_segments() -> Vec<u8> {
    let program_offset = 64usize;
    let entry_size = 56usize;
    let mut data = vec![0u8; program_offset + entry_size * 2];

    data[..4].copy_from_slice(b"\x7fELF");
    data[4] = 2; // 64-bit
    data[5] = 1; // little endian
    data[6] = 1; // version
    data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    data[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
    data[32..40].copy_from_slice(&(program_offset as u64).to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[54..56].copy_from_slice(&(entry_size as u16).to_le_bytes());
    data[56..58].copy_from_slice(&2u16.to_le_bytes());

    write_program_header64(&mut data, program_offset, 1, 7, 0x100, 0x100);
    write_program_header64(&mut data, program_offset + entry_size, 0x6474_e551, 7, 0, 0);

    data
}

fn write_program_header64(
    data: &mut [u8],
    offset: usize,
    kind: u32,
    flags: u32,
    file_size: u64,
    memory_size: u64,
) {
    data[offset..offset + 4].copy_from_slice(&kind.to_le_bytes());
    data[offset + 4..offset + 8].copy_from_slice(&flags.to_le_bytes());
    data[offset + 16..offset + 24].copy_from_slice(&0x400000u64.to_le_bytes());
    data[offset + 32..offset + 40].copy_from_slice(&file_size.to_le_bytes());
    data[offset + 40..offset + 48].copy_from_slice(&memory_size.to_le_bytes());
}

pub(crate) fn macho64(n_commands: u32, size_of_commands: u32) -> Vec<u8> {
    let mut data = vec![0u8; 32];
    data[..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    data[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // ARM64
    data[8..12].copy_from_slice(&0u32.to_le_bytes());
    data[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    data[16..20].copy_from_slice(&n_commands.to_le_bytes());
    data[20..24].copy_from_slice(&size_of_commands.to_le_bytes());
    data
}

/// A thin 64-bit Mach-O with one `__TEXT` segment command.
pub(crate) fn macho64_with_segment(init_protection: u32) -> Vec<u8> {
    let mut data = vec![0u8; 32 + 72];
    data[..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    data[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // ARM64
    data[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    data[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
    data[20..24].copy_from_slice(&72u32.to_le_bytes()); // sizeofcmds

    let base = 32;
    data[base..base + 4].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    data[base + 4..base + 8].copy_from_slice(&72u32.to_le_bytes());
    data[base + 8..base + 14].copy_from_slice(b"__TEXT");
    data[base + 24..base + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    data[base + 32..base + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    data[base + 48..base + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    data[base + 56..base + 60].copy_from_slice(&7u32.to_le_bytes()); // maxprot
    data[base + 60..base + 64].copy_from_slice(&init_protection.to_le_bytes());
    data
}

pub(crate) fn macho_fat(architectures: u32) -> Vec<u8> {
    let mut data = vec![0u8; 8 + 20 * architectures as usize];
    data[..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
    data[4..8].copy_from_slice(&architectures.to_be_bytes());
    data
}

/// A PE with one import library (`KERNEL32.dll`) importing `VirtualAllocEx`,
/// stored in the existing `.data` section.
pub(crate) fn pe_with_suspicious_import() -> Vec<u8> {
    let mut data = pe_executable();
    let optional = PE_OFFSET + 24;

    // NumberOfRvaAndSizes plus the import directory entry (index 1).
    data[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
    let import_directory = optional + 112 + 8;
    data[import_directory..import_directory + 4].copy_from_slice(&0x2000u32.to_le_bytes());
    data[import_directory + 4..import_directory + 8].copy_from_slice(&0x80u32.to_le_bytes());

    let base = PE_RAW_BASE + PE_RAW_SIZE;
    data[base..base + 0x80].fill(0);

    let write_u32 = |data: &mut [u8], offset: usize, value: u32| {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    // Import descriptor: OriginalFirstThunk, Name, FirstThunk.
    write_u32(&mut data, base, 0x2028);
    write_u32(&mut data, base + 12, 0x2048);
    write_u32(&mut data, base + 16, 0x2038);
    // Lookup table and IAT, one entry each plus terminators.
    data[base + 0x28..base + 0x30].copy_from_slice(&0x2060u64.to_le_bytes());
    data[base + 0x38..base + 0x40].copy_from_slice(&0x2060u64.to_le_bytes());
    // DLL name and hint/name entry.
    data[base + 0x48..base + 0x55].copy_from_slice(b"KERNEL32.dll\0");
    data[base + 0x62..base + 0x71].copy_from_slice(b"VirtualAllocEx\0");

    data
}
