//! Structural payload validators (§4.4). They run on the exact bytes already in RAM
//! after the length and SHA-256 checks, never on a second read from disk.

use sbm_protocol::UiBundleConfig;
use sbm_types::{ComponentArch, PayloadFormat, SbmErrorCode};

use crate::VerifyError;
use crate::json::parse_strict_json;

pub const PE_MACHINE_X86_64: u16 = 0x8664;
pub const PE_MACHINE_AARCH64: u16 = 0xAA64;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;

const QOI_MIN: usize = 22;
const QOI_MAX: usize = 256 * 1024;
const QOI_END: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 1];

fn bad(reason: &'static str) -> VerifyError {
    VerifyError::new(SbmErrorCode::InvalidSchema, reason)
}

fn u16_le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_le(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// Validate `payload` for `format`, built for `arch`.
pub fn validate_payload(
    format: PayloadFormat,
    arch: ComponentArch,
    payload: &[u8],
) -> Result<(), VerifyError> {
    match format {
        PayloadFormat::PeEfi => validate_pe_efi(payload, arch),
        PayloadFormat::ElfStaticMusl => validate_elf_static_musl(payload, arch),
        PayloadFormat::JsonBundle => validate_json_bundle(payload).map(|_| ()),
        PayloadFormat::QoiImage => validate_qoi(payload),
    }
}

// ----------------------------------------------------------------------------
// PE32+ EFI application
// ----------------------------------------------------------------------------

/// Offsets of the PE32+ headers inside `bytes`, after bounds checks.
struct PeHeaders {
    machine: u16,
    optional_start: usize,
    optional_size: usize,
}

fn pe_headers(bytes: &[u8]) -> Option<PeHeaders> {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return None;
    }
    let pe = u32_le(bytes, 0x3c)? as usize;
    if bytes.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let coff = pe.checked_add(4)?;
    let machine = u16_le(bytes, coff)?;
    let optional_size = u16_le(bytes, coff + 16)? as usize;
    Some(PeHeaders {
        machine,
        optional_start: coff.checked_add(20)?,
        optional_size,
    })
}

/// Bounded COFF/optional/section header check of a PE32+ EFI application.
/// Returns the COFF `Machine`. Same rules as `sbm-boot::pe::efi_application_machine`.
pub fn efi_application_machine(bytes: &[u8]) -> Option<u16> {
    let headers = pe_headers(bytes)?;
    let coff = headers.optional_start - 20;
    let sections = u16_le(bytes, coff + 2)? as usize;
    let characteristics = u16_le(bytes, coff + 18)?;
    // IMAGE_FILE_EXECUTABLE_IMAGE, 1..=96 sections, room for Subsystem.
    if !(1..=96).contains(&sections) || headers.optional_size < 70 || characteristics & 2 == 0 {
        return None;
    }
    let section_start = headers.optional_start.checked_add(headers.optional_size)?;
    let optional = bytes.get(headers.optional_start..section_start)?;
    // PE32+ magic 0x20b and IMAGE_SUBSYSTEM_EFI_APPLICATION (10).
    if optional[0..2] != [0x0b, 0x02] || optional[68..70] != [10, 0] {
        return None;
    }
    let section_end = section_start.checked_add(sections.checked_mul(40)?)?;
    let size_of_headers = u64::from(u32_le(optional, 60)?);
    let file_size = bytes.len() as u64;
    if section_end as u64 > size_of_headers || size_of_headers > file_size {
        return None;
    }
    for section in bytes.get(section_start..section_end)?.as_chunks::<40>().0 {
        let size = u64::from(u32_le(section, 16)?);
        let offset = u64::from(u32_le(section, 20)?);
        if size != 0 && (offset < size_of_headers || offset.checked_add(size)? > file_size) {
            return None;
        }
    }
    Some(headers.machine)
}

/// Exact PE machine for a component architecture.
pub fn pe_machine_for(arch: ComponentArch) -> Option<u16> {
    match arch {
        ComponentArch::X86_64 => Some(PE_MACHINE_X86_64),
        ComponentArch::Aarch64 => Some(PE_MACHINE_AARCH64),
        ComponentArch::Any => None,
    }
}

pub fn validate_pe_efi(bytes: &[u8], arch: ComponentArch) -> Result<(), VerifyError> {
    let want = pe_machine_for(arch).ok_or_else(|| bad("pe_efi requires a concrete arch"))?;
    match efi_application_machine(bytes) {
        Some(machine) if machine == want => Ok(()),
        Some(_) => Err(bad("pe machine does not match arch")),
        None => Err(bad("not a pe32+ efi application")),
    }
}

/// Whether the PE32+ security data directory (index 4) points at a non-empty
/// Authenticode blob inside the file. Firmware still verifies the signature itself.
pub fn pe_has_authenticode_sig(bytes: &[u8]) -> bool {
    let Some(headers) = pe_headers(bytes) else {
        return false;
    };
    let optional_end = match headers.optional_start.checked_add(headers.optional_size) {
        Some(end) if end <= bytes.len() => end,
        _ => return false,
    };
    let Some(optional) = bytes.get(headers.optional_start..optional_end) else {
        return false;
    };
    if optional.len() < 112 || optional[0..2] != [0x0b, 0x02] {
        return false;
    }
    let Some(count) = u32_le(optional, 108) else {
        return false;
    };
    // DataDirectory[4] = IMAGE_DIRECTORY_ENTRY_SECURITY at 112 + 4 * 8.
    if count < 5 {
        return false;
    }
    let (Some(offset), Some(size)) = (u32_le(optional, 144), u32_le(optional, 148)) else {
        return false;
    };
    offset != 0
        && size != 0
        && u64::from(offset)
            .checked_add(u64::from(size))
            .is_some_and(|end| end <= bytes.len() as u64)
}

// ----------------------------------------------------------------------------
// Static ELF64 (musl)
// ----------------------------------------------------------------------------

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PF_X: u32 = 1;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;

pub fn validate_elf_static_musl(bytes: &[u8], arch: ComponentArch) -> Result<(), VerifyError> {
    let want = match arch {
        ComponentArch::X86_64 => EM_X86_64,
        ComponentArch::Aarch64 => EM_AARCH64,
        ComponentArch::Any => return Err(bad("elf requires a concrete arch")),
    };
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return Err(bad("missing elf magic"));
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        return Err(bad("elf must be 64-bit little-endian"));
    }
    let header = |at| u16_le(bytes, at).ok_or_else(|| bad("truncated elf header"));
    let e_type = header(16)?;
    if !matches!(e_type, 2 | 3) {
        return Err(bad("elf must be ET_EXEC or ET_DYN"));
    }
    if header(18)? != want {
        return Err(bad("elf machine does not match arch"));
    }
    if u64_le(bytes, 24) == Some(0) {
        return Err(bad("elf entry point is zero"));
    }
    let phoff = u64_le(bytes, 32).ok_or_else(|| bad("truncated elf header"))?;
    let phentsize = u64::from(header(54)?);
    let phnum = u64::from(header(56)?);
    if phentsize < 56 || phnum == 0 || phnum == 0xffff {
        return Err(bad("invalid elf program header table"));
    }
    let table_end = phnum
        .checked_mul(phentsize)
        .and_then(|n| n.checked_add(phoff))
        .ok_or_else(|| bad("elf program headers overflow"))?;
    if table_end > bytes.len() as u64 {
        return Err(bad("elf program headers out of bounds"));
    }
    let mut executable_load = false;
    for index in 0..phnum {
        let at = (phoff + index * phentsize) as usize;
        let p_type = u32_le(bytes, at).ok_or_else(|| bad("truncated program header"))?;
        let p_flags = u32_le(bytes, at + 4).ok_or_else(|| bad("truncated program header"))?;
        match p_type {
            PT_LOAD if p_flags & PF_X != 0 => executable_load = true,
            PT_INTERP => return Err(bad("elf has PT_INTERP (dynamically linked)")),
            PT_DYNAMIC => {
                let offset =
                    u64_le(bytes, at + 8).ok_or_else(|| bad("truncated program header"))?;
                let size = u64_le(bytes, at + 32).ok_or_else(|| bad("truncated program header"))?;
                let end = offset
                    .checked_add(size)
                    .filter(|&end| end <= bytes.len() as u64)
                    .ok_or_else(|| bad("PT_DYNAMIC out of bounds"))?;
                let dynamic = &bytes[offset as usize..end as usize];
                for entry in dynamic.as_chunks::<16>().0 {
                    let tag = u64_le(entry, 0).unwrap_or(DT_NULL);
                    if tag == DT_NULL {
                        break;
                    }
                    if tag == DT_NEEDED {
                        return Err(bad("elf has DT_NEEDED (dynamically linked)"));
                    }
                }
            }
            _ => {}
        }
    }
    if !executable_load {
        return Err(bad("elf has no executable PT_LOAD"));
    }
    Ok(())
}

// ----------------------------------------------------------------------------
// Signed `bundle.json`
// ----------------------------------------------------------------------------

pub fn validate_json_bundle(bytes: &[u8]) -> Result<UiBundleConfig, VerifyError> {
    let bundle: UiBundleConfig = parse_strict_json(bytes, QOI_MAX)?;
    if !matches!(bundle.schema_version.as_str(), "1.0" | "1.1") {
        return Err(bad("unsupported bundle schema_version"));
    }
    Ok(bundle)
}

// ----------------------------------------------------------------------------
// QOI logo
// ----------------------------------------------------------------------------

pub fn validate_qoi(bytes: &[u8]) -> Result<(), VerifyError> {
    if !(QOI_MIN..=QOI_MAX).contains(&bytes.len()) || &bytes[..4] != b"qoif" {
        return Err(bad("not a bounded qoi image"));
    }
    let width = u32::from_be_bytes(bytes[4..8].try_into().unwrap_or_default());
    let height = u32::from_be_bytes(bytes[8..12].try_into().unwrap_or_default());
    if !(1..=1024).contains(&width) || !(1..=1024).contains(&height) {
        return Err(bad("qoi dimensions out of range"));
    }
    if !matches!(bytes[12], 3 | 4) || !matches!(bytes[13], 0 | 1) {
        return Err(bad("qoi channels or colorspace invalid"));
    }
    if bytes[bytes.len() - 8..] != QOI_END {
        return Err(bad("qoi end marker missing"));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod fixtures {
    use alloc::vec;
    use alloc::vec::Vec;

    /// Minimal PE32+ EFI application with one section.
    pub fn pe(machine: u16, authenticode: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c] = 0x80;
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        b[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
        b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        b[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        b[coff + 18..coff + 20].copy_from_slice(&0x22u16.to_le_bytes());
        let opt = coff + 20;
        b[opt..opt + 2].copy_from_slice(&[0x0b, 0x02]);
        b[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        b[opt + 68..opt + 70].copy_from_slice(&10u16.to_le_bytes());
        b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        if authenticode {
            b[opt + 144..opt + 148].copy_from_slice(&0x300u32.to_le_bytes());
            b[opt + 148..opt + 152].copy_from_slice(&0x40u32.to_le_bytes());
        }
        let sec = opt + 240;
        b[sec..sec + 5].copy_from_slice(b".text");
        b[sec + 16..sec + 20].copy_from_slice(&0x100u32.to_le_bytes());
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        b
    }

    /// Minimal static ELF64 with one executable PT_LOAD, and optional extra headers.
    pub fn elf(machine: u16, extra: &[(u32, Option<u64>)]) -> Vec<u8> {
        let phnum = 1 + extra.len();
        let mut b = vec![0u8; 0x400];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[16..18].copy_from_slice(&3u16.to_le_bytes());
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
        let ph = 64;
        b[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        b[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
        for (i, (p_type, dyn_tag)) in extra.iter().enumerate() {
            let at = ph + 56 * (i + 1);
            b[at..at + 4].copy_from_slice(&p_type.to_le_bytes());
            if let Some(tag) = dyn_tag {
                let off = 0x300u64;
                b[at + 8..at + 16].copy_from_slice(&off.to_le_bytes());
                b[at + 32..at + 40].copy_from_slice(&32u64.to_le_bytes());
                b[off as usize..off as usize + 8].copy_from_slice(&tag.to_le_bytes());
            }
        }
        b
    }

    pub fn qoi(width: u32, height: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"qoif");
        b.extend_from_slice(&width.to_be_bytes());
        b.extend_from_slice(&height.to_be_bytes());
        b.extend_from_slice(&[4, 0]);
        b.push(0xfe);
        b.extend_from_slice(&[0, 0, 0, 255]);
        b.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    #[test]
    fn pe_requires_exact_machine_and_efi_subsystem() {
        let x64 = pe(PE_MACHINE_X86_64, false);
        assert!(validate_pe_efi(&x64, ComponentArch::X86_64).is_ok());
        assert!(validate_pe_efi(&x64, ComponentArch::Aarch64).is_err());
        assert!(validate_pe_efi(&x64, ComponentArch::Any).is_err());
        // IA32 and unknown machines are always rejected (no fail-open default).
        assert!(validate_pe_efi(&pe(0x014c, false), ComponentArch::X86_64).is_err());
        let mut console = x64.clone();
        console[0x84 + 20 + 68] = 3;
        assert!(validate_pe_efi(&console, ComponentArch::X86_64).is_err());
        let mut pe32 = x64.clone();
        pe32[0x84 + 20] = 0x0b;
        pe32[0x84 + 21] = 0x01;
        assert!(validate_pe_efi(&pe32, ComponentArch::X86_64).is_err());
        assert!(validate_pe_efi(&x64[..0x150], ComponentArch::X86_64).is_err());
        let mut lfanew = x64.clone();
        lfanew[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(validate_pe_efi(&lfanew, ComponentArch::X86_64).is_err());
    }

    #[test]
    fn authenticode_directory_detection() {
        assert!(!pe_has_authenticode_sig(&pe(PE_MACHINE_X86_64, false)));
        assert!(pe_has_authenticode_sig(&pe(PE_MACHINE_X86_64, true)));
        let mut outside = pe(PE_MACHINE_X86_64, true);
        let at = 0x84 + 20 + 148;
        outside[at..at + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        assert!(!pe_has_authenticode_sig(&outside));
    }

    #[test]
    fn elf_must_be_static() {
        assert!(validate_elf_static_musl(&elf(EM_X86_64, &[]), ComponentArch::X86_64).is_ok());
        assert!(validate_elf_static_musl(&elf(EM_AARCH64, &[]), ComponentArch::Aarch64).is_ok());
        assert!(validate_elf_static_musl(&elf(EM_AARCH64, &[]), ComponentArch::X86_64).is_err());
        assert!(
            validate_elf_static_musl(&elf(EM_X86_64, &[(PT_INTERP, None)]), ComponentArch::X86_64)
                .is_err()
        );
        // static-pie: PT_DYNAMIC without DT_NEEDED is fine.
        assert!(
            validate_elf_static_musl(
                &elf(EM_X86_64, &[(PT_DYNAMIC, Some(7))]),
                ComponentArch::X86_64
            )
            .is_ok()
        );
        assert!(
            validate_elf_static_musl(
                &elf(EM_X86_64, &[(PT_DYNAMIC, Some(DT_NEEDED))]),
                ComponentArch::X86_64
            )
            .is_err()
        );
        let mut no_exec = elf(EM_X86_64, &[]);
        no_exec[64 + 4] = 4;
        assert!(validate_elf_static_musl(&no_exec, ComponentArch::X86_64).is_err());
        let mut huge_phnum = elf(EM_X86_64, &[]);
        huge_phnum[56..58].copy_from_slice(&0x7fffu16.to_le_bytes());
        assert!(validate_elf_static_musl(&huge_phnum, ComponentArch::X86_64).is_err());
    }

    #[test]
    fn qoi_bounds() {
        assert!(validate_qoi(&qoi(16, 16)).is_ok());
        assert!(validate_qoi(&qoi(0, 16)).is_err());
        assert!(validate_qoi(&qoi(2048, 16)).is_err());
        let mut no_end = qoi(16, 16);
        let n = no_end.len();
        no_end[n - 1] = 0;
        assert!(validate_qoi(&no_end).is_err());
        assert!(validate_qoi(b"qoif").is_err());
    }

    #[test]
    fn bundle_rejects_custom_ui_efi_and_duplicates() {
        assert!(
            validate_json_bundle(br#"{"schema_version":"1.1","default_theme":"light"}"#).is_ok()
        );
        assert!(
            validate_json_bundle(br#"{"schema_version":"1.1","custom_ui_efi":"\\EFI\\x.efi"}"#)
                .is_err()
        );
        assert!(validate_json_bundle(br#"{"schema_version":"1.1","ui":"a","ui":"b"}"#).is_err());
        assert!(validate_json_bundle(br#"{"schema_version":"2.0"}"#).is_err());
    }
}
