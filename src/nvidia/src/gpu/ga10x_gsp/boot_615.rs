// SPDX-License-Identifier: MIT
//! GA102 bare-metal cold boot. Wire formats are from NVIDIA 615.71.09.
use super::{dma_615::BootAddresses, firmware_615::Firmware, *};
use crate::gpu::{
    gsp_boot::{init_wpr_meta_tu102_with_limit, Tu102WprInputs},
    gsp_rpc::{self as rpc, GmcApiHeader},
};

pub const LOGS: [(&[u8], u64); 8] = [
    (b"LOGINIT", 65536),
    (b"LOGINTR", 65536),
    (b"LOGRM", 65536),
    (b"LOGMNOC", 65536),
    (b"LOGDBG", 65536),
    (b"LOGROOT", 4096),
    (b"LOGRMON", 4096),
    (b"LOGKRNL", 65536),
];

/// Stock release log regions in registration order, followed by the RM arguments.
pub fn write_libos(page: &mut [u8], logs: &[u64; LOGS.len()], rmargs: u64) -> Result<()> {
    if page.len() != GSP_PAGE as usize {
        return Err(Error::BadLayout);
    }
    zero(page);
    for (i, (&addr, &(name, size))) in logs.iter().zip(LOGS.iter()).enumerate() {
        write_libos_arg(page, i, libos_id8(name), addr, size)?;
    }
    write_libos_arg(page, LOGS.len(), libos_id8(b"RMARGS"), rmargs, GSP_PAGE)
}

/// Physical GA102, first cold-boot attempt, default paging and heap policy.
/// GA102 has 256 MiB of pre-scrubbed top FB and no scrubber ucode.
#[inline(never)]
pub fn write_wpr(
    page: &mut [u8],
    layout: &FbLayout,
    fw: &Firmware<'_>,
    dma: &BootAddresses,
) -> Result<u64> {
    let mib = 1 << 20;
    let meta = init_wpr_meta_tu102_with_limit(
        &Tu102WprInputs {
            fb_size: layout.fb_size,
            vga_workspace_offset: Some(layout.vga_addr),
            // In R615 memmgrReadMmuLock_HAL reports no lock on GA102.
            // Only GA100 selects the implementation that reads the lock registers.
            fb_cap_offset: None,
            top_reserved_size: 0,
            frts_size: mib,
            sysmem_addr_of_radix3_elf: dma.image_radix3,
            size_of_radix3_elf: fw.image.len() as u64,
            sysmem_addr_of_bootloader: dma.loader,
            size_of_bootloader: fw.bootloader.image.len() as u64,
            bootloader_code_offset: fw.bootloader.code_offset.into(),
            bootloader_data_offset: fw.bootloader.data_offset.into(),
            bootloader_manifest_offset: fw.bootloader.manifest_offset.into(),
            sysmem_addr_of_signature: dma.signature,
            size_of_signature: align_up(fw.signature.len() as u64, 256),
            non_wpr_heap_size: mib,
            gsp_fw_heap_size: ga102_heap_size(layout.fb_size),
            sysmem_addr_of_crash_report: 0,
            size_of_crash_report: 0,
            vf_partition_count: 0,
            boost_clocks: true,
        },
        Some(256 * mib),
    );
    let meta = meta.as_ref().ok_or(Error::BadLayout)?;
    meta.write_le_bytes(page).ok_or(Error::Truncated)?;
    Ok(meta.frts_offset)
}

const TRANSPORT: usize = rpc::MSG_ELEM_HDR_620_NO_ENC;
const PAYLOAD: usize = TRANSPORT + rpc::GMCAPI_HEADER_BYTES;
pub const MAX_STATIC_INFO: usize = 48 * 1024;

/// GA102 uses DMA bits 46:8. Preserve the reserved upper bits of the high
/// register as in kmemsysProgramSysmemFlushBuffer_GA100. A partial write
/// may expose the allocation even when this function returns an error.
pub fn set_flush_target(
    io: &mut impl crate::gpu::registers::RegisterIo,
    target: Option<u64>,
    observe: impl FnOnce(u32, u32),
) -> core::result::Result<(), nv_rs_abi::NvStatus> {
    let addr = target.unwrap_or(0);
    if target.is_some() && (addr == 0 || addr >= 1 << 47 || !addr.is_multiple_of(GSP_PAGE)) {
        return Err(nv_rs_abi::NvStatus::INVALID_ARGUMENT);
    }
    const HIGH_FIELD: u32 = 0x00ff_ffff;
    let prior = io.read32(NISO_FLUSH_SYSMEM_ADDR_HI)?;
    if prior == u32::MAX || prior & 0xffff_0000 == 0xbadf_0000 {
        return Err(crate::rmapi::status::INVALID_STATE);
    }
    let hi = (addr >> 40) as u32;
    let lo = (addr >> 8) as u32;
    io.write32(NISO_FLUSH_SYSMEM_ADDR_HI, (prior & !HIGH_FIELD) | hi)?;
    io.write32(NISO_FLUSH_SYSMEM_ADDR, lo)?;
    let read_hi = io.read32(NISO_FLUSH_SYSMEM_ADDR_HI)?;
    let read_lo = io.read32(NISO_FLUSH_SYSMEM_ADDR)?;
    observe(read_hi, read_lo);
    if read_hi & HIGH_FIELD != hi || read_lo != lo {
        return Err(crate::rmapi::status::INVALID_STATE);
    }
    Ok(())
}

// NVKV keys have index zero for this physical GPU. Encode only host facts
// available to this diagnostic. Runtime capabilities are opt-in in GMCAPI.
const fn kv(opcode: u64, key: u16, count_or_immediate: u32) -> u64 {
    ((count_or_immediate as u64) << 32) | (opcode << 28) | key as u64
}

#[inline(never)]
pub fn init_request(page: &mut [u8], s: &SystemInfo, sequence: u64) -> Result<()> {
    if page.len() != GSP_PAGE as usize {
        return Err(Error::BadLayout);
    }
    zero(page);
    let mut at = PAYLOAD;
    let mut word = |value| {
        let result = wr64(page, at, value);
        at += 8;
        result
    };
    let pci_id = u32::from(s.device) << 16 | u32::from(s.vendor);
    let ssid = u32::from(s.subsystem_device) << 16 | u32::from(s.subsystem_vendor);
    word(kv(1, 0x0001, 3))?;
    word(u64::from(ssid) << 32 | u64::from(pci_id))?;
    word(s.revision.into())?;
    word(kv(2, 0x1010, 4))?;
    for addr in [s.bar0, s.bar1, s.bar3, s.io] {
        word(addr)?;
    }
    word(kv(2, 0x1020, 1))?;
    word(s.bdf)?;
    word(kv(0, 0x0070, 1))?; // HOST_ARCH_X86_64
    word(kv(0, 0x0071, 1))?; // HOST_OS_TYPE_UNIX
    word(kv(1, 0x0010, 2))?;
    word(u64::from(s.pci_config_mirror_size) << 32 | u64::from(s.pci_config_mirror_base))?;
    word(kv(2, 0x1032, 1))?;
    word(s.max_user_va)?;
    word(kv(
        0,
        0x0078,
        s.host_page_size.try_into().map_err(|_| Error::BadLayout)?,
    ))?;
    // No unstable RPC or event support is advertised by the diagnostic.
    word(kv(0, 0x1110, 0))?;
    command_header(
        page,
        rpc::gmcapi_cmd::GSP_INIT,
        at,
        sequence,
        MAX_STATIC_INFO as u32,
    )
}

/// Normal unload (GmcApiGspSuspendParams.flags = 0) is fire-and-forget.
pub fn suspend_request(page: &mut [u8], sequence: u64) -> Result<()> {
    if page.len() != GSP_PAGE as usize {
        return Err(Error::BadLayout);
    }
    zero(page);
    command_header(page, rpc::gmcapi_cmd::GSP_SUSPEND, PAYLOAD + 8, sequence, 0)
}

fn command_header(
    page: &mut [u8],
    command: u32,
    at: usize,
    sequence: u64,
    max_response: u32,
) -> Result<()> {
    let size = (at - PAYLOAD) as u32;
    wr32(page, 0, rpc::MCTP_MAGIC)?;
    wr32(page, 4, at as u32)?;
    wr32(page, 8, rpc::mctp_create_transport_header(1, 1, 0, 0, 0))?;
    wr32(
        page,
        12,
        rpc::mctp_create_nvdm_header(rpc::NVDM_TYPE_GMCAPI),
    )?;
    wr32(page, 16, (at - TRANSPORT) as u32)?;
    GmcApiHeader::request(command, size, sequence, max_response)
        .encode(&mut page[TRANSPORT..PAYLOAD])
        .map_err(|_| Error::Truncated)
}

/// Validate the first page before using the device-supplied size to read the ring.
pub fn reply_pages(first: &[u8], sequence: u64) -> Result<(usize, GmcApiHeader)> {
    if first.len() < PAYLOAD {
        return Err(Error::Truncated);
    }
    if rd32(first, 0)? != rpc::MCTP_MAGIC || rd32(first, 8)? & 0xf != 1 {
        return Err(Error::BadMagic);
    }
    if rd32(first, 12)? != rpc::mctp_create_nvdm_header(rpc::NVDM_TYPE_GMCAPI) {
        return Err(Error::Unsupported);
    }
    let reply = GmcApiHeader::decode(&first[TRANSPORT..PAYLOAD]).map_err(|_| Error::Truncated)?;
    if reply.command != (rpc::gmcapi_cmd::GSP_INIT | rpc::GMCAPI_HEADER_COMMAND_FLAGS_RESPONSE)
        || reply.sequence != sequence
    {
        return Err(Error::Unsupported);
    }
    let size = reply.size as usize;
    if size > MAX_STATIC_INFO
        || (reply.param == 0 && (size == 0 || !size.is_multiple_of(8)))
        || rd32(first, 4)? as usize != PAYLOAD + size
        || rd32(first, 16)? as usize != rpc::GMCAPI_HEADER_BYTES + size
    {
        return Err(Error::BadLayout);
    }
    Ok(((PAYLOAD + size).div_ceil(GSP_PAGE as usize), reply))
}

/// Walk complete NVKV records without interpreting or applying any capabilities.
pub(super) fn check_static_info(frame: &[u8], bytes: usize) -> Result<()> {
    let mut data = span(frame, PAYLOAD, bytes)?;
    while !data.is_empty() {
        let key = rd64(data, 0)?;
        let count = (key >> 32) as usize;
        let words = match (key >> 28) & 0xf {
            0 => 0,                     // immediate 32-bit value in the header itself
            1 | 4 => count.div_ceil(2), // sequential or array of u32
            2 | 5 => count,             // sequential or array of u64
            3 => count.div_ceil(8),     // byte array
            _ => return Err(Error::BadLayout),
        };
        let length = words
            .checked_add(1)
            .and_then(|n| n.checked_mul(8))
            .ok_or(Error::BadLayout)?;
        data = data.get(length..).ok_or(Error::Truncated)?;
    }
    Ok(())
}
