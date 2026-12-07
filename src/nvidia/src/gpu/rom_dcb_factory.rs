//! Selected OBJDCB constructor policy and actual offset callback implementation.
use super::{
    rom_patch::{self, OffsetError, OffsetLookup},
    rom_validate::SafetyError,
    RuntimeVariant,
};
use nv_rs_abi::NvStatus;
pub const CLASS_ID: u32 = 0xf931d4;
pub const OBJECT_BYTES: usize = 0xb58;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageView<'a> {
    MissingObject,
    NullImage,
    Bytes(&'a [u8]),
}
/// Original021800 ->000056 ->000062 selection. A present primary object wins
/// even when its image pointer is null; it does not fall back to the alternate.
pub fn legacy_offset(primary: ImageView<'_>, alternate: ImageView<'_>) -> Result<u32, OffsetError> {
    let selected = if primary != ImageView::MissingObject {
        primary
    } else {
        alternate
    };
    match selected {
        ImageView::MissingObject => Err(OffsetError::Status(NvStatus(0x57))),
        ImageView::NullImage => Ok(0),
        ImageView::Bytes(bytes) => {
            let word = bytes
                .get(0x36..0x38)
                .ok_or(OffsetError::Safety(SafetyError::Bounds))?;
            Ok(u32::from(crate::le::u16(word, 0)))
        }
    }
}
/// Actual physical GV100 PF-monolithic subset. This proves software binding,
/// not existence/readiness of the hardware or completion of its constructor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gv100PfFactory {
    _private: (),
}
impl Gv100PfFactory {
    pub fn select(
        architecture: u32,
        implementation: u32,
        runtime: RuntimeVariant,
    ) -> Result<Self, NvStatus> {
        if architecture == 0x14 && implementation == 0 && runtime == RuntimeVariant::PfMonolithic {
            Ok(Self { _private: () })
        } else {
            Err(NvStatus::NOT_SUPPORTED)
        }
    }
    pub const fn read_disabled(self) -> bool {
        false
    } //005815 RM-HAL2
    pub const fn uses_bit_offset(self) -> bool {
        false
    } //005815 chip-HAL35
    pub const fn field_12e(self) -> bool {
        true
    }
    pub fn verify_replacement(
        mut self,
        image: &[u8],
        packed_pci: u32,
        platform_92b: bool,
        state: &mut rom_patch::State,
    ) -> Result<NvStatus, SafetyError> {
        rom_patch::verify_replacement(
            image,
            packed_pci,
            platform_92b,
            self.uses_bit_offset(),
            state,
            &mut self,
        )
    }
}
impl OffsetLookup for Gv100PfFactory {
    fn legacy_100(&mut self, image: &[u8]) -> Result<u32, OffsetError> {
        legacy_offset(ImageView::Bytes(image), ImageView::MissingObject)
    }
    fn bit_108(&mut self, _: &[u8], _: u32) -> Result<u32, OffsetError> {
        //005958 chip-HAL35 selects021799, which reports INVALID_STATE40.
        Err(OffsetError::Status(NvStatus(0x40)))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    struct LegacyCase {
        primary: u8,
        alternate: u8,
        value: u16,
        status: u32,
        offset: u32,
    }
    include!("rom_dcb_offset_vectors.rs");
    struct SelectedCase {
        spec: [u32; 15],
        status: u32,
        bit: u32,
        primary: u32,
        dcb: u32,
        count: usize,
        trace: [u16; 2],
    }
    include!("rom_dcb_selected_vectors.rs");
    struct Observed {
        factory: Gv100PfFactory,
        count: usize,
        trace: [u16; 2],
    }
    impl OffsetLookup for Observed {
        fn legacy_100(&mut self, image: &[u8]) -> Result<u32, OffsetError> {
            self.trace[self.count] = 100;
            self.count += 1;
            self.factory.legacy_100(image)
        }
        fn bit_108(&mut self, image: &[u8], bit: u32) -> Result<u32, OffsetError> {
            self.trace[self.count] = 108;
            self.count += 1;
            self.factory.bit_108(image, bit)
        }
    }
    #[test]
    fn original_legacy_source_priority_and_null_base_match() {
        for case in LEGACY_CASES {
            let mut primary = [0u8; 64];
            let mut alternate = [0u8; 64];
            primary[0x36..0x38].copy_from_slice(&case.value.to_le_bytes());
            alternate[0x36..0x38].copy_from_slice(&(case.value ^ 0xffff).to_le_bytes());
            let view = |kind, bytes| match kind {
                0 => ImageView::MissingObject,
                1 => ImageView::NullImage,
                _ => ImageView::Bytes(bytes),
            };
            let (status, offset) = match legacy_offset(
                view(case.primary, &primary[..]),
                view(case.alternate, &alternate[..]),
            ) {
                Ok(offset) => (0, offset),
                Err(OffsetError::Status(status)) => (status.0, 0xdeadbeef),
                Err(e) => panic!("{e:?}"),
            };
            assert_eq!((status, offset), (case.status, case.offset));
        }
        assert_eq!(
            legacy_offset(ImageView::Bytes(&[]), ImageView::MissingObject),
            Err(OffsetError::Safety(SafetyError::Bounds))
        );
    }
    fn put16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    #[test]
    fn complete_original_selected_factory_gate_matches_without_offset_stubs() {
        let factory = Gv100PfFactory::select(0x14, 0, RuntimeVariant::PfMonolithic).unwrap();
        assert!(!factory.read_disabled() && !factory.uses_bit_offset() && factory.field_12e());
        for (index, case) in SELECTED_CASES.iter().enumerate() {
            let [_, _, _, selected_offset, version, length, magic, bversion, iversion, btoken, bitpresent, good, platform, existing, declared] =
                case.spec;
            let mut data = [0u8; 2048];
            put16(&mut data, 0, 0xaa55);
            put16(&mut data, 0x18, 0x40);
            put32(&mut data, 0x40, 0x52494350);
            put32(&mut data, 0x44, 0x1db510de);
            data[0x4f] = 3;
            data[0x50] = 2;
            data[0x55] = 0x80;
            if bitpresent != 0 {
                data[0x80..0x86].copy_from_slice(&[0xff, 0xb8, b'B', b'I', b'T', 0]);
                data[0x88..0x8b].copy_from_slice(&[12, 8, 2]);
                data[0x8b] =
                    0u8.wrapping_sub(data[0x80..0x8b].iter().fold(0u8, |s, b| s.wrapping_add(*b)));
                data[0x8c..0x90].copy_from_slice(&[b'B', btoken as u8, 22, 0]);
                put32(&mut data, 0x90, 0x100);
                data[0x94..0x98].copy_from_slice(&[b'i', 1, 11, 0]);
                put32(&mut data, 0x98, 0x180);
                put32(&mut data, 0x100, bversion);
                put32(&mut data, 0x180, iversion);
            }
            let offset = selected_offset as usize;
            if offset > 0 && offset + 12 <= data.len() {
                data[offset..offset + 4].copy_from_slice(&[version as u8, length as u8, 5, 8]);
                put32(
                    &mut data,
                    offset + if version == 0x43 { 8 } else { 6 },
                    magic,
                );
            }
            put16(&mut data, 0x36, selected_offset as u16);
            data[1023] = 0u8
                .wrapping_sub(data[..1023].iter().fold(0u8, |s, b| s.wrapping_add(*b)))
                .wrapping_add(u8::from(good == 0));
            let mut state = rom_patch::State {
                bit_offset_2f8: existing,
                primary_510: 0xaabbccdd,
                dcb_17c: 0x11223344,
            };
            let mut traced_state = state;
            let mut observed = Observed {
                factory,
                count: 0,
                trace: [0; 2],
            };
            let traced = rom_patch::verify_replacement(
                &data[..declared as usize],
                0x1db510de,
                platform != 0,
                factory.uses_bit_offset(),
                &mut traced_state,
                &mut observed,
            )
            .unwrap();
            assert_eq!(
                factory
                    .verify_replacement(
                        &data[..declared as usize],
                        0x1db510de,
                        platform != 0,
                        &mut state
                    )
                    .unwrap()
                    .0,
                case.status,
                "case {index}"
            );
            assert_eq!(traced.0, case.status, "case {index}");
            assert_eq!(traced_state, state, "case {index}");
            assert_eq!(
                (observed.count, observed.trace),
                (case.count, case.trace),
                "case {index}"
            );
            assert_eq!(
                state,
                rom_patch::State {
                    bit_offset_2f8: case.bit,
                    primary_510: case.primary,
                    dcb_17c: case.dcb
                },
                "case {index}"
            );
            // Original trace independently proves selected flag12d never calls
            // BIT108; successful callback reach is exactly one legacy100.
            assert!(case.count <= 1);
            assert!(case.trace == [0, 0] || case.trace == [100, 0]);
        }
    }
    #[test]
    fn unsupported_physical_or_runtime_binding_is_not_guessed() {
        for runtime in [RuntimeVariant::Vf, RuntimeVariant::PfKernelOnly] {
            assert_eq!(
                Gv100PfFactory::select(0x14, 0, runtime),
                Err(NvStatus::NOT_SUPPORTED)
            );
        }
        assert!(Gv100PfFactory::select(0x14, 1, RuntimeVariant::PfMonolithic).is_err());
        let mut factory = Gv100PfFactory::select(0x14, 0, RuntimeVariant::PfMonolithic).unwrap();
        assert_eq!(
            factory.bit_108(&[], 0),
            Err(OffsetError::Status(NvStatus(0x40)))
        );
        assert_eq!((CLASS_ID, OBJECT_BYTES), (0xf931d4, 0xb58));
    }
}
