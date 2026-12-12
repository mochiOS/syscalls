//! Optional prelink plan on one captured ELF in the initial scope. All
//! operands are hints. No path, identity or access right comes from the plan.
//! The exact original ELF must already have passed normal Pie validation.
use super::{Error, Pie, Segment, u32_at, u64_at};

#[cfg(all(test, target_arch = "x86_64"))]
mod tests;

#[derive(Clone, Copy)]
pub(super) struct Plan<'a> {
    runs: &'a [u8],
    pub(super) symbols: &'a [u8],
    pub(super) count: usize,
}

impl<'a> Plan<'a> {
    fn decode(source: &'a [u8]) -> Option<(&'a [u8], usize, Self)> {
        if mnu_abi::NATIVE_ELF_MACHINE != 62 {
            return None;
        }
        let rest = source.strip_suffix(b"MPLINK01")?;
        let (body, trailer) = rest.split_at_checked(rest.len().checked_sub(4)?)?;
        let len = u32_at(trailer, 0).ok()? as usize;
        let data = body.get(body.len().checked_sub(len)?..)?;
        let name = u32_at(data, 0).ok()? as usize;
        let size = u32_at(data, 4).ok()? as usize;
        let blocks = u32_at(data, 8).ok()? as usize;
        let slots = u32_at(data, 12).ok()? as usize;
        if !(1..=255).contains(&name) || !(1..=65536).contains(&blocks) || slots > 8192 {
            return None;
        }
        let (soname, rest) = data.get(16..)?.split_at_checked(name)?;
        let (runs, symbols) = rest.split_at_checked(blocks * 12)?;
        if symbols.len() != slots * 12 {
            return None;
        }
        Some((
            soname,
            size,
            Self {
                runs,
                symbols,
                count: 0,
            },
        ))
    }

    /// The optimized prefix must match the original RELA writes in order,
    /// with no missing or extra bit. Never elide a write into zero-fill.
    fn checked(mut self, image: &Pie<'_>) -> Option<Self> {
        let mut offset = image.rela_offset;
        for block in self.runs.chunks_exact(12) {
            let base = u32_at(block, 0).ok()? as u64;
            let mut mask = u64_at(block, 4).ok()?;
            if mask & 1 == 0 {
                return None;
            }
            let length = (64 - mask.leading_zeros() as u64) * 8;
            if !(0..image.count).any(|i| {
                image
                    .segment(i)
                    .is_ok_and(|s| s.contains(base, length) && base - s.address + length <= s.file)
            }) {
                return None;
            }
            while mask != 0 {
                let target = base + 8 * mask.trailing_zeros() as u64;
                if self.count >= image.rela_count
                    || u64_at(image.bytes, offset).ok()? != target
                    || u64_at(image.bytes, offset + 8).ok()? != 8
                {
                    return None;
                }
                self.count += 1;
                offset += 24;
                mask &= mask - 1;
            }
        }
        Some(self)
    }

    pub(super) fn apply(
        &self,
        image: &Pie<'_>,
        segment: Segment,
        bias: u64,
        output: &mut [u8],
    ) -> Result<(), Error> {
        let mut offset = image.rela_offset + 16;
        for block in self.runs.chunks_exact(12) {
            let base = u32_at(block, 0)? as u64;
            let mut mask = u64_at(block, 4)?;
            if !segment.contains(base, 8) {
                offset += 24 * mask.count_ones() as usize;
                continue;
            }
            let start = (base - segment.address) as usize;
            while mask != 0 {
                let at = start + 8 * mask.trailing_zeros() as usize;
                let value = bias.wrapping_add(u64_at(image.bytes, offset)?);
                output
                    .get_mut(at..at + 8)
                    .ok_or(Error::Invalid)?
                    .copy_from_slice(&value.to_le_bytes());
                offset += 24;
                mask &= mask - 1;
            }
        }
        Ok(())
    }
}

impl<'a> Pie<'a> {
    pub(crate) fn prelink(images: &mut [Self]) {
        // Limit work to a single plan. A missing, old, malformed or mismatched
        // plan leaves the ordinary relocation path in effect.
        let Some((name, size, plan)) = images.iter().find_map(|i| Plan::decode(i.bytes)) else {
            return;
        };
        if let Some(image) = images
            .iter_mut()
            .skip(1)
            .find(|i| i.bytes.len() == size && i.soname() == Ok(Some(name)))
        {
            image.prelink = plan.checked(image);
        }
    }

    pub(crate) fn binding_count(&self) -> usize {
        self.prelink.map_or(0, |plan| plan.symbols.len() / 12)
    }
}
