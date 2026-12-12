//! Reuse ordinary bindings during the multiple passes over a startup scope.
//! A plan cannot skip interposition, version resolution or symbol validation.
use super::super::{symbols::Definition, u32_at};
use super::Scope;

fn record(slots: &[u8], index: usize) -> Option<(usize, u64, u64)> {
    let at = index.checked_mul(12)?;
    let record = slots.get(at..)?.get(..12)?;
    let ordinal = u32_at(record, 0).ok()?.checked_sub(1)? as usize;
    Some((
        ordinal,
        u32_at(record, 4).ok()? as u64,
        u32_at(record, 8).ok()? as u64,
    ))
}

impl<'scope> Scope<'scope, '_> {
    pub(crate) fn verify_bindings(&mut self, origin: usize, owners: &'scope mut [u16]) {
        self.bindings = None;
        let Some(image) = self.objects.get(origin).map(|o| o.image) else {
            return;
        };
        let Some(plan) = image.prelink else { return };
        let mut needed = [None; 64];
        let mut n = 0;
        if image
            .dependencies(|name| {
                if let Some(slot) = needed.get_mut(n) {
                    *slot = self
                        .order
                        .iter()
                        .copied()
                        .find(|&i| self.objects[i].name == name);
                    n += 1;
                }
                Ok(())
            })
            .is_err()
        {
            return;
        }
        for (index, owner) in owners.iter_mut().enumerate() {
            *owner = 0;
            let Some((ordinal, offset, length)) = record(plan.symbols, index) else {
                continue;
            };
            let Some(&Some(expected)) = needed.get(ordinal) else {
                continue;
            };
            // The same captured scope is immutable throughout bundle creation.
            // Reject hints that disagree with the actual provider or its ELF.
            if let Ok(Some((actual, Definition::Image { value, size }, symbol_size))) =
                self.definition(origin, index as u32)
            {
                if actual == expected && value == offset && size == length && symbol_size == size {
                    *owner = u16::try_from(actual).unwrap_or(0);
                }
            }
        }
        self.bindings = Some((origin, owners));
    }

    pub(super) fn verified_binding(
        &self,
        origin: usize,
        index: u32,
    ) -> Option<(usize, Definition, u64)> {
        let (source, owners) = self.bindings?;
        if source != origin {
            return None;
        }
        let owner = *owners.get(index as usize)? as usize;
        if owner == 0 {
            return None;
        }
        let plan = self.objects[source].image.prelink?;
        let (_, value, size) = record(plan.symbols, index as usize)?;
        Some((owner, Definition::Image { value, size }, size))
    }
}
