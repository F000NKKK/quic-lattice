use crate::VarInt;

pub(crate) fn end(offset: VarInt, length: usize) -> Option<VarInt> {
    u64::try_from(length)
        .ok()
        .and_then(|length| offset.get().checked_add(length))
        .and_then(VarInt::new)
}

/// Charges the growth of a stream's high watermark against cumulative credit.
pub(crate) fn charge(
    used: VarInt,
    limit: VarInt,
    highest: VarInt,
    end: VarInt,
) -> Option<(VarInt, u64)> {
    let extra = end.get().saturating_sub(highest.get());
    let next = used.get().checked_add(extra).and_then(VarInt::new)?;
    (next <= limit).then_some((next, extra))
}
