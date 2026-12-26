//! Isolated replay scaffold. Not an authenticated history verdict.
use crate::crypto::sha256_bytes;
pub(super) const ADD: &str =
    "0061736d0100000001070160027f7f017f030201000707010361646400000a09010700200020016a0b";
pub(super) const MUL: &str =
    "0061736d0100000001070160027f7f017f03020100070701036d756c00000a09010700200020016c0b";
pub(super) const ADD_DIGEST: &str = "f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba";
pub(super) const MUL_DIGEST: &str = "887740eb3ee4bdebda9e3c13e06046464ae634f6e66cb537acb5fd2131ed2cf0";
pub(super) const ADD_EXPORT: &str = "add";
pub(super) const MUL_EXPORT: &str = "mul";

/// Raw reproduction only: the caller must first authenticate the artifact,
/// its policy and inputs and independently pin the authority and history.
pub(super) fn replay(artifact: &[u8], input: &[u8]) -> Result<[u8; 4], &'static str> {
    if artifact.len() != 41 || input.len() != 8 {
        return Err("invalid length");
    }
    let encoded = hex::encode(artifact);
    let expected = match encoded.as_str() {
        ADD => ADD_DIGEST,
        MUL => MUL_DIGEST,
        _ => return Err("unsupported module"),
    };
    if hex::encode(sha256_bytes(artifact)) != expected {
        return Err("digest mismatch");
    }
    let locals = [
        u32::from_le_bytes(input[0..4].try_into().unwrap()),
        u32::from_le_bytes(input[4..8].try_into().unwrap()),
    ];
    let mut stack = [0u32; 2];
    let mut depth = 0usize;
    let mut pc = 35usize; // First opcode after the zero local-declaration count.
    for step in 0..4 {
        let op = *artifact.get(pc).ok_or("truncated instruction")?;
        pc += 1;
        match op {
            0x20 => {
                let index = *artifact.get(pc).ok_or("missing local")? as usize;
                pc += 1;
                if index > 1 || depth >= 2 {
                    return Err("invalid local or stack");
                }
                stack[depth] = locals[index];
                depth += 1;
            }
            0x6a | 0x6c => {
                if depth != 2 {
                    return Err("invalid stack");
                }
                stack[0] = if op == 0x6a {
                    stack[0].wrapping_add(stack[1])
                } else {
                    stack[0].wrapping_mul(stack[1])
                };
                depth = 1;
            }
            0x0b if step == 3 && pc == artifact.len() && depth == 1 => {
                return Ok(stack[0].to_le_bytes());
            }
            _ => return Err("unsupported instruction"),
        }
    }
    Err("missing end")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn input(a: i32, b: i32) -> Vec<u8> {
        [a.to_le_bytes(), b.to_le_bytes()].concat()
    }
    #[test]
    fn reproduces_both_exact_bodies_with_wrapping() {
        let add = hex::decode(ADD).unwrap();
        let mul = hex::decode(MUL).unwrap();
        for (a, b) in [
            (0, 0),
            (2, -3),
            (i32::MAX, 1),
            (i32::MIN, -1),
            (65536, 65536),
        ] {
            assert_eq!(
                replay(&add, &input(a, b)).unwrap(),
                a.wrapping_add(b).to_le_bytes()
            );
            assert_eq!(
                replay(&mul, &input(a, b)).unwrap(),
                a.wrapping_mul(b).to_le_bytes()
            );
        }
        assert_ne!(replay(&mul, &input(7, -3)).unwrap(), 99i32.to_le_bytes());
    }
    #[test]
    fn rejects_mutations_and_bad_lengths() {
        for hex_module in [ADD, MUL] {
            let module = hex::decode(hex_module).unwrap();
            for offset in 0..module.len() {
                let mut changed = module.clone();
                changed[offset] ^= 1;
                assert!(replay(&changed, &[0; 8]).is_err(), "offset {offset}");
            }
            for size in [0, 7, 9] {
                assert!(replay(&module, &vec![0; size]).is_err());
            }
        }
    }
}
