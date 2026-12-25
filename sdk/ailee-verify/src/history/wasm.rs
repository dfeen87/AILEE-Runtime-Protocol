//! Interpreter for the qualification profile's single straight-line Wasm function.
//! The caller authenticates the entire prefix and pins the module digest first.
//! No imports, host functions, memory, tables, globals, jumps or native code.

use crate::error::{need, Result, VerifyError};

pub(super) const MODULE_BYTES: usize = 41;
const MAX_STEPS: usize = 4; // Includes the final end.
const MAX_STACK: usize = 2;
const INVALID: &str = "ERR_WASM_INVALID";
const UNSUPPORTED: &str = "ERR_WASM_UNSUPPORTED";
const LIMIT: &str = "ERR_WASM_LIMIT";

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8> {
        let (first, rest) = self
            .0
            .split_first()
            .ok_or_else(|| VerifyError::new(INVALID, "truncated Wasm"))?;
        self.0 = rest;
        Ok(*first)
    }

    // Every count, size and index in this profile fits in one canonical ULEB128 byte.
    fn integer(&mut self) -> Result<usize> {
        let value = self.byte()?;
        need(
            value < 0x80,
            UNSUPPORTED,
            "multi-byte integer outside profile",
        )?;
        Ok(usize::from(value))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (data, rest) = self
            .0
            .split_at_checked(len)
            .ok_or_else(|| VerifyError::new(INVALID, "Wasm length exceeds enclosing section"))?;
        self.0 = rest;
        Ok(data)
    }

    fn payload(&mut self) -> Result<&'a [u8]> {
        let len = self.integer()?;
        self.take(len)
    }

    fn section(&mut self, id: u8) -> Result<&'a [u8]> {
        need(
            self.byte()? == id,
            UNSUPPORTED,
            "unexpected or out-of-order Wasm section",
        )?;
        self.payload()
    }

    fn finish(self) -> Result<()> {
        need(self.0.is_empty(), INVALID, "trailing Wasm bytes")
    }
}

pub(super) struct Module<'a> {
    instructions: &'a [u8],
}

impl<'a> Module<'a> {
    pub(super) fn parse(artifact: &'a [u8]) -> Result<Self> {
        need(
            artifact.len() <= MODULE_BYTES,
            LIMIT,
            "module exceeds 41 bytes",
        )?;
        let mut module = Reader(artifact);
        need(
            module.take(8)? == b"\0asm\x01\0\0\0",
            INVALID,
            "invalid Wasm header",
        )?;

        // Exact section payloads enforce the one type, one function and one
        // export, including the type index, export kind and function index.
        need(
            module.section(1)? == [1, 0x60, 2, 0x7f, 0x7f, 1, 0x7f],
            UNSUPPORTED,
            "expected (i32, i32) -> i32",
        )?;
        need(
            module.section(3)? == [1, 0],
            UNSUPPORTED,
            "expected one function of type 0",
        )?;
        need(
            module.section(7)? == b"\x01\x03add\0\0",
            UNSUPPORTED,
            "expected export add at function 0",
        )?;
        let mut code = Reader(module.section(10)?);
        module.finish()?;
        need(code.integer()? == 1, INVALID, "expected one function body")?;
        let mut body = Reader(code.payload()?);
        code.finish()?;
        need(
            body.integer()? == 0,
            UNSUPPORTED,
            "function locals outside profile",
        )?;
        Ok(Self {
            instructions: body.0,
        })
    }

    /// A fresh frame per call. Decode actual local indices and instructions
    /// from the authenticated body, with no fallback for unknown behavior.
    pub(super) fn execute(&self, input: &[u8]) -> Result<[u8; 4]> {
        let [a, b, c, d, e, f, g, h] = <[u8; 8]>::try_from(input)
            .map_err(|_| VerifyError::new(INVALID, "expected eight input bytes"))?;
        let locals = [
            u32::from_le_bytes([a, b, c, d]),
            u32::from_le_bytes([e, f, g, h]),
        ];
        let mut stack = [0u32; MAX_STACK];
        let mut depth = 0;
        let mut pc = Reader(self.instructions);
        for step in 1..=MAX_STEPS {
            match pc.byte()? {
                0x20 => {
                    // local.get
                    let index = pc.integer()?;
                    let value = locals
                        .get(index)
                        .ok_or_else(|| VerifyError::new(INVALID, "invalid local index"))?;
                    let top = stack
                        .get_mut(depth)
                        .ok_or_else(|| VerifyError::new(LIMIT, "operand stack overflow"))?;
                    *top = *value;
                    depth += 1;
                }
                0x6a => {
                    // i32.add, modulo 2^32
                    need(depth == 2, INVALID, "i32.add needs two operands")?;
                    stack[0] = stack[0].wrapping_add(stack[1]);
                    depth -= 1;
                }
                0x0b => {
                    // end
                    pc.finish()?;
                    need(depth == 1, INVALID, "expected one i32 result")?;
                    need(
                        step == MAX_STEPS,
                        UNSUPPORTED,
                        "unexpected instruction count",
                    )?;
                    return Ok(stack[0].to_le_bytes());
                }
                opcode => {
                    return Err(VerifyError::new(
                        UNSUPPORTED,
                        format!("unsupported opcode 0x{opcode:02x}"),
                    ))
                }
            }
        }
        Err(VerifyError::new(
            LIMIT,
            "instruction budget exhausted before end",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::decode_cbor;

    fn fixture() -> Vec<u8> {
        let raw = include_bytes!("../../tests/fixtures/execution-history-v1/two-events.cbor");
        let obj = decode_cbor(raw, false).unwrap();
        obj.map_get_str("artifact")
            .unwrap()
            .as_bytes()
            .unwrap()
            .to_vec()
    }

    fn run(module: &[u8], x: u32, y: u32) -> Result<u32> {
        let inputs = [x.to_le_bytes(), y.to_le_bytes()].concat();
        Module::parse(module)?
            .execute(&inputs)
            .map(u32::from_le_bytes)
    }

    #[test]
    fn executes_wrapping_i32_and_resets_the_stack() {
        let bytes = fixture();
        let module = Module::parse(&bytes).unwrap();
        for (a, b, result) in [
            (17u32, 25u32, 42u32),
            (u32::MAX, 1, 0),
            (0x7fff_ffff, 1, 0x8000_0000),
            (0x8000_0000, 0x8000_0000, 0),
            (u32::MAX, u32::MAX, 0xffff_fffe),
            (0x0102_0304, 0x1020_3040, 0x1122_3344),
        ] {
            let input = [a.to_le_bytes(), b.to_le_bytes()].concat();
            assert_eq!(module.execute(&input).unwrap(), result.to_le_bytes());
        }
        for len in [0, 7, 9, 16] {
            assert_eq!(module.execute(&vec![0; len]).unwrap_err().code, INVALID);
        }
    }

    #[test]
    fn interprets_the_local_indices_in_the_instruction_stream() {
        // Only these private interpreter tests bypass catalog authentication.
        // Selecting the same argument twice must double that argument.
        let mut bytes = fixture();
        bytes[38] = 0;
        assert_eq!(run(&bytes, 17, 25).unwrap(), 34);
        bytes[38] = 1;
        bytes[36] = 1;
        assert_eq!(run(&bytes, 17, 25).unwrap(), 50);
    }

    #[test]
    fn validates_all_sections_and_rejects_unrecognized_behavior() {
        let bytes = fixture();
        for len in 0..bytes.len() {
            assert!(run(&bytes[..len], 1, 2).is_err());
        }
        let mut over = bytes.clone();
        over.push(0);
        assert_eq!(run(&over, 1, 2).unwrap_err().code, LIMIT);
        // Every single-byte substitution across type, section order, lengths,
        // imports/memory, export, locals, opcodes (including loops) and end.
        // The only two other programs in this grammar change a local index.
        for offset in 0..bytes.len() {
            let mut altered = bytes.clone();
            for value in 0..=u8::MAX {
                if value == bytes[offset] {
                    continue;
                }
                altered[offset] = value;
                assert_eq!(
                    run(&altered, 1, 2).is_ok(),
                    matches!((offset, value), (36, 1) | (38, 0)),
                    "byte {offset} substituted with 0x{value:02x}"
                );
            }
        }
    }

    #[test]
    fn rejects_valid_wasm_outside_the_qualification_profile() {
        // Valid standalone Wasm modules that define or import a memory.
        for module in [
            &b"\0asm\x01\0\0\0\x05\x03\x01\x00\x01"[..],
            &b"\0asm\x01\0\0\0\x02\x08\x01\x01m\x01f\x02\x00\x01"[..],
        ] {
            assert_eq!(run(module, 1, 2).unwrap_err().code, UNSUPPORTED);
        }
        let mut module = fixture();
        module[39] = 0x6c; // i32.mul is well-typed but outside the opcode set.
        assert_eq!(run(&module, 1, 2).unwrap_err().code, UNSUPPORTED);
        // loop (result i32), br 0, end, end. Reject before any branch.
        module[35..].copy_from_slice(&[0x03, 0x7f, 0x0c, 0, 0x0b, 0x0b]);
        assert_eq!(run(&module, 1, 2).unwrap_err().code, UNSUPPORTED);
    }

    #[test]
    fn refuses_stack_and_instruction_limit_violations() {
        // Exercise the independent instruction ceiling even with the outer
        // module-size check bypassed. No input can raise either budget.
        for (instructions, expected) in [
            (&[0x20, 0, 0x20, 1, 0x20, 0, 0x0b][..], LIMIT),
            (&[0x20, 0, 0x20, 1, 0x6a, 0x20, 0, 0x6a, 0x0b], LIMIT),
            (&[0x20, 0, 0x6a, 0x0b], INVALID),
            (&[0x20, 0, 0x20, 1, 0x0b], INVALID),
            (&[0x20, 0, 0x20, 1, 0x6a, 0x0b, 0x00], INVALID),
            (&[0x20, 0, 0x20, 1, 0x6a], INVALID),
            (&[0x03, 0x40, 0x0c, 0, 0x0b, 0x0b], UNSUPPORTED), // loop, br 0
        ] {
            let module = Module { instructions };
            assert_eq!(module.execute(&[0; 8]).unwrap_err().code, expected);
        }
    }
}
