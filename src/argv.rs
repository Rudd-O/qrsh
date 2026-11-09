//! argv.rs — the wire spec §3.3 command codec: how the session
//! command rides the channel (raw bytes, NUL-joined, big-endian
//! length-prefixed — the raw-bytes end-to-end contract: no
//! re-encoding, no UTF-8 check).
//!
//! Contract (spec section 5.1 `argv.rs` row, wire spec section 3.3):
//!   * **encode** (master side): `arg1\0arg2\0…\0argN\0` — every
//!     argument's raw bytes plus its terminating NUL, so the block ends
//!     in NUL by construction (`echo yes` ⇒ `echo\0yes\0`, 9 bytes);
//!   * **decode** (remote side): split at the NUL boundaries; the block
//!     **must** end in NUL — an empty block has no final byte at all,
//!     and a block whose final byte is not `0x00` is its own refusal.
//!     Adjacent NULs (an empty argument) are legal.
//!
//! The decoded result is a `Vec<OsString>` handed to `execve()`
//! unchanged — the raw-byte pass-through §1.3 goal 5 wants (one reviewed source
//! tree; the bytes the master shipped are the bytes the child gets).

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

/// Master side: the NUL-joined block `arg1\0arg2\0…\0argN\0`.
pub fn encode(cmd: &[OsString]) -> Vec<u8> {
    let mut block = Vec::new();
    for arg in cmd {
        block.extend_from_slice(arg.as_encoded_bytes());
        block.push(0);
    }
    block
}

/// Remote side: split the block at its NUL boundaries and judge the
/// byte model — the final byte must be `0x00` (an empty block has no
/// final byte at all and fails with an unterminated one — the one
/// §2.4 refusal class).  Adjacent NULs (an empty argument) are legal.
pub fn decode(block: &[u8]) -> Result<Vec<OsString>, &'static str> {
    if block.last() != Some(&0) {
        return Err("command block is not NUL-terminated");
    }
    // split yields a trailing empty slot after the final NUL — that
    // slot is the terminator, not an argument; every earlier slot is
    // an argument, empty ones kept
    let slots: Vec<&[u8]> = block.split(|&b| b == 0).collect();
    let end = slots.len() - 1;
    Ok(slots[..end]
        .iter()
        .map(|slot| OsString::from_vec(slot.to_vec()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv_of(args: &[&[u8]]) -> Vec<OsString> {
        args.iter()
            .map(|a| OsString::from_vec(a.to_vec()))
            .collect()
    }

    fn block_of(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn roundtrip_and_byte_count() {
        // `echo yes` ⇒ `echo\0yes\0`, N = 9 — the wire spec
        // section 3.3 example
        let cmd = block_of(&["echo", "yes"]);
        let block = encode(&cmd);
        assert_eq!(block, vec![b'e', b'c', b'h', b'o', 0, b'y', b'e', b's', 0,]);
        assert_eq!(block.len(), 9);
        let back = decode(&block).unwrap();
        assert_eq!(back, vec![OsString::from("echo"), OsString::from("yes")]);
    }

    #[test]
    fn adjacent_nuls_legal() {
        // an empty argument is legal: `a\0\0b\0`
        let block = encode(&block_of(&["a", "", "b"]));
        assert_eq!(block, vec![b'a', 0, 0, b'b', 0]);
        let back = decode(&block).unwrap();
        assert_eq!(
            back,
            vec![OsString::from("a"), OsString::new(), OsString::from("b"),]
        );
    }

    #[test]
    fn raw_bytes_pass_through() {
        // no UTF-8 check: Latin-1, CJK, emoji, and a lone 0xFF all
        // survive the round trip byte-for-byte
        let cmd = argv_of(&[
            b"\xc3\xa9", // é, Latin-1
            "日本語".as_bytes(),
            "😀".as_bytes(),
            &[0xFF, 0x01], // raw high bytes, not UTF-8
        ]);
        let block = encode(&cmd);
        assert!(!block.is_empty());
        let back = decode(&block).unwrap();
        assert_eq!(&cmd[..], &back[..]);
    }

    #[test]
    fn refusal_empty_block() {
        // N = 0: no final byte at all — the same class
        assert!(decode(&[]).is_err());
    }

    #[test]
    fn refusal_unterminated() {
        // final byte ≠ 0x00
        assert!(decode(b"x\0y").is_err());
        assert!(decode(b"x\0y\0z").is_err());
    }

    #[test]
    fn single_arg_roundtrip() {
        // one argument: the block is just the arg's bytes + one NUL
        let block = encode(&block_of(&["solo"]));
        assert_eq!(block, b"solo\0".to_vec());
        let back = decode(&block).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].as_encoded_bytes(), b"solo");
    }

    #[test]
    fn osstr_roundtrip_preserves_raw() {
        // the execve-bound bytes are exactly the user's bytes
        let cmd = block_of(&["echo", "héllo ☃"]);
        let back = decode(&encode(&cmd)).unwrap();
        assert_eq!(cmd.len(), back.len());
        for (u, v) in cmd.iter().zip(&back) {
            assert_eq!(u.as_encoded_bytes(), v.as_encoded_bytes());
        }
    }
}
