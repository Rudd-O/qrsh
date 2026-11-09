//! frame.rs — the wire contract (wire spec sections 3.4/3.5) and the
//! framing primitives both ends share.
//!
//! Normative constants (wire spec section 3.1):
//!   * `MAX_MUX_READ = 128 * 1024`  — one read() scratch bound per end
//!   * `PACKLEN = 8`                — the frame header width
//!   * `PACKFORMAT "!HbIx"`         — stream u16 BE, active i8,
//!     payload len u32 BE, one pad byte
//!
//! Framing rules (wire spec section 3.5.4, mandatory):
//!   * header + payload leave in ONE `writev` with a partial-write loop
//!     (`send_frame` → `procx::writev_all`; a close frame is an 8-byte
//!     header, written whole);
//!   * reception is the frame accumulator below — never "read 8 bytes,
//!     then read `ln`": a whole frame exists before any header decode
//!     (wire spec section 3.5.4);
//!   * repeatedly-arriving close frames (or data after close) are no-ops,
//!     never errors (wire spec section 3.5.4; the policy table, section 2.5);
//!     that discipline is enforced
//!     by the call-sites, which carry the live-set, exactly once per
//!     stream;
//!   * one writer per fd: every outgoing edge is touched by exactly one
//!     code path per wake (the loops are single-threaded by
//!     construction, D5).

use std::ffi::OsString;
use std::{error, fmt, os::unix::io::RawFd};

use crate::{argv, procx};

pub const MAX_MUX_READ: usize = 128 * 1024;
pub const PACKLEN: usize = 8;

// --- header byte format ("!HbIx") ------------------------------------------

/// Lay the 8-byte header `!HbIx` — stream big-endian u16, active i8
/// (1 = data, 0 = "close your sink n"), payload length big-endian u32,
/// one pad byte.
pub fn header(stream: u16, active: bool, payload_len: u32) -> [u8; PACKLEN] {
    [
        (stream >> 8) as u8,
        stream as u8,
        active as i8 as u8,
        (payload_len >> 24) as u8,
        (payload_len >> 16) as u8,
        (payload_len >> 8) as u8,
        payload_len as u8,
        0,
    ]
}

/// Decode an 8-byte header.  Only called by the accumulator, once a
/// whole header is in place (wire spec section 3.5.4).
pub fn parse_header(h: &[u8; PACKLEN]) -> (u16, bool, u32) {
    let stream = ((h[0] as u16) << 8) | h[1] as u16;
    let active = h[2] != 0;
    let len = ((h[3] as u32) << 24) | ((h[4] as u32) << 16) | ((h[5] as u32) << 8) | h[6] as u32;
    (stream, active, len)
}

// --- the unframed wire spec §3.2.3 residue confirmation ---------------------

/// Decode a full unframed confirmation once the master has accumulated
/// at least `6 + ln` bytes: returns `(retval, msg_bytes)`.  The shape
/// is the wire spec §3.4 one (`!H retval`, `!I len`, exactly `len` bytes of
/// message).  It is OFF the live wire now — the live spawn report is
/// the framed `SpawnConfirmation`/`SpawnFault` pair — it survives as
/// the dead boot script's fault residue: the wire spec §3.2.3 fail classes
/// "land on this lane as confirmation 126 + msg" before the handshake
/// begins, and the bootstrap-delivery scrape judges them with this.
pub fn parse_confirmation(acc: &[u8]) -> Option<(u16, &[u8])> {
    if acc.len() < 6 {
        return None;
    }
    let retval = ((acc[0] as u16) << 8) | acc[1] as u16;
    let ln =
        ((acc[2] as u32) << 24) | ((acc[3] as u32) << 16) | ((acc[4] as u32) << 8) | acc[5] as u32;
    let total = 6 + ln as usize;
    if acc.len() < total {
        return None;
    }
    Some((retval, &acc[6..total]))
}

// --- the frame accumulator (wire spec section 3.5.4) ------------------------

/// A whole multiplex frame: stream number, active flag, payload
/// (empty for close frames).  The accumulator is the reception side's
/// short-read impossibility: one `poll` wake plus one
/// `read(MAX_MUX_READ)` may free any number of bytes, possibly
/// straddling frame boundaries; the accumulator guarantees a whole
/// frame before any `parse_header`.
#[derive(Clone, Copy)]
pub struct Frame<'a> {
    pub stream: u16,
    pub active: bool,
    pub body: &'a [u8],
}

pub struct FrameAcc {
    buf: Vec<u8>,
    drained: usize,
}

impl FrameAcc {
    pub fn new() -> Self {
        FrameAcc {
            buf: Vec::with_capacity(PACKLEN * 2),
            drained: 0,
        }
    }

    /// Append `poll`+`read(MAX_MUX_READ)` input.  The compacting step
    /// lives HERE (not in `pop`): before new bytes join, the
    /// unconsumed prefix rides to the front, so `pop` can hand out
    /// borrows of the buffer without any in-place mutation ever
    /// touching them in the same call.
    pub fn extend(&mut self, chunk: &[u8]) {
        if self.drained > 0 {
            self.buf.copy_within(self.drained.., 0);
            self.buf.truncate(self.buf.len() - self.drained);
            self.drained = 0;
        }
        self.buf.extend_from_slice(chunk);
    }

    /// Pop the next whole frame, or `None` while one straddles a future
    /// wake.  Frames never follow each other by a gap: the loop keeps
    /// popping until `None`.  Pure slicing — the buffer itself is left
    /// untouched here (compaction is `extend`'s job).
    pub fn pop(&mut self) -> Option<Frame<'_>> {
        if self.drained + PACKLEN > self.buf.len() {
            return None;
        }
        let h: [u8; PACKLEN] = self.buf[self.drained..self.drained + PACKLEN]
            .try_into()
            .unwrap();
        let (stream, active, ln) = parse_header(&h);
        let body_len = if active { ln as usize } else { 0 };
        let end = self.drained + PACKLEN + body_len;
        if end > self.buf.len() {
            return None; // partial body: wait for the next wake
        }
        let body = &self.buf[self.drained + PACKLEN..end];
        self.drained = end;
        Some(Frame {
            stream,
            active,
            body,
        })
    }
}

// --- sending the frames out ---------------------------------------------------

/// One multiplex frame: 8-byte header + payload, header and payload
/// leave in ONE `writev` with the partial-write loop (wire spec
/// section 3.5.4 — the B6 tear class).  `active=false` is a close
/// frame: header only (no payload).  `EPIPE`/OSError propagate so the
/// call-site applies its per-sink policy (P9 remote child-stdin,
/// P10 remote channel, P12/P13 master proxy-stdin, P15/P16 master
/// local sinks).
pub fn send_frame(fd: RawFd, stream: u16, active: bool, payload: &[u8]) -> Result<(), i32> {
    let h = header(stream, active, payload.len() as u32);
    if payload.is_empty() {
        super::procx::write_all(fd, &h).map(|_| ())
    } else {
        super::procx::writev_all(fd, &h, payload).map(|_| ())
    }
}

fn read_expected_frame_code(fd: RawFd, expected: ControlFrameCode) -> Result<(), FrameReadError> {
    let mut cmd_code = [0u8; 1];
    match procx::read_some(fd, &mut cmd_code) {
        Err(e) => return Err(FrameReadError::EIO(e)),
        Ok(0) => return Err(FrameReadError::EOFBeforeCommandCode),
        Ok(_) => {
            match cmd_code[0].try_into() {
                Err(_) => return Err(FrameReadError::UnknownFrameCode { got: cmd_code[0] }),
                Ok(commandcode) => {
                    if expected == commandcode {
                        commandcode
                    } else {
                        return Err(FrameReadError::UnexpectedFrame {
                            expected: expected.into(),
                            got: cmd_code[0],
                        });
                    }
                }
            };
            Ok(())
        }
    }
}

fn read_frame_size(fd: RawFd) -> Result<usize, FrameReadError> {
    let mut block_len = [0u8; 4];
    let mut got = 0usize;
    while got < block_len.len() {
        match procx::read_some(fd, &mut block_len[got..]) {
            Ok(0) => {
                return Err(FrameReadError::IncompleteSizeRead { read: 0 });
            }
            Ok(m) => got += m,
            Err(e) => {
                return Err(FrameReadError::EIO(e));
            }
        }
    }

    Ok(u32::from_be_bytes(block_len) as usize)
}

fn read_frame_data(fd: RawFd, n: usize) -> Result<Vec<u8>, FrameReadError> {
    let mut block = vec![0u8; n];
    let mut filled = 0usize;
    while filled < n {
        match procx::read_some(fd, &mut block[filled..]) {
            Ok(0) => {
                return Err(FrameReadError::IncompletePayloadRead {
                    read: filled,
                    wanted: n,
                });
            }
            Ok(m) => filled += m,
            Err(e) => {
                return Err(FrameReadError::EIO(e));
            }
        }
    }
    Ok(block)
}

#[derive(Debug)]
pub(crate) enum FrameReadError {
    EIO(i32),
    EOFBeforeCommandCode,
    /// The lane carried a control frame other than the position's
    /// expected one — reported before the read consumed anything
    /// past the code byte.
    UnexpectedFrame {
        expected: u8,
        got: u8,
    },
    UnknownFrameCode {
        got: u8,
    },
    IncompleteSizeRead {
        read: u32,
    },
    IncompletePayloadRead {
        read: usize,
        wanted: usize,
    },
    FrameDecodeError(String),
    FrameExpectationViolated(String),
}

impl fmt::Display for FrameReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EIO(e) => write!(f, "I/O error {}", e),
            Self::EOFBeforeCommandCode => write!(f, "EOF before command code was read"),
            Self::UnexpectedFrame { expected, got } => {
                write!(
                    f,
                    "wrong control frame: expected code {}, read {}",
                    expected, got
                )
            }
            Self::UnknownFrameCode { got } => {
                write!(f, "unknown control frame code {}", got)
            }
            Self::IncompleteSizeRead { read } => write!(
                f,
                "only read {} bytes instead of 4 for the control frame size",
                read
            ),
            Self::IncompletePayloadRead { read, wanted } => write!(
                f,
                "only read {} bytes of {} for the control frame payload",
                read, wanted
            ),
            Self::FrameDecodeError(s) => write!(f, "{}", s),
            Self::FrameExpectationViolated(s) => write!(f, "{}", s),
        }
    }
}

impl error::Error for FrameReadError {}

#[derive(Debug)]
pub(crate) struct FrameWriteError(i32);

impl fmt::Display for FrameWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "I/O error {} writing frame", self.0)
    }
}

impl error::Error for FrameWriteError {}

pub(crate) trait ControlFrame
where
    Self: Into<Vec<u8>>,
{
    fn code() -> ControlFrameCode;

    // Read frame length and frame contents, then attempt
    // to decode the frame.
    fn decode(fd: RawFd) -> Result<Self, FrameReadError>;

    fn try_write(self, fd: RawFd) -> Result<(), FrameWriteError> {
        let m: Vec<u8> = self.into();
        match procx::write_all(fd, &m) {
            Ok(_) => Ok(()),
            Err(e) => Err(FrameWriteError(e)),
        }
    }

    // Read whole frame, then attempt to decode the frame.
    fn try_read(fd: RawFd) -> Result<Self, FrameReadError> {
        read_expected_frame_code(fd, Self::code())?;
        Self::decode(fd)
    }
}

/// One of two control frames — a "read one of" position's two
/// candidates, in the order named.
pub(crate) enum Either<A, B> {
    /// The first-named candidate.
    Left(A),
    /// The second-named candidate.
    Right(B),
}

/// Read one control frame from `fd` that must be one of two frames:
/// the code byte is judged against both candidates' codes — before
/// any further byte is attempted — and the matching frame is decoded
/// and returned, `Left` for the first-named candidate, `Right` for
/// the second.  A byte that is neither, an EOF before the code, or a
/// read fault fails the read.  Today's uses are the exec reply (the
/// lengthless `ExecAck`/`ExecNAK`) and the spawn report (the
/// lengthless `SpawnConfirmation` or the payload `SpawnFault`); the
/// same shape serves any mix, since each candidate's own `decode`
/// consumes exactly what it promises.
pub(crate) fn read_either<A, B>(fd: RawFd) -> Result<Either<A, B>, FrameReadError>
where
    A: ControlFrame,
    B: ControlFrame,
{
    let left = u8::from(A::code());
    let right = u8::from(B::code());
    let mut code = [0u8; 1];
    match procx::read_some(fd, &mut code) {
        Err(e) => Err(FrameReadError::EIO(e)),
        Ok(0) => Err(FrameReadError::EOFBeforeCommandCode),
        Ok(_) => {
            if code[0] == left {
                A::decode(fd).map(Either::Left)
            } else if code[0] == right {
                B::decode(fd).map(Either::Right)
            } else {
                Err(FrameReadError::UnknownFrameCode { got: code[0] })
            }
        }
    }
}

#[derive(PartialEq)]
pub(crate) enum ControlFrameCode {
    Ready,
    ExecRequest,
    ExecAck,
    ExecNAK,
    SpawnConfirmation,
    SpawnFault,
}

impl From<ControlFrameCode> for u8 {
    /// A control frame's 1-byte wire code — the single source of truth for
    /// the wire byte that acts as header for the command.
    fn from(c: ControlFrameCode) -> u8 {
        match c {
            ControlFrameCode::Ready => 17,
            ControlFrameCode::ExecRequest => 18,
            ControlFrameCode::ExecAck => 20,
            ControlFrameCode::ExecNAK => 19,
            ControlFrameCode::SpawnConfirmation => 21,
            ControlFrameCode::SpawnFault => 22,
        }
    }
}

impl TryFrom<u8> for ControlFrameCode {
    type Error = ();

    /// A control frame's 1-byte wire code — the single source of truth for
    /// the wire byte that acts as header for the command.
    fn try_from(c: u8) -> Result<ControlFrameCode, Self::Error> {
        match c {
            17 => Ok(ControlFrameCode::Ready),
            18 => Ok(ControlFrameCode::ExecRequest),
            19 => Ok(ControlFrameCode::ExecNAK),
            20 => Ok(ControlFrameCode::ExecAck),
            21 => Ok(ControlFrameCode::SpawnConfirmation),
            22 => Ok(ControlFrameCode::SpawnFault),
            _ => Err(()),
        }
    }
}

/// Implement both halves of a payload-less `ControlFrame` from the
/// frame's name: `From` — the wire bytes are just the code byte — and
/// `ControlFrame`, whose `code()` is the same-named `ControlFrameCode`
/// variant and whose `decode` reads nothing.  The frame's name is
/// therefore its wire code's variant name; unit structs only — `Self`
/// in `decode`'s `Ok` is a value only for unit structs, so a frame
/// with a payload fails to compile.
macro_rules! lengthless_control_frame {
    ($name:ident) => {
        pub(crate) struct $name;

        impl From<$name> for Vec<u8> {
            fn from(_c: $name) -> Vec<u8> {
                vec![ControlFrameCode::$name.into()]
            }
        }

        impl ControlFrame for $name {
            fn code() -> ControlFrameCode {
                ControlFrameCode::$name
            }

            fn decode(_fd: RawFd) -> Result<Self, FrameReadError> {
                Ok(Self)
            }
        }
    };
}

lengthless_control_frame!(Ready);

lengthless_control_frame!(ExecNAK);

lengthless_control_frame!(ExecAck);

// The ExecRequest control frame.
pub(crate) struct ExecRequest(pub(crate) Vec<OsString>);

impl From<ExecRequest> for Vec<u8> {
    fn from(c: ExecRequest) -> Vec<u8> {
        let code: u8 = ControlFrameCode::ExecRequest.into();
        let payload = argv::encode(&c.0);
        let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
        [vec![code], length.to_vec(), payload].concat()
    }
}

impl ControlFrame for ExecRequest {
    fn code() -> ControlFrameCode {
        ControlFrameCode::ExecRequest
    }

    fn decode(fd: RawFd) -> Result<Self, FrameReadError> {
        let n = read_frame_size(fd)?;
        if n > MAX_CMD_BLOCK {
            // the cap fires at the command block length check: answer 125
            // and exit before transferring a single block byte
            // (wire spec section 3.3 step d)
            return Err(FrameReadError::FrameExpectationViolated(format!(
                "ExecRequest of {} bytes exceeds the {} byte cap",
                n, MAX_CMD_BLOCK,
            )));
        }
        match crate::argv::decode(&read_frame_data(fd, n)?) {
            Ok(cmd) => Ok(ExecRequest(cmd)),
            Err(why) => Err(FrameReadError::FrameDecodeError(format!(
                "ExecRequest is not valid: {why}"
            ))),
        }
    }
}

/// The wire cap on the SpawnFault payload (the 2-byte code head +
/// the message): 1 KiB.  The live messages are
/// `quoted_ellipsized`-bounded (80 display characters) plus a fixed
/// prefix, so even the multi-byte UTF-8 stretch of the ellipsized
/// window fits with room to spare; a longer payload is lane
/// garbage.  The check fires at the length, before a payload byte is
/// allocated — the command block's 4 MiB cap does not apply here, a
/// spawn report is not a command block.  The clean report
/// (`SpawnConfirmation`) is lengthless — nothing to cap.
pub(crate) const MAX_SPAWN_FAULT: usize = 1024;

/// The wire spec §3.3 command block length cap, in bytes: `N <=
/// MAX_CMD_BLOCK` is legal, `N > MAX_CMD_BLOCK` is the clean-refusal
/// class.
pub(crate) const MAX_CMD_BLOCK: usize = 0x400_000; // 4 MiB

// The spawn-report frames — the remote's report of the child-boot
// outcome to the master; the framed successor of the wire spec §3.4
// confirmation on the live path (wire spec section 3.3: it leaves after the
// exec reply, before any session frame).  Two frames, read as a
// one-of-two by `read_either`: the lengthless `SpawnConfirmation`
// (clean — `exec` succeeded, the session starts) and the
// `SpawnFault` — payload `!H code` (the fault code the master
// settles on) + the message bytes, capped at `MAX_SPAWN_FAULT`.
lengthless_control_frame!(SpawnConfirmation);

pub(crate) struct SpawnFault {
    pub(crate) code: u16,
    pub(crate) msg: Vec<u8>,
}

impl From<SpawnFault> for Vec<u8> {
    fn from(f: SpawnFault) -> Vec<u8> {
        let code: u8 = ControlFrameCode::SpawnFault.into();
        let mut payload = Vec::with_capacity(2 + f.msg.len());
        payload.extend_from_slice(&f.code.to_be_bytes());
        payload.extend_from_slice(&f.msg);
        let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
        [vec![code], length.to_vec(), payload].concat()
    }
}

impl ControlFrame for SpawnFault {
    fn code() -> ControlFrameCode {
        ControlFrameCode::SpawnFault
    }

    fn decode(fd: RawFd) -> Result<Self, FrameReadError> {
        let n = read_frame_size(fd)?;
        if n > MAX_SPAWN_FAULT {
            // the cap fires at the length check, before a payload byte
            // is allocated
            return Err(FrameReadError::FrameExpectationViolated(format!(
                "SpawnFault of {} bytes exceeds the {} byte cap",
                n, MAX_SPAWN_FAULT,
            )));
        }
        if n < 2 {
            return Err(FrameReadError::FrameDecodeError(format!(
                "SpawnFault payload of {} bytes is shorter than the 2-byte code head",
                n
            )));
        }
        let data = read_frame_data(fd, n)?;
        Ok(SpawnFault {
            code: u16::from_be_bytes([data[0], data[1]]),
            msg: data[2..].to_vec(),
        })
    }
}
