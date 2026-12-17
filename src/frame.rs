//! frame.rs — the wire contract (wire spec sections 3.3–3.5) and the
//! framing primitives both ends share.
//!
//! Normative constants (wire spec section 3.1):
//!   * `MAX_MUX_READ = 64 * 1024 - 4` — one read() scratch bound per
//!     end; the session's single bound: the read scratch, the max
//!     frame payload, the length cap, and the source-read cap.  Sized
//!     so a framed read (`4 + MAX_MUX_READ` = 65536) fits one default
//!     pipe: a poll-driven frame write can never wedge behind more
//!     than the pipe's own contents
//!
//! One header format for the whole channel — boot, spawn report, and
//! session (wire spec section 3.5): `code (1B) + length (3B BE) +
//! payload`.  The legacy 8-byte multiplex header (`!HbIx`) is retired
//! with the session port.
//!
//! Framing rules (wire spec section 3.5.4, mandatory):
//!   * the session's frames leave by the 0-or-1 incremental sender
//!     below — one frame in flight per direction, `write_some`-driven,
//!     one chunk per `poll` POLLOUT wake; the source of the channel
//!     frames is
//!     out of the poll list while a frame is in flight (the flow
//!     control keeps the back-pressure in the kernel, not in qrsh
//!     memory);
//!   * the source of the channel frames (the master's TTY; the
//!     remote's child output) is read by the source read below — one
//!     poll-driven read per wake, capped at `MAX_MUX_READ`; the
//!     scratch and the cap are owned here, in the frame layer, so the
//!     frame the loops prepare is at most `4 + MAX_MUX_READ` bytes;
//!   * reception is the 0-or-1 incremental parser below — one frame in
//!     flight per direction: the code byte selects the frame type
//!     against the direction's expected set, the length is cap-checked
//!     at the select step, and the payload is read only as much as is
//!     present, never more than the declared length (the over-read
//!     cap); a frame is dispatched only when it is whole;
//!   * a close is once-and-final per lane (lane monotonicity): each
//!     direction's expected set is stateful — it drops the closed
//!     lane's codes (the data code and the close code itself) when the
//!     close arrives; a code outside the current set — a post-close
//!     frame, a repeat close, an unknown code — fails the read as a
//!     protocol error;
//!   * one writer per fd: every outgoing edge is touched by exactly
//!     one code path per wake (the loops are single-threaded by
//!     construction, D5).

use std::ffi::OsString;
use std::{error, fmt, os::unix::io::RawFd};

use crate::{argv, procx};

/// One default pipe full minus the 4-byte frame header: a framed read
/// (`4 + MAX_MUX_READ` = 65536) fits one pipe, so a poll-driven frame
/// write can never wedge behind more than the pipe's own contents
/// (the wire spec section 3.1 constant table).
pub const MAX_MUX_READ: usize = 64 * 1024 - 4;

// --- the unframed wire spec §3.2.3 residue confirmation ---------------------

/// Decode a full unframed confirmation once the master has accumulated
/// at least `6 + ln` bytes: returns `(retval, msg_bytes)`.  The shape
/// is the wire spec §3.4 one (`!H retval`, `!I len`, exactly `len` bytes of
/// message).  It is OFF the live wire now — the live spawn report is
/// the framed `SpawnConfirmation`/`SpawnFault` pair — it survives as
/// the dead boot script's fault residue: the wire spec §3.2.3 fail classes
/// "land on this lane as confirmation 125 + msg" before the handshake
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

fn read_expected_frame_code(fd: RawFd, expected: TLVFrameCode) -> Result<(), FrameReadError> {
    let mut cmd_code = [0u8; 1];
    match procx::read_some(fd, &mut cmd_code) {
        Err(e) => Err(FrameReadError::Eio(e)),
        Ok(0) => Err(FrameReadError::IncompleteHeaderRead { read: 0 }),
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

// --- the control-frame length field -----------------------------------

/// Both payload caps are far below the 24-bit max (`0xFFFFFF`), so a
/// legal length never overflows the field.
fn len_field_encode(v: u32) -> [u8; 3] {
    [(v >> 16) as u8, (v >> 8) as u8, v as u8]
}

fn len_field_decode(b: [u8; 3]) -> usize {
    (((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32) as usize
}

fn read_frame_size(fd: RawFd) -> Result<usize, FrameReadError> {
    let mut block_len = [0u8; 3];
    let mut got = 0usize;
    while got < block_len.len() {
        match procx::read_some(fd, &mut block_len[got..]) {
            Ok(0) => {
                // one header byte (the code) left the channel before this read
                return Err(FrameReadError::IncompleteHeaderRead {
                    read: 1 + got as u32,
                });
            }
            Ok(m) => got += m,
            Err(e) => {
                return Err(FrameReadError::Eio(e));
            }
        }
    }

    Ok(len_field_decode(block_len))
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
                return Err(FrameReadError::Eio(e));
            }
        }
    }
    Ok(block)
}

#[derive(Debug)]
pub(crate) enum FrameReadError {
    /// The channel returned an OS error while the frame was in flight.
    Eio(i32),
    /// The channel carried a control frame other than the position's
    /// expected one — reported before the read consumed anything
    /// past the code byte.
    UnexpectedFrame { expected: u8, got: u8 },
    /// The channel carried a control frame that no read site is waiting for.
    UnknownFrameCode { got: u8 },
    /// The channel closed before the header finished arriving; `read`
    /// is the number of header bytes received when the read stopped.
    IncompleteHeaderRead { read: u32 },
    /// The channel closed before the payload finished arriving; `read`
    /// is the number of payload bytes received of the `wanted`.
    IncompletePayloadRead { read: usize, wanted: usize },
    /// The frame's payload is not a valid representation of the
    /// frame's content; the message names the frame and the failure.
    FrameDecodeError(String),
    /// The frame's length violated a protocol expectation; the
    /// message names the frame and the violation.
    FrameExpectationViolated(String),
}

impl fmt::Display for FrameReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eio(e) => write!(f, "I/O error {}", e),
            Self::IncompleteHeaderRead { read } => write!(
                f,
                "only read {} bytes instead of 4 for the control frame header",
                read
            ),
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

pub(crate) trait TLVFrame
where
    Self: Into<Vec<u8>>,
{
    fn code() -> TLVFrameCode;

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
/// no-payload `ExecAck`/`ExecNAK`) and the spawn report (the
/// no-payload `SpawnConfirmation` or the payload `SpawnFault`); the
/// same shape serves any mix, since each candidate's own `decode`
/// consumes exactly what it promises.
pub(crate) fn read_either<A, B>(fd: RawFd) -> Result<Either<A, B>, FrameReadError>
where
    A: TLVFrame,
    B: TLVFrame,
{
    let left = u8::from(A::code());
    let right = u8::from(B::code());
    let mut code = [0u8; 1];
    match procx::read_some(fd, &mut code) {
        Err(e) => Err(FrameReadError::Eio(e)),
        Ok(0) => Err(FrameReadError::IncompleteHeaderRead { read: 0 }),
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
pub(crate) enum TLVFrameCode {
    Ready,
    ExecRequest,
    ExecAck,
    ExecNAK,
    SpawnConfirmation,
    SpawnFault,
    // the session frames (wire spec section 3.5) — direction-specific:
    // each code has one meaning per direction, and each receiver's
    // expected set is fixed and disjoint
    StdinData,
    StdoutData,
    StderrData,
    StdinClosed,
    StdoutClosed,
    StderrClosed,
}

impl From<TLVFrameCode> for u8 {
    /// A frame's 1-byte wire code — the single source of truth for the
    /// wire byte that heads the frame.
    fn from(c: TLVFrameCode) -> u8 {
        match c {
            TLVFrameCode::Ready => 17,
            TLVFrameCode::ExecRequest => 18,
            TLVFrameCode::ExecNAK => 19,
            TLVFrameCode::ExecAck => 20,
            TLVFrameCode::SpawnConfirmation => 21,
            TLVFrameCode::SpawnFault => 22,
            TLVFrameCode::StdinData => 23,
            TLVFrameCode::StdoutData => 24,
            TLVFrameCode::StderrData => 25,
            TLVFrameCode::StdinClosed => 26,
            TLVFrameCode::StdoutClosed => 27,
            TLVFrameCode::StderrClosed => 28,
        }
    }
}

impl TryFrom<u8> for TLVFrameCode {
    type Error = ();

    /// A frame's 1-byte wire code — the single source of truth for the
    /// wire byte that heads the frame.
    fn try_from(c: u8) -> Result<TLVFrameCode, Self::Error> {
        match c {
            17 => Ok(TLVFrameCode::Ready),
            18 => Ok(TLVFrameCode::ExecRequest),
            19 => Ok(TLVFrameCode::ExecNAK),
            20 => Ok(TLVFrameCode::ExecAck),
            21 => Ok(TLVFrameCode::SpawnConfirmation),
            22 => Ok(TLVFrameCode::SpawnFault),
            23 => Ok(TLVFrameCode::StdinData),
            24 => Ok(TLVFrameCode::StdoutData),
            25 => Ok(TLVFrameCode::StderrData),
            26 => Ok(TLVFrameCode::StdinClosed),
            27 => Ok(TLVFrameCode::StdoutClosed),
            28 => Ok(TLVFrameCode::StderrClosed),
            _ => Err(()),
        }
    }
}

/// Implement both halves of a no-payload `TLVFrame` from the
/// frame's name: `From` — the wire bytes are the code byte plus a
/// zeroed length — and `TLVFrame`, whose `code()` is the
/// same-named `TLVFrameCode` variant and whose `decode` verifies
/// the length is zero.  The frame's name is therefore its wire
/// code's variant name; unit structs only — `Self` in `decode`'s
/// `Ok` is a value only for unit structs, so a frame with a payload
/// fails to compile.
macro_rules! no_payload_tlv_frame {
    ($name:ident) => {
        pub(crate) struct $name;

        impl From<$name> for Vec<u8> {
            fn from(_c: $name) -> Vec<u8> {
                vec![TLVFrameCode::$name.into(), 0, 0, 0]
            }
        }

        impl TLVFrame for $name {
            fn code() -> TLVFrameCode {
                TLVFrameCode::$name
            }

            fn decode(fd: RawFd) -> Result<Self, FrameReadError> {
                let ln = read_frame_size(fd)?;
                if ln != 0 {
                    return Err(FrameReadError::FrameExpectationViolated(format!(
                        "{} carries a {}-byte length (expected 0)",
                        stringify!($name),
                        ln
                    )));
                }
                Ok(Self)
            }
        }
    };
}

no_payload_tlv_frame!(Ready);

no_payload_tlv_frame!(ExecNAK);

no_payload_tlv_frame!(ExecAck);

// The ExecRequest control frame.
pub(crate) struct ExecRequest(pub(crate) Vec<OsString>);

impl From<ExecRequest> for Vec<u8> {
    fn from(c: ExecRequest) -> Vec<u8> {
        let code: u8 = TLVFrameCode::ExecRequest.into();
        let payload = argv::encode(&c.0);
        let length = len_field_encode(payload.len() as u32);
        [vec![code], length.to_vec(), payload].concat()
    }
}

impl TLVFrame for ExecRequest {
    fn code() -> TLVFrameCode {
        TLVFrameCode::ExecRequest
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
/// (`SpawnConfirmation`) is no-payload — nothing to cap.
pub(crate) const MAX_SPAWN_FAULT: usize = 1024;

/// The wire spec §3.3 command block length cap, in bytes: `N <=
/// MAX_CMD_BLOCK` is legal, `N > MAX_CMD_BLOCK` is the clean-refusal
/// class.
pub(crate) const MAX_CMD_BLOCK: usize = 0x400_000; // 4 MiB

// The spawn-report frames — the remote's report of the child-boot
// outcome to the master; the framed successor of the wire spec §3.4
// confirmation on the live path (wire spec section 3.3: it leaves after the
// exec reply, before any session frame).  Two frames, read as a
// one-of-two by `read_either`: the no-payload `SpawnConfirmation`
// (clean — `exec` succeeded, the session starts) and the
// `SpawnFault` — payload `!H code` (the fault code the master
// settles on) + the message bytes, capped at `MAX_SPAWN_FAULT`.
no_payload_tlv_frame!(SpawnConfirmation);

pub(crate) struct SpawnFault {
    pub(crate) code: u16,
    pub(crate) msg: Vec<u8>,
}

impl From<SpawnFault> for Vec<u8> {
    fn from(f: SpawnFault) -> Vec<u8> {
        let code: u8 = TLVFrameCode::SpawnFault.into();
        let mut payload = Vec::with_capacity(2 + f.msg.len());
        payload.extend_from_slice(&f.code.to_be_bytes());
        payload.extend_from_slice(&f.msg);
        let length = len_field_encode(payload.len() as u32);
        [vec![code], length.to_vec(), payload].concat()
    }
}

impl TLVFrame for SpawnFault {
    fn code() -> TLVFrameCode {
        TLVFrameCode::SpawnFault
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

// --- the session frames (wire spec section 3.5, codes 23-28) ----------------

/// Implement the session's data frames from the frame's name: `From`
/// lays `code + 3-byte length + payload` (the `TLVFrame` header, wire
/// spec section 3.5), and `TLVFrame::decode` is the blocking
/// boot-shaped read of the same shape — the wire-contract roundtrip;
/// the session loops themselves receive by the incremental parser
/// below, and send by the incremental sender.  The payload is capped
/// at `MAX_MUX_READ` at the length (the sender is trusted —
/// self-delivery, section 8 of the port design — the cap guards
/// channel corruption).
macro_rules! session_data_frame {
    ($name:ident) => {
        pub(crate) struct $name(pub(crate) Vec<u8>);

        impl From<$name> for Vec<u8> {
            fn from(f: $name) -> Vec<u8> {
                let code: u8 = TLVFrameCode::$name.into();
                let length = len_field_encode(f.0.len() as u32);
                [vec![code], length.to_vec(), f.0].concat()
            }
        }

        impl TLVFrame for $name {
            fn code() -> TLVFrameCode {
                TLVFrameCode::$name
            }

            fn decode(fd: RawFd) -> Result<Self, FrameReadError> {
                let n = read_frame_size(fd)?;
                if n > MAX_MUX_READ {
                    return Err(FrameReadError::FrameExpectationViolated(format!(
                        "{} of {} bytes exceeds the {} byte cap",
                        stringify!($name),
                        n,
                        MAX_MUX_READ,
                    )));
                }
                Ok(Self(read_frame_data(fd, n)?))
            }
        }
    };
}

session_data_frame!(StdinData);

session_data_frame!(StdoutData);

session_data_frame!(StderrData);

// The session close frames — no-payload, and once-and-final per lane
// (lane monotonicity, wire spec section 3.5): the parser's expected
// set drops the lane's codes when the close is dispatched.
no_payload_tlv_frame!(StdinClosed);

no_payload_tlv_frame!(StdoutClosed);

no_payload_tlv_frame!(StderrClosed);

/// One whole session frame, demuxed by code: the session loops'
/// dispatch is a straight `match` over this (wire spec section 3.5 —
/// the frame type is direction-specific, each receiver's set fixed
/// and disjoint).
#[derive(Debug)]
pub(crate) enum SessionFrame {
    /// Code 23 — master to remote: the keystroke bytes (child stdin).
    StdinData(Vec<u8>),
    /// Code 24 — remote to master: the child's stdout bytes.
    StdoutData(Vec<u8>),
    /// Code 25 — remote to master: the child's stderr bytes.
    StderrData(Vec<u8>),
    /// Code 26 — both directions, one meaning per direction: master
    /// to remote — the TTY EOF, close the child stdin; remote to
    /// master — the child closed its own stdin, close the local
    /// stdin (each parser's stdin lane is close-only and
    /// once-and-final, so each end sees it at most once).
    StdinClosed,
    /// Code 27 — remote to master: the child's stdout EOF.
    StdoutClosed,
    /// Code 28 — remote to master: the child's stderr EOF.
    StderrClosed,
}

impl SessionFrame {
    /// The data variant of a selected code (the parser's set members
    /// only — the close codes are handled by their own arm).
    fn data_from_code(code: u8, payload: Vec<u8>) -> SessionFrame {
        match code {
            23 => SessionFrame::StdinData(payload),
            24 => SessionFrame::StdoutData(payload),
            25 => SessionFrame::StderrData(payload),
            _ => unreachable!("the parser selects only the set's data codes"),
        }
    }

    /// The close variant of a selected code (the parser's set members
    /// only).
    fn close_from_code(code: u8) -> SessionFrame {
        match code {
            26 => SessionFrame::StdinClosed,
            27 => SessionFrame::StdoutClosed,
            28 => SessionFrame::StderrClosed,
            _ => unreachable!("the parser selects only the set's close codes"),
        }
    }
}

/// The display name of a session wire code — the parser's error
/// messages name the frame and the violation.
fn session_code_name(code: u8) -> &'static str {
    match code {
        23 => "StdinData",
        24 => "StdoutData",
        25 => "StderrData",
        26 => "StdinClosed",
        27 => "StdoutClosed",
        28 => "StderrClosed",
        _ => "unknown",
    }
}

// --- the session's incremental I/O (wire spec section 3.5.4) ---------------

/// One lane of a direction's expected set: the lane's data code and
/// close code, live until the lane's close frame arrives.  A lane may
/// be close-only — `data` is 0 (no data code of its own): the master's
/// channel input carries the remote's child-stdin-close report (code
/// 26, remote to master) on such a lane, with no matching data code;
/// the remote's channel input carries the master's local-sink-death
/// reports (codes 27/28, master to remote) on two more (wire spec
/// section 3.5.2, one meaning per direction).  Lane monotonicity
/// (wire spec section 3.5): the close is once-and-final — it drops
/// BOTH codes from the set; any later frame of either is the protocol
/// error the sessions apply (port design section 10).
#[derive(Clone, Copy)]
struct Lane {
    /// The lane's data code — 0 for a close-only lane.
    data: u8,
    close: u8,
    live: bool,
}

/// The session's 0-or-1 inbound state: at most one frame in flight at
/// a time — the code, the length, the payload, collected across
/// `poll`-ready wakes by `step`.
#[derive(Clone)]
enum Phase {
    /// Between frames: the next byte is a code.
    Code,
    /// The code is selected (lane `lane`); the 3-byte length is being
    /// collected.
    Length {
        code: u8,
        lane: usize,
        got: [u8; 3],
        n: usize,
    },
    /// The length is in (`want` bytes, cap-checked at the select
    /// step); the payload is being collected.
    Payload {
        code: u8,
        lane: usize,
        want: usize,
        payload: Vec<u8>,
    },
}

/// The session's 0-or-1 incremental parser (wire spec section 3.5.4):
/// one inbound frame in flight at a time.  Each `step` call is ONE
/// `read_some`, sized to what the current phase still needs — the
/// over-read cap: a frame never spills into the next one; the length
/// is cap-checked at the select step (`MAX_MUX_READ`); the code is
/// selected against the direction's stateful expected set (lane
/// monotonicity — a close drops its lane's codes, so a post-close
/// frame, a repeat close, or an unknown code fails the read as a
/// protocol error).  One `step` call is one read, so it never blocks
/// (the channel is `poll`-ready at the call); a frame is dispatched
/// only when it is whole; a channel EOF mid-frame is the `Incomplete*`
/// errors (the sessions' normal channel-end — the master's P18, the
/// remote's P6).
pub struct SessionParser {
    /// The direction's lanes: the master's channel input is the
    /// remote's child output (the stdout and stderr lanes) plus the
    /// close-only stdin lane (the child-stdin-close report, code 26,
    /// remote to master); the remote's channel input is the master's
    /// keyboard (the stdin lane) plus two close-only lanes — the
    /// master's local-sink-death reports (code 27 the local stdout,
    /// code 28 the saved stderr, master to remote).
    lanes: [Lane; 3],
    phase: Phase,
}

impl SessionParser {
    /// The master's channel input (proxy to master): the remote's
    /// child output — the `StdoutData`/`StdoutClosed` and
    /// `StderrData`/`StderrClosed` lanes — plus the close-only stdin
    /// lane: the child-stdin-close report (`StdinClosed`, code 26,
    /// remote to master; the master's own `StdinData` lane never
    /// appears here — the keystroke direction is master to remote).
    pub fn master() -> Self {
        SessionParser {
            lanes: [
                Lane {
                    data: u8::from(TLVFrameCode::StdoutData),
                    close: u8::from(TLVFrameCode::StdoutClosed),
                    live: true,
                },
                Lane {
                    data: u8::from(TLVFrameCode::StderrData),
                    close: u8::from(TLVFrameCode::StderrClosed),
                    live: true,
                },
                Lane {
                    // close-only: no data code, the close report only
                    data: 0,
                    close: u8::from(TLVFrameCode::StdinClosed),
                    live: true,
                },
            ],
            phase: Phase::Code,
        }
    }

    /// The remote's channel input (master to remote): the master's
    /// keyboard — the `StdinData`/`StdinClosed` lane — plus two
    /// close-only lanes: the master's local-sink-death reports, code
    /// 27 (the local stdout died — the remote closes the child's
    /// stdout read end, the child's next write EPIPEs) and code 28
    /// (the saved stderr died — the child's stderr read end).  The
    /// data codes 24/25 stay out of this direction's set: the child's
    /// output only ever flows remote to master.
    pub fn remote() -> Self {
        SessionParser {
            lanes: [
                Lane {
                    data: u8::from(TLVFrameCode::StdinData),
                    close: u8::from(TLVFrameCode::StdinClosed),
                    live: true,
                },
                Lane {
                    // close-only: the local-stdout-death report
                    data: 0,
                    close: u8::from(TLVFrameCode::StdoutClosed),
                    live: true,
                },
                Lane {
                    // close-only: the saved-stderr-death report
                    data: 0,
                    close: u8::from(TLVFrameCode::StderrClosed),
                    live: true,
                },
            ],
            phase: Phase::Code,
        }
    }

    /// Select the code against the direction's current expected set —
    /// the lane's data or close code, while the lane is live.  The
    /// data-code match requires a nonzero data code: a close-only lane
    /// (`data: 0`) must not select a code-0 byte (there is no lane for
    /// it — `UnknownFrameCode`).  `None` — a post-close frame, a
    /// repeat close, an unknown code — is the protocol error
    /// (`UnknownFrameCode`).
    fn lane_of(&self, code: u8) -> Option<usize> {
        self.lanes.iter().position(|l| {
            l.live && (l.close == code || (l.data != 0 && l.data == code))
        })
    }

    /// One `poll`-ready advance: one read of what the current phase
    /// still needs, the state machine as far as those bytes take it.
    /// `Ok(Some)` — a whole frame: dispatch it; `Ok(None)` — the frame
    /// is in flight: resume on the next wake; `Err` — the channel went
    /// EOF mid-frame (the `Incomplete*` errors — the sessions' normal
    /// channel-end), a read fault (`Eio`), or a lane protocol error
    /// (`UnknownFrameCode` / `FrameExpectationViolated`).
    pub fn step(&mut self, fd: RawFd) -> Result<Option<SessionFrame>, FrameReadError> {
        // the phase is taken out and restored at the end of the arm —
        // the arm works on owned values, so the state machine advances
        // without borrowing and reassigning in the same breath
        let phase = std::mem::replace(&mut self.phase, Phase::Code);
        let result = match phase {
            Phase::Code => {
                let mut b = [0u8; 1];
                match procx::read_some(fd, &mut b) {
                    Err(e) => Err(FrameReadError::Eio(e)),
                    Ok(0) => Err(FrameReadError::IncompleteHeaderRead { read: 0 }),
                    Ok(_) => match self.lane_of(b[0]) {
                        None => Err(FrameReadError::UnknownFrameCode { got: b[0] }),
                        Some(lane) => {
                            self.phase = Phase::Length {
                                code: b[0],
                                lane,
                                got: [0; 3],
                                n: 0,
                            };
                            Ok(None)
                        }
                    },
                }
            }
            Phase::Length {
                code,
                lane,
                mut got,
                n,
            } => {
                let mut head = [0u8; 3];
                match procx::read_some(fd, &mut head[..3 - n]) {
                    Err(e) => Err(FrameReadError::Eio(e)),
                    Ok(0) => Err(FrameReadError::IncompleteHeaderRead {
                        read: (1 + n) as u32,
                    }),
                    Ok(m) => {
                        got[n..n + m].copy_from_slice(&head[..m]);
                        let n = n + m;
                        if n < 3 {
                            self.phase = Phase::Length { code, lane, got, n };
                            return Ok(None);
                        }
                        let ln = len_field_decode(got);
                        if self.lanes[lane].close == code {
                            // the close frame: no payload, and the
                            // length field says so
                            if ln != 0 {
                                return Err(FrameReadError::FrameExpectationViolated(format!(
                                    "{} carries a {}-byte length (expected 0)",
                                    session_code_name(code),
                                    ln
                                )));
                            }
                            // the close is once-and-final: drop the
                            // lane's codes from the expected set
                            self.lanes[lane].live = false;
                            // the phase stays Code (the default the
                            // take put there)
                            return Ok(Some(SessionFrame::close_from_code(code)));
                        }
                        if ln > MAX_MUX_READ {
                            // the cap fires at the select step, before
                            // a payload byte is allocated
                            return Err(FrameReadError::FrameExpectationViolated(format!(
                                "{} of {} bytes exceeds the {} byte cap",
                                session_code_name(code),
                                ln,
                                MAX_MUX_READ
                            )));
                        }
                        if ln == 0 {
                            // a data frame with an empty payload is
                            // whole at the length
                            return Ok(Some(SessionFrame::data_from_code(code, Vec::new())));
                        }
                        self.phase = Phase::Payload {
                            code,
                            lane,
                            want: ln,
                            payload: Vec::with_capacity(ln),
                        };
                        Ok(None)
                    }
                }
            }
            Phase::Payload {
                code,
                lane,
                want,
                mut payload,
            } => {
                // the over-read cap: the read is sized to the declared
                // length's remainder — it cannot spill into the next
                // frame (`want` is cap-checked at the select step, so
                // the scratch is bounded by `MAX_MUX_READ`)
                let remaining = want - payload.len();
                let mut scratch = vec![0u8; remaining];
                match procx::read_some(fd, &mut scratch) {
                    Err(e) => Err(FrameReadError::Eio(e)),
                    Ok(0) => Err(FrameReadError::IncompletePayloadRead {
                        read: payload.len(),
                        wanted: want,
                    }),
                    Ok(m) => {
                        payload.extend_from_slice(&scratch[..m]);
                        if payload.len() < want {
                            self.phase = Phase::Payload {
                                code,
                                lane,
                                want,
                                payload,
                            };
                            return Ok(None);
                        }
                        // the data lane stays open: dispatch the frame,
                        // the next one begins on the next wake (the
                        // phase stays Code — the take's default)
                        Ok(Some(SessionFrame::data_from_code(code, payload)))
                    }
                }
            }
        };
        result
    }
}

/// Writes as much of a frame as it can write into a sink.
/// The session's 0-or-1 outbound state, carried as one type by the
/// session loops' poll loop (a `let mut` holds one type across wakes).
/// At most one frame is in flight at a time, and the state is a
/// typestate: `Empty` (no frame) is the only state that can prepare a
/// lane's frame (the `frame_*` methods); `InFlight` (the frame's
/// bytes — 4-byte header plus payload, laid by the lane frame's
/// `From` — plus the send offset) is the only state that can advance
/// it (`write_some`).  The loops prepare at most one frame (while
/// `empty`), add the channel to the poll list for POLLOUT while the
/// slot is filled (the source exclusion, wire spec section 3.5.4), and
/// call `write_some` on each writable wake — one chunk per wake, the
/// offset advanced, the slot cleared on completion or on a write
/// failure (the failure is the call-site's demotion: the frame is
/// lost — the pipe is single-writer and poll-driven, so the failure is
/// an EPIPE, the peer is already gone; the call-sites drop it without
/// a line — the session's own settle reports the channel's fate — and
/// the next `frame_*` re-lays from scratch).  The lane-specific
/// `frame_*` and `write_some` exist only on the state they require;
/// the call-sites' matches name the other state as an
/// `unreachable!` — reaching it means the poll-list membership regressed, so
/// the program aborts into the catch-all rather than corrupt the wire.
pub(crate) enum FrameWriter {
    /// No frame in flight — the only state that can prepare
    /// (`frame_*`).
    Empty(WriterEmpty),
    /// A frame is in flight — the only state that can advance
    /// (`write_some`).
    InFlight(WriterInFlight),
}

/// The empty state of the outbound slot: no frame in flight.  The only
/// state that can prepare a lane's frame (the `frame_*` methods).
pub(crate) struct WriterEmpty;

/// The in-flight state of the outbound slot: the frame's wire bytes and
/// the send offset.  The only state that can advance the frame
/// (`write_some`).
pub(crate) struct WriterInFlight {
    buf: Vec<u8>,
    off: usize,
}

/// The frames the stdin lane can send — `frame_stdin` takes exactly
/// these, nothing else (no raw bytes, no other lane's frame).
pub(crate) trait StdinFrame: Into<Vec<u8>> {}
impl StdinFrame for StdinData {}
impl StdinFrame for StdinClosed {}

/// The frames the stdout lane can send — `frame_stdout` takes exactly
/// these, nothing else (no raw bytes, no other lane's frame).
pub(crate) trait StdoutFrame: Into<Vec<u8>> {}
impl StdoutFrame for StdoutData {}
impl StdoutFrame for StdoutClosed {}

/// The frames the stderr lane can send — `frame_stderr` takes exactly
/// these, nothing else (no raw bytes, no other lane's frame).
pub(crate) trait StderrFrame: Into<Vec<u8>> {}
impl StderrFrame for StderrData {}
impl StderrFrame for StderrClosed {}

impl FrameWriter {
    pub(crate) fn new() -> Self {
        FrameWriter::Empty(WriterEmpty)
    }

    /// Is a frame in flight?  The source exclusion asks this: the source fd
    /// (the master's TTY; the remote's child stdout/stderr) is out of
    /// the poll list while this is false (wire spec section 3.5.4 —
    /// the back-pressure stays in the kernel, not in qrsh memory).
    pub(crate) fn empty(&self) -> bool {
        matches!(self, FrameWriter::Empty(_))
    }
}

impl WriterEmpty {
    /// Queue the stdin lane's frame, laying it into the slot.  Only the
    /// empty state can prepare (the slot must be empty — the loops
    /// prepare only while `empty()`).
    pub(crate) fn frame_stdin<T: StdinFrame>(self, f: T) -> FrameWriter {
        FrameWriter::InFlight(WriterInFlight {
            buf: f.into(),
            off: 0,
        })
    }

    /// Queue the stdout lane's frame, laying it into the slot.  Only the
    /// empty state can prepare (the slot must be empty — the loops
    /// prepare only while `empty()`).
    pub(crate) fn frame_stdout<T: StdoutFrame>(self, f: T) -> FrameWriter {
        FrameWriter::InFlight(WriterInFlight {
            buf: f.into(),
            off: 0,
        })
    }

    /// Queue the stderr lane's frame, laying it into the slot.  Only the
    /// empty state can prepare (the slot must be empty — the loops
    /// prepare only while `empty()`).
    pub(crate) fn frame_stderr<T: StderrFrame>(self, f: T) -> FrameWriter {
        FrameWriter::InFlight(WriterInFlight {
            buf: f.into(),
            off: 0,
        })
    }
}

impl WriterInFlight {
    /// One `write_some` of the next chunk — the channel is
    /// `poll`-writable at the call (POLLOUT).  POLLOUT guarantees at
    /// least one byte of room, not the whole frame: on this blocking
    /// fd the write can still block until the peer drains the pipe's
    /// pre-existing contents (the frame is pipe-bounded —
    /// `4 + MAX_MUX_READ` = one default pipe full — so the peer's
    /// drain always makes the room; a dead peer tears the write with
    /// `EPIPE` instead).  `Ok` is the new state (still `InFlight` on
    /// a partial write, `Empty` on completion); `Err` is the write
    /// failure's errno, captured before the slot clears (the frame is
    /// lost — see the type's doc) and handed to the call-site's
    /// demotion, which drops it without a line: the pipe is
    /// single-writer and poll-driven, so the failure is an EPIPE — the
    /// peer is already gone, and the session's own settle reports the
    /// channel's fate.
    pub(crate) fn write_some(self, fd: RawFd) -> Result<FrameWriter, FrameWriteError> {
        let WriterInFlight { buf, off } = self;
        match procx::write_some(fd, &buf[off..]) {
            Ok(n) => {
                let off = off + n;
                if off == buf.len() {
                    Ok(FrameWriter::Empty(WriterEmpty))
                } else {
                    Ok(FrameWriter::InFlight(WriterInFlight { buf, off }))
                }
            }
            Err(e) => Err(FrameWriteError(e)),
        }
    }
}

/// Reads from a source and produces a frame containing as much data
/// as the data was read.
/// The session's source read (wire spec section 3.5.4): the source
/// of the channel frames — the master's TTY (the child's stdin), the
/// remote's child stdout/stderr — is read through this, one
/// poll-driven `read_some` per wake, capped at `MAX_MUX_READ`, so the
/// frame it prepares is at most `4 + MAX_MUX_READ` bytes.  The
/// scratch and the cap are owned here, with the rest of the wire
/// machinery: one instance per end, allocated once — no per-wake
/// churn.  Each lane's read returns the lane's own frame pair —
/// `Left` — the bytes read, the lane's data frame; `Right` — the
/// source's EOF, the lane's close frame (once, lane monotonicity);
/// `Err` — the read's errno, the call-site's demotion.
pub struct SourceReader {
    scratch: Vec<u8>,
}

/// One poll-driven read of a source lane (wire spec section 3.5.4):
/// the bytes read become the lane's data frame (`Either::Left`); the
/// source's EOF becomes the lane's close frame (`Either::Right`).
/// The source is poll-ready at the call, so it cannot block; the
/// read is capped at `MAX_MUX_READ` by the scratch's size.
macro_rules! source_lane_read {
    ($method:ident, $data:ident, $close:ident) => {
        #[doc = concat!(
                            "One poll-driven read of the `",
                            stringify!($data),
                            "` source lane — the source is poll-ready at the call, so it cannot \
             block.  `Left` — the bytes read (at most `MAX_MUX_READ`), the \
             lane's data frame; `Right` — the source's EOF, the lane's close \
             frame; `Err` — the read's errno."
                        )]
        pub fn $method(&mut self, fd: RawFd) -> Result<Either<$data, $close>, i32> {
            match procx::read_some(fd, &mut self.scratch) {
                Ok(0) => Ok(Either::Right($close)),
                Ok(m) => Ok(Either::Left($data(self.scratch[..m].to_vec()))),
                Err(e) => Err(e),
            }
        }
    };
}

impl SourceReader {
    pub fn new() -> Self {
        SourceReader {
            scratch: vec![0u8; MAX_MUX_READ],
        }
    }

    source_lane_read!(read_stdin, StdinData, StdinClosed);
    source_lane_read!(read_stdout, StdoutData, StdoutClosed);
    source_lane_read!(read_stderr, StderrData, StderrClosed);
}

// --- the sinks' pending buffers (main spec sections 4.3.7 / 4.4.6) ----------

/// A sink's pending bytes: the framed bytes the sink has not taken
/// yet.  One type serves every sink of both roles — the master's two
/// local sinks (the local stdout, the saved stderr) and the remote's
/// child-stdin sink.  The sinks are `O_NONBLOCK` (the master: the
/// `NonblockGuard` at the session's entry; the remote: from spawn),
/// so a full sink pipe cannot block the loop — the bytes wait here
/// and leave on the sink's POLLOUT wake (the flush branch).  `close`
/// carries the peer's close frame (the master: `*Closed`, P16; the
/// remote: `StdinClosed`, P7): the close is deferred until the
/// pending bytes are out, so the reader sees every framed byte
/// before the EOF.  `buf` is bounded, about two frames: the master's
/// channel is out of the read side while the buffer is non-empty
/// (the read-side hold — the remaining tail waits in the pipe, its
/// own contents bound it); the remote's channel entry asks for HUP
/// only (at most one frame more can arrive — the peer's 0-or-1
/// sender plus the channel pipe's own buffer).  The loop never
/// touches `buf` or `off` directly: framing appends through
/// `append`, flushing through `flush`; the demotion and the drop
/// policy are the loops' own (the master's P15; the remote's P9 and
/// its channel-EOF settle).
pub(crate) struct SinkPending {
    /// The framed bytes, `off..` still owed to the sink.
    pub(crate) buf: Vec<u8>,
    /// The flush offset into `buf`.
    pub(crate) off: usize,
    /// The deferred close frame: close the sink when `off` reaches
    /// `buf.len()`.
    pub(crate) close: bool,
}

impl SinkPending {
    /// Append a data frame's payload behind the flush offset — the
    /// sink takes the remainder first, then the appendage, on the
    /// same lane.
    pub(crate) fn append(&mut self, payload: &[u8]) {
        self.buf.extend_from_slice(payload);
    }

    /// Write the remainder to the sink in one `write_some` (the sink
    /// is `O_NONBLOCK`: a full pipe returns a short count, never
    /// blocks the loop).  `Ok(None)` — the remainder is out;
    /// `Ok(Some(self))` — a short write re-parks the remainder for
    /// the next POLLOUT wake; `Err(errno)` — the write failed (the
    /// demotion is the caller's).
    pub(crate) fn flush(mut self, fd: RawFd) -> Result<Option<SinkPending>, i32> {
        let n = procx::write_some(fd, &self.buf[self.off..])?;
        self.off += n;
        if self.off < self.buf.len() {
            Ok(Some(self))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_no_payload_laying<T: TLVFrame + Into<Vec<u8>>>(frame: T, code: u8) {
        let bytes = frame.into();
        assert_eq!(bytes, vec![code, 0, 0, 0]);
    }

    #[test]
    fn no_payload_frames_lay_a_zeroed_header() {
        assert_no_payload_laying(Ready, 17);
        assert_no_payload_laying(ExecNAK, 19);
        assert_no_payload_laying(ExecAck, 20);
        assert_no_payload_laying(SpawnConfirmation, 21);
        // the session close frames: once-and-final per lane, no payload
        assert_no_payload_laying(StdinClosed, 26);
        assert_no_payload_laying(StdoutClosed, 27);
        assert_no_payload_laying(StderrClosed, 28);
    }

    #[test]
    fn payload_frames_lay_a_three_byte_length() {
        // the §3.3 example: `echo yes` -> `echo\0yes\0`, N = 9
        let req = ExecRequest(vec![OsString::from("echo"), OsString::from("yes")]);
        let bytes: Vec<u8> = req.into();
        assert_eq!(&bytes[..4], [18, 0, 0, 9]);
        assert_eq!(&bytes[4..], b"echo\0yes\0");

        let fault = SpawnFault {
            code: 127,
            msg: vec![b'a', b'b', b'c'],
        };
        let bytes: Vec<u8> = fault.into();
        assert_eq!(&bytes[..4], [22, 0, 0, 5]);
        assert_eq!(&bytes[4..6], [0, 127]);
        assert_eq!(&bytes[6..], b"abc");
    }

    // The `PipeReader` is returned alongside its `RawFd` so the read
    // end stays open for the test's lifetime (the fd is borrowed
    // from it).
    fn pipe_rd_wr() -> (RawFd, std::io::PipeReader, std::io::PipeWriter) {
        use std::io::pipe;
        use std::os::unix::io::AsRawFd;
        let (rd, wr) = pipe().expect("pipe");
        (rd.as_raw_fd(), rd, wr)
    }

    #[test]
    fn no_payload_decode_accepts_a_zero_length() {
        use std::io::Write;
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        wr.write_all(&[17, 0, 0, 0]).unwrap();
        assert!(Ready::try_read(rd).is_ok());

        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        wr.write_all(&[21, 0, 0, 0]).unwrap();
        assert!(SpawnConfirmation::try_read(rd).is_ok());
    }

    #[test]
    fn no_payload_decode_refuses_a_nonzero_length() {
        use std::io::Write;
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        wr.write_all(&[20, 1, 0, 0]).unwrap();
        match ExecAck::try_read(rd) {
            Err(FrameReadError::FrameExpectationViolated(why)) => {
                assert!(why.contains("expected 0"), "got: {why}");
            }
            Err(other) => panic!("expected FrameExpectationViolated, got: {other:?}"),
            Ok(_) => panic!("a non-zero length must be refused"),
        }
    }

    #[test]
    fn session_data_frames_lay_code_length_payload() {
        let bytes: Vec<u8> = StdinData(vec![b'a', b'b', b'c']).into();
        assert_eq!(bytes, vec![23, 0, 0, 3, b'a', b'b', b'c']);

        let bytes: Vec<u8> = StdoutData(b"child out".to_vec()).into();
        assert_eq!(
            bytes,
            vec![24, 0, 0, 9, b'c', b'h', b'i', b'l', b'd', b' ', b'o', b'u', b't']
        );

        let bytes: Vec<u8> = StderrData(vec![]).into();
        assert_eq!(bytes, vec![25, 0, 0, 0]);
    }

    #[test]
    fn parser_dispatches_a_data_frame_incrementally() {
        use std::io::Write;
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::master();
        // one step is one read: the code, then the length, then the
        // payload — the frame dispatches only when it is whole
        wr.write_all(&[24, 0, 0, 3]).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        wr.write_all(b"abc").unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the length
        match parser.step(rd) {
            Ok(Some(SessionFrame::StdoutData(p))) => assert_eq!(p, b"abc"),
            other => panic!("expected StdoutData after the payload, got {other:?}"),
        }
        // the second frame of the same lane follows on the next wakes
        wr.write_all(&[25, 0, 0, 2, b'x', b'y']).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        assert!(matches!(parser.step(rd), Ok(None))); // the length
        match parser.step(rd) {
            Ok(Some(SessionFrame::StderrData(p))) => assert_eq!(p, b"xy"),
            other => panic!("expected StderrData, got {other:?}"),
        }
    }

    #[test]
    fn parser_dispatches_a_close_frame_and_enforces_lane_monotonicity() {
        use std::io::Write;
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::master();
        wr.write_all(&[27, 0, 0, 0]).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        match parser.step(rd) {
            Ok(Some(SessionFrame::StdoutClosed)) => {}
            other => panic!("expected StdoutClosed, got {other:?}"),
        }
        // the lane is closed: the data code is out of the set — a
        // protocol error (the rejected frame's remainder stays in the
        // pipe: the error left the parser in Code)
        wr.write_all(&[24, 0, 0, 1, b'z']).unwrap();
        match parser.step(rd) {
            Err(FrameReadError::UnknownFrameCode { got }) => assert_eq!(got, 24),
            other => panic!("expected UnknownFrameCode for post-close data, got {other:?}"),
        }
        // and the close code itself is out of the set too — the repeat
        // close is a protocol error (fresh pipe: no residue in flight)
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::master();
        wr.write_all(&[27, 0, 0, 0]).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        match parser.step(rd) {
            Ok(Some(SessionFrame::StdoutClosed)) => {}
            other => panic!("expected StdoutClosed, got {other:?}"),
        }
        wr.write_all(&[27, 0, 0, 0]).unwrap();
        match parser.step(rd) {
            Err(FrameReadError::UnknownFrameCode { got }) => assert_eq!(got, 27),
            other => panic!("expected UnknownFrameCode for the repeat close, got {other:?}"),
        }
    }

    #[test]
    fn parser_rejects_a_length_over_the_cap_and_a_close_with_payload() {
        use std::io::Write;
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::master();
        // 0xFFFFFF > MAX_MUX_READ — the cap fires at the select step
        wr.write_all(&[24, 0xFF, 0xFF, 0xFF]).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        match parser.step(rd) {
            Err(FrameReadError::FrameExpectationViolated(why)) => {
                assert!(why.contains("exceeds"), "got: {why}")
            }
            other => panic!("expected the length cap, got {other:?}"),
        }
        // a close frame with a nonzero length is a protocol violation
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::remote();
        wr.write_all(&[26, 0, 0, 1]).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        match parser.step(rd) {
            Err(FrameReadError::FrameExpectationViolated(why)) => {
                assert!(why.contains("expected 0"), "got: {why}")
            }
            other => panic!("expected the close length check, got {other:?}"),
        }
    }

    #[test]
    fn parser_takes_each_directions_own_set() {
        use std::io::Write;
        // the remote's channel input: only the stdin lane
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::remote();
        wr.write_all(&[23, 0, 0, 2, b'h', b'i']).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        assert!(matches!(parser.step(rd), Ok(None))); // the length
        match parser.step(rd) {
            Ok(Some(SessionFrame::StdinData(p))) => assert_eq!(p, b"hi"),
            other => panic!("expected StdinData, got {other:?}"),
        }
        // an out-of-set frame on the remote's lane (a StdoutData the
        // master never sends) is a protocol error
        wr.write_all(&[24, 0, 0, 1, b'z']).unwrap();
        match parser.step(rd) {
            Err(FrameReadError::UnknownFrameCode { got }) => assert_eq!(got, 24),
            other => panic!("expected UnknownFrameCode, got {other:?}"),
        }
        // and the master's parser takes the same code on ITS lane
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::master();
        wr.write_all(&[24, 0, 0, 1, b'z']).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        assert!(matches!(parser.step(rd), Ok(None))); // the length
        match parser.step(rd) {
            Ok(Some(SessionFrame::StdoutData(p))) => assert_eq!(p, b"z"),
            other => panic!("expected StdoutData on the master lane, got {other:?}"),
        }
    }

    #[test]
    fn stdin_closed_is_bidirectional_and_once_per_lane() {
        use std::io::Write;
        // code 26 has one meaning per direction: the remote to master
        // child-stdin-close report rides the master's close-only lane
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::master();
        wr.write_all(&[26, 0, 0, 0]).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        match parser.step(rd) {
            Ok(Some(SessionFrame::StdinClosed)) => {}
            other => panic!("expected StdinClosed on the master lane, got {other:?}"),
        }
        // the report is once-and-final on its lane: the repeat is a
        // protocol error
        wr.write_all(&[26, 0, 0, 0]).unwrap();
        match parser.step(rd) {
            Err(FrameReadError::UnknownFrameCode { got }) => assert_eq!(got, 26),
            other => panic!("expected UnknownFrameCode for the repeat 26, got {other:?}"),
        }
        // the keystroke data code (23) is out of the master's set —
        // the keystroke direction is master to remote
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::master();
        wr.write_all(&[23, 0, 0, 1, b'k']).unwrap();
        match parser.step(rd) {
            Err(FrameReadError::UnknownFrameCode { got }) => assert_eq!(got, 23),
            other => panic!("expected UnknownFrameCode for 23 on the master lane, got {other:?}"),
        }
        // the remote's lane keeps its own 26 — the TTY EOF (master to
        // remote), once-and-final there too; and a code-0 byte is out
        // of every set (the close-only lane's zero data code does not
        // select it)
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::remote();
        wr.write_all(&[26, 0, 0, 0]).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        match parser.step(rd) {
            Ok(Some(SessionFrame::StdinClosed)) => {}
            other => panic!("expected StdinClosed on the remote lane, got {other:?}"),
        }
        wr.write_all(&[26, 0, 0, 0]).unwrap();
        match parser.step(rd) {
            Err(FrameReadError::UnknownFrameCode { got }) => assert_eq!(got, 26),
            other => panic!("expected UnknownFrameCode for the repeat 26, got {other:?}"),
        }
        wr.write_all(&[0, 0, 0, 0]).unwrap();
        match parser.step(rd) {
            Err(FrameReadError::UnknownFrameCode { got }) => assert_eq!(got, 0),
            other => panic!("expected UnknownFrameCode for code 0, got {other:?}"),
        }
    }

    #[test]
    fn sink_close_reports_are_once_per_lane_on_the_remote() {
        use std::io::Write;
        // codes 27/28, master to remote: the master's local-sink-death
        // reports ride the remote's two close-only lanes, each
        // once-and-final (lane monotonicity)
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::remote();
        wr.write_all(&[27, 0, 0, 0]).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        match parser.step(rd) {
            Ok(Some(SessionFrame::StdoutClosed)) => {}
            other => panic!("expected StdoutClosed on the remote lane, got {other:?}"),
        }
        wr.write_all(&[27, 0, 0, 0]).unwrap();
        match parser.step(rd) {
            Err(FrameReadError::UnknownFrameCode { got }) => assert_eq!(got, 27),
            other => panic!("expected UnknownFrameCode for the repeat 27, got {other:?}"),
        }
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::remote();
        wr.write_all(&[28, 0, 0, 0]).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        match parser.step(rd) {
            Ok(Some(SessionFrame::StderrClosed)) => {}
            other => panic!("expected StderrClosed on the remote lane, got {other:?}"),
        }
        wr.write_all(&[28, 0, 0, 0]).unwrap();
        match parser.step(rd) {
            Err(FrameReadError::UnknownFrameCode { got }) => assert_eq!(got, 28),
            other => panic!("expected UnknownFrameCode for the repeat 28, got {other:?}"),
        }
        // the child's data codes stay out of this direction's set:
        // 24/25 flow remote to master only
        for code in [24u8, 25] {
            let (rd, _rd_keep, mut wr) = pipe_rd_wr();
            let mut parser = SessionParser::remote();
            wr.write_all(&[code, 0, 0, 1, b'z']).unwrap();
            match parser.step(rd) {
                Err(FrameReadError::UnknownFrameCode { got }) => assert_eq!(got, code),
                other => panic!(
                    "expected UnknownFrameCode for {code} on the remote lane, got {other:?}"
                ),
            }
        }
    }

    #[test]
    fn parser_eof_mid_frame_is_the_channel_end() {
        use std::io::Write;
        // EOF at a frame boundary
        let (rd, _rd_keep, wr) = pipe_rd_wr();
        let mut parser = SessionParser::master();
        drop(wr);
        match parser.step(rd) {
            Err(FrameReadError::IncompleteHeaderRead { read }) => assert_eq!(read, 0),
            other => panic!("expected the header EOF, got {other:?}"),
        }
        // EOF with the header in flight
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::master();
        wr.write_all(&[24, 0, 0]).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        assert!(matches!(parser.step(rd), Ok(None))); // two of three length bytes
        drop(wr);
        match parser.step(rd) {
            Err(FrameReadError::IncompleteHeaderRead { read }) => assert_eq!(read, 3),
            other => panic!("expected the header EOF mid-header, got {other:?}"),
        }
        // EOF with the payload in flight
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut parser = SessionParser::master();
        wr.write_all(&[25, 0, 0, 4, b'p']).unwrap();
        assert!(matches!(parser.step(rd), Ok(None))); // the code
        assert!(matches!(parser.step(rd), Ok(None))); // the length
        assert!(matches!(parser.step(rd), Ok(None))); // one of four payload bytes
        drop(wr);
        match parser.step(rd) {
            Err(FrameReadError::IncompletePayloadRead { read, wanted }) => {
                assert_eq!((read, wanted), (1, 4));
            }
            other => panic!("expected the payload EOF, got {other:?}"),
        }
    }

    #[test]
    fn sender_roundtrips_a_frame_across_writes() {
        use std::io::Read;
        use std::os::unix::io::AsRawFd;
        let (mut rd, wr) = std::io::pipe().expect("pipe");
        let sender = FrameWriter::new();
        assert!(sender.empty());
        let payload: Vec<u8> = (0u8..64).collect();
        // only the empty state can prepare
        let mut sender = match sender {
            FrameWriter::Empty(e) => e.frame_stdout(StdoutData(payload.clone())),
            FrameWriter::InFlight(_) => unreachable!(),
        };
        assert!(!sender.empty());
        // one `write_some` chunk per `advance`, to completion
        while !sender.empty() {
            sender = match sender {
                FrameWriter::InFlight(s) => s
                    .write_some(wr.as_raw_fd())
                    .expect("the pipe write must succeed"),
                FrameWriter::Empty(_) => unreachable!(),
            };
        }
        drop(wr); // the read end sees EOF once the write end is down
        let mut got = Vec::new();
        rd.read_to_end(&mut got).unwrap();
        let want: Vec<u8> = StdoutData(payload).into();
        assert_eq!(got, want);
    }

    #[test]
    fn sender_write_failure_clears_the_slot() {
        use std::os::unix::io::AsRawFd;
        // a full non-blocking pipe: the chunk fails with EAGAIN, the
        // slot clears, the wire code and errno are handed on
        let (rd, wr) = std::io::pipe().expect("pipe");
        let wr_fd = wr.as_raw_fd();
        procx::set_nonblock(wr_fd).expect("nonblock");
        // fill the pipe buffer
        let filled = [0u8; 4096];
        loop {
            match procx::write_some(wr_fd, &filled) {
                Ok(_) => {}
                Err(libc::EAGAIN) => break,
                Err(e) => panic!("the filler write failed: {e}"),
            }
        }
        let sender = FrameWriter::new();
        // only the empty state can prepare
        let sender = match sender {
            FrameWriter::Empty(e) => e.frame_stdin(StdinData(b"keystrokes".to_vec())),
            FrameWriter::InFlight(_) => unreachable!(),
        };
        // the failed advance clears the slot: the new state is empty
        let sender = match sender {
            FrameWriter::InFlight(s) => match s.write_some(wr_fd) {
                Err(FrameWriteError(e)) => {
                    assert_eq!(e, libc::EAGAIN);
                    FrameWriter::Empty(WriterEmpty)
                }
                Ok(_) => panic!("the write into a full pipe must fail"),
            },
            FrameWriter::Empty(_) => unreachable!(),
        };
        assert!(sender.empty());
        let _ = rd;
    }

    #[test]
    fn sender_epipe_clears_the_slot() {
        use std::os::unix::io::AsRawFd;
        // writing into a pipe whose read end is closed: EPIPE on the
        // first chunk, the slot clears, the errno is handed on — the
        // runtime ignores SIGPIPE already, so no signal block is needed
        let (rd, wr) = std::io::pipe().expect("pipe");
        drop(rd);
        let sender = FrameWriter::new();
        // only the empty state can prepare
        let sender = match sender {
            FrameWriter::Empty(e) => e.frame_stdin(StdinData(b"keystrokes".to_vec())),
            FrameWriter::InFlight(_) => unreachable!(),
        };
        // the failed advance clears the slot: the new state is empty
        let sender = match sender {
            FrameWriter::InFlight(s) => match s.write_some(wr.as_raw_fd()) {
                Err(FrameWriteError(e)) => {
                    assert_eq!(e, libc::EPIPE);
                    FrameWriter::Empty(WriterEmpty)
                }
                Ok(_) => panic!("the write into a dead pipe must fail"),
            },
            FrameWriter::Empty(_) => unreachable!(),
        };
        assert!(sender.empty());
    }

    #[test]
    fn source_lane_read_returns_the_bytes_then_the_eof() {
        use std::io::Write;
        let (rd, _rd_keep, mut wr) = pipe_rd_wr();
        let mut source = SourceReader::new();
        wr.write_all(b"hello").unwrap();
        match source.read_stdout(rd) {
            Ok(Either::Left(StdoutData(bytes))) => assert_eq!(bytes, b"hello"),
            Ok(Either::Right(_)) => panic!("expected the bytes, got the close frame"),
            Err(e) => panic!("expected the bytes, got errno {e}"),
        }
        // the source's end: EOF — the lane's close frame
        drop(wr);
        match source.read_stdout(rd) {
            Ok(Either::Right(_)) => {}
            Ok(Either::Left(_)) => panic!("expected the EOF, got the data frame"),
            Err(e) => panic!("expected the EOF, got errno {e}"),
        }
    }
}
