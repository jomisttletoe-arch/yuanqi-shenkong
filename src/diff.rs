//! Lossless differential desktop frames (format byte 2).
//!
//! Original design for this project. Instead of sending the whole
//! screen as PNG/JPEG every frame, the client compares the captured
//! RGB24 frame against the last frame it actually queued for sending
//! (the *reference*), finds the 32x32 tiles that changed, merges
//! neighbouring changed tiles into rectangles, and sends only those
//! rectangles, each compressed with a small original codec: a
//! per-rectangle predictor filter (Sub / Up / Avg, chosen by score)
//! followed by a byte-oriented LZ77 token stream, or raw pixels when
//! that is smaller. A static screen therefore costs one 12-byte
//! payload header and nothing else.
//!
//! # Keyframes and recovery
//!
//! A *keyframe* carries the whole screen as one rectangle and needs
//! no reference. Keyframes are sent for the first frame of a
//! session, after a resolution change, on reconnect (a new session
//! starts with no reference), when the operator asks
//! (`DesktopKeyframeRequest`, frame type 0x35), when more than
//! three fifths of the tiles changed at once, and at least every
//! [`KEYFRAME_INTERVAL`] delta frames as a hard bound. Every other
//! frame is a *delta* naming the sequence number of the reference
//! it was diffed against (`base_seq`).
//!
//! The latest-frame mailbox backpressure policy may drop frames at
//! several points between capture and display. That is safe here:
//! the decoder applies a delta only when its `base_seq` is exactly
//! the frame it currently holds, applies it to a copy, and commits
//! the copy only when the payload's CRC-32 of the reconstructed
//! RGB24 matches. A dropped, reordered or corrupted delta is
//! discarded whole — the viewer keeps showing the last good frame,
//! never a torn one — and the operator requests a keyframe (see
//! [`DiffDecoder::should_request_keyframe`] for the throttle). The
//! periodic keyframe bounds recovery even if every request is lost
//! (for example through an older server that does not know frame
//! type 0x35 and ignores it).
//!
//! The encoder advances its reference only when the caller confirms
//! the frame was queued ([`DiffEncoder::commit`]), so a frame
//! dropped by the capture queue does not break the chain: the next
//! delta is simply diffed against the older reference.
//!
//! # Payload layout (the `data` of a format-2 DesktopFrame)
//!
//! ```text
//! u8   version (1)
//! u8   flags (bit 0 = keyframe; other bits must be 0)
//! u32  base_seq (delta: reference seq; keyframe: own seq)
//! u32  crc32 of the reconstructed RGB24 frame
//! u16  rect_count
//! rects, each: x u16, y u16, w u16, h u16, codec u8, len u32,
//!              payload[len]
//! ```
//!
//! Rect codec 0 is raw RGB24 rows. Codec 1 is one filter byte
//! (0 = none, 1 = Sub, 2 = Up, 3 = Avg) followed by LZ tokens:
//! a control byte below 0x80 starts a literal run of `ctrl + 1`
//! bytes; a control byte at or above 0x80 starts a match of
//! `(ctrl & 0x7f) + 3` bytes copied from `offset` bytes back in the
//! already-decoded output, where `offset - 1` is the following
//! big-endian u16. Control byte 0xff escapes to a big-endian u16
//! extra length before the offset (match length 130 + extra), so
//! flat areas cost one token. All integers are big-endian,
//! matching the rest of the wire protocol.
//!
//! Reconstruction is pixel-exact: diff frames are lossless. The
//! lossy alternative remains the explicit JPEG full-frame format
//! (format byte 1); quality settings do not apply to format 2.

use std::fmt;

/// Payload version byte. Bump on any incompatible layout change;
/// decoders reject versions they do not know and ask for a
/// keyframe instead of guessing.
pub const DIFF_VERSION: u8 = 1;
/// Changed-tile detection granularity, in pixels.
pub const TILE_SIZE: u32 = 32;
/// At most this many delta frames are sent between keyframes.
pub const KEYFRAME_INTERVAL: u32 = 300;
/// A delta touching more than this fraction of tiles (numerator /
/// denominator) is sent as a keyframe instead: past that point the
/// rectangle bookkeeping costs more than it saves.
const KEYFRAME_TILE_FRACTION: (u64, u64) = (3, 5);
/// Decoder-side sanity cap on frame geometry (pixels). 40 Mpx
/// covers 8K (33.2 Mpx) with headroom and bounds the allocation a
/// corrupt or hostile header can force.
pub const MAX_DIFF_PIXELS: u64 = 40_000_000;
/// Discarded deltas between repeated keyframe requests while
/// desynchronised (the first discard always requests at once).
const KEYFRAME_REQUEST_EVERY: u32 = 25;

const FLAG_KEYFRAME: u8 = 0x01;
const CODEC_RAW: u8 = 0;
const CODEC_FILTERED_LZ: u8 = 1;
const FILTER_NONE: u8 = 0;
const FILTER_SUB: u8 = 1;
const FILTER_UP: u8 = 2;
const FILTER_AVG: u8 = 3;

/// Serial-number comparison for sequence numbers that wrap at
/// u32::MAX: `seq` is newer than `last` iff the wrapping
/// difference is in 1..2^31.
fn seq_is_newer(seq: u32, last: u32) -> bool {
    let diff = seq.wrapping_sub(last);
    diff != 0 && diff < 0x8000_0000
}

struct Reference {
    seq: u32,
    width: u16,
    height: u16,
    rgb: Vec<u8>,
}

/// One encoded diff payload plus what [`DiffEncoder::commit`]
/// needs to advance the reference once the frame is queued.
pub struct EncodedDiff {
    pub payload: Vec<u8>,
    pub keyframe: bool,
    seq: u32,
    width: u16,
    height: u16,
}

/// Stateful diff encoder for one desktop session. See module docs.
pub struct DiffEncoder {
    reference: Option<Reference>,
    deltas_since_keyframe: u32,
}

impl Default for DiffEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl DiffEncoder {
    pub fn new() -> DiffEncoder {
        DiffEncoder {
            reference: None,
            deltas_since_keyframe: 0,
        }
    }

    /// Encode `rgb` (RGB24, row-major) as a keyframe or a delta
    /// against the committed reference. Does not advance the
    /// reference: call [`DiffEncoder::commit`] with the same frame
    /// once it has actually been queued for sending. If the frame
    /// is dropped instead, simply do not commit and the next delta
    /// will be diffed against the older reference.
    pub fn encode(
        &self,
        seq: u32,
        width: u16,
        height: u16,
        rgb: &[u8],
        force_keyframe: bool,
    ) -> Result<EncodedDiff, String> {
        let expected = width as usize * height as usize * 3;
        if width == 0 || height == 0 || rgb.len() != expected {
            return Err(format!(
                "pixel buffer is {} bytes, expected {} for {}x{}",
                rgb.len(),
                expected,
                width,
                height
            ));
        }
        let reference = self.reference.as_ref().filter(|r| {
            r.width == width && r.height == height && r.rgb.len() == expected
        });
        let mut keyframe = force_keyframe
            || reference.is_none()
            || self.deltas_since_keyframe >= KEYFRAME_INTERVAL;
        let mut rects: Vec<(u32, u32, u32, u32)> = Vec::new();
        if !keyframe {
            let reference = reference.expect("checked above");
            let (changed, total, merged) = changed_rects(width, height, &reference.rgb, rgb);
            if changed * KEYFRAME_TILE_FRACTION.1 > total * KEYFRAME_TILE_FRACTION.0 {
                keyframe = true;
            } else {
                rects = merged;
            }
        }
        if keyframe {
            rects = vec![(0, 0, width as u32, height as u32)];
        }
        let base_seq = if keyframe {
            seq
        } else {
            reference.expect("delta needs a reference").seq
        };
        let mut payload = Vec::with_capacity(12 + rects.len() * 13);
        payload.push(DIFF_VERSION);
        payload.push(if keyframe { FLAG_KEYFRAME } else { 0 });
        payload.extend_from_slice(&base_seq.to_be_bytes());
        payload.extend_from_slice(&crate::desktop::crc32(rgb).to_be_bytes());
        payload.extend_from_slice(&(rects.len() as u16).to_be_bytes());
        for (x, y, w, h) in rects {
            let (codec, bytes) = encode_rect(rgb, width as u32, x, y, w, h);
            payload.extend_from_slice(&(x as u16).to_be_bytes());
            payload.extend_from_slice(&(y as u16).to_be_bytes());
            payload.extend_from_slice(&(w as u16).to_be_bytes());
            payload.extend_from_slice(&(h as u16).to_be_bytes());
            payload.push(codec);
            payload.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            payload.extend_from_slice(&bytes);
        }
        Ok(EncodedDiff {
            payload,
            keyframe,
            seq,
            width,
            height,
        })
    }

    /// Advance the reference to the frame `enc` was encoded from.
    /// `rgb` must be that frame's pixels; it becomes the reference
    /// the next delta is diffed against.
    pub fn commit(&mut self, enc: &EncodedDiff, rgb: Vec<u8>) {
        debug_assert_eq!(rgb.len(), enc.width as usize * enc.height as usize * 3);
        if enc.keyframe {
            self.deltas_since_keyframe = 0;
        } else {
            self.deltas_since_keyframe += 1;
        }
        self.reference = Some(Reference {
            seq: enc.seq,
            width: enc.width,
            height: enc.height,
            rgb,
        });
    }
}

/// Find changed tiles between two same-size RGB24 frames and merge
/// them into rectangles. Returns (changed tiles, total tiles,
/// merged pixel rectangles in scan order).
/// (changed tile count, total tile count, merged pixel rects).
type TileScan = (u64, u64, Vec<(u32, u32, u32, u32)>);

fn changed_rects(width: u16, height: u16, reference: &[u8], rgb: &[u8]) -> TileScan {
    let (w, h) = (width as u32, height as u32);
    let tiles_x = w.div_ceil(TILE_SIZE);
    let tiles_y = h.div_ceil(TILE_SIZE);
    let stride = w as usize * 3;
    let mut changed = vec![false; (tiles_x * tiles_y) as usize];
    let mut changed_count: u64 = 0;
    for ty in 0..tiles_y {
        let y0 = ty * TILE_SIZE;
        let y1 = (y0 + TILE_SIZE).min(h);
        for tx in 0..tiles_x {
            let x0 = tx * TILE_SIZE;
            let x1 = (x0 + TILE_SIZE).min(w);
            let mut differs = false;
            for y in y0..y1 {
                let start = y as usize * stride + x0 as usize * 3;
                let end = y as usize * stride + x1 as usize * 3;
                if reference[start..end] != rgb[start..end] {
                    differs = true;
                    break;
                }
            }
            if differs {
                changed[(ty * tiles_x + tx) as usize] = true;
                changed_count += 1;
            }
        }
    }
    // Merge: horizontal runs per tile row, then vertical merging of
    // runs with identical x extent on consecutive rows.
    let mut rects: Vec<(u32, u32, u32, u32)> = Vec::new(); // tile coords
    let mut open: Vec<(u32, u32, u32, u32)> = Vec::new(); // runs from the row above
    for ty in 0..tiles_y {
        let mut runs: Vec<(u32, u32)> = Vec::new(); // (tx_start, tx_end)
        let mut tx = 0;
        while tx < tiles_x {
            if changed[(ty * tiles_x + tx) as usize] {
                let start = tx;
                while tx < tiles_x && changed[(ty * tiles_x + tx) as usize] {
                    tx += 1;
                }
                runs.push((start, tx));
            } else {
                tx += 1;
            }
        }
        let mut next_open: Vec<(u32, u32, u32, u32)> = Vec::new();
        for (start, end) in runs {
            match open
                .iter()
                .position(|r| r.0 == start && r.2 == end && r.3 == ty)
            {
                Some(pos) => {
                    let mut rect = open.remove(pos);
                    rect.3 = ty + 1;
                    next_open.push(rect);
                }
                None => next_open.push((start, ty, end, ty + 1)),
            }
        }
        rects.append(&mut open);
        open = next_open;
    }
    rects.extend(open);
    let pixel_rects = rects
        .into_iter()
        .map(|(tx0, ty0, tx1, ty1)| {
            let x = tx0 * TILE_SIZE;
            let y = ty0 * TILE_SIZE;
            let w = (tx1 * TILE_SIZE).min(w) - x;
            let h = (ty1 * TILE_SIZE).min(h) - y;
            (x, y, w, h)
        })
        .collect();
    (changed_count, (tiles_x * tiles_y) as u64, pixel_rects)
}

/// Extract one rectangle's pixels as packed RGB24 rows.
fn rect_pixels(rgb: &[u8], frame_width: u32, x: u32, y: u32, w: u32, h: u32) -> Vec<u8> {
    let stride = frame_width as usize * 3;
    let row_bytes = w as usize * 3;
    let mut out = Vec::with_capacity(row_bytes * h as usize);
    for row in 0..h {
        let start = (y + row) as usize * stride + x as usize * 3;
        out.extend_from_slice(&rgb[start..start + row_bytes]);
    }
    out
}

/// Predictor-filter packed rect rows. `filter` is FILTER_SUB,
/// FILTER_UP or FILTER_AVG; predictors read the *original* bytes,
/// so the decoder inverts with the bytes it has already rebuilt.
fn filter_rect(packed: &[u8], row_bytes: usize, filter: u8) -> Vec<u8> {
    let mut out = vec![0u8; packed.len()];
    for (i, &byte) in packed.iter().enumerate() {
        let col = i % row_bytes;
        let left = if col >= 3 { packed[i - 3] } else { 0 };
        let up = if i >= row_bytes { packed[i - row_bytes] } else { 0 };
        let predictor = match filter {
            FILTER_SUB => left,
            FILTER_UP => up,
            FILTER_AVG => ((left as u16 + up as u16) / 2) as u8,
            _ => 0,
        };
        out[i] = byte.wrapping_sub(predictor);
    }
    out
}

/// Score a filtered buffer: sum of absolute signed residuals.
/// Lower is more compressible; used to pick one filter per rect
/// without running the LZ encoder three times.
fn filter_score(filtered: &[u8]) -> u64 {
    filtered
        .iter()
        .map(|&b| {
            let v = b as i8 as i64;
            v.unsigned_abs()
        })
        .sum()
}

/// Encode one rectangle: raw, or best-filter + LZ, whichever is
/// smaller on the wire.
fn encode_rect(
    rgb: &[u8],
    frame_width: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
) -> (u8, Vec<u8>) {
    let packed = rect_pixels(rgb, frame_width, x, y, w, h);
    let row_bytes = w as usize * 3;
    let mut best: Option<(u64, u8, Vec<u8>)> = None;
    for filter in [FILTER_SUB, FILTER_UP, FILTER_AVG] {
        let filtered = filter_rect(&packed, row_bytes, filter);
        let score = filter_score(&filtered);
        if best.as_ref().map(|(s, _, _)| score < *s).unwrap_or(true) {
            best = Some((score, filter, filtered));
        }
    }
    let (_, filter, filtered) = best.expect("three filters tried");
    let mut compressed = Vec::with_capacity(filtered.len() / 2 + 1);
    compressed.push(filter);
    compressed.extend_from_slice(&lz_compress(&filtered));
    if compressed.len() < packed.len() {
        (CODEC_FILTERED_LZ, compressed)
    } else {
        (CODEC_RAW, packed)
    }
}

/// Byte-oriented LZ77: literal runs and back-references, token
/// format in the module docs. One hash-table candidate per
/// position (the most recent occurrence of the same 3 bytes),
/// which is plenty for screen content after predictor filtering.
fn lz_compress(input: &[u8]) -> Vec<u8> {
    const HASH_BITS: u32 = 15;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    fn hash3(b: &[u8]) -> usize {
        let v = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        (v.wrapping_mul(0x9e37_79b1) >> (32 - HASH_BITS)) as usize
    }
    let mut table = vec![-1i64; HASH_SIZE];
    let mut out = Vec::with_capacity(input.len() / 2 + 16);
    let mut literal_start = 0usize;
    let mut pos = 0usize;
    // Emit pending literals input[literal_start..end] in runs of
    // at most 128.
    fn flush_literals(out: &mut Vec<u8>, input: &[u8], start: usize, end: usize) {
        let mut at = start;
        while at < end {
            let n = (end - at).min(128);
            out.push((n - 1) as u8);
            out.extend_from_slice(&input[at..at + n]);
            at += n;
        }
    }
    while pos + 3 <= input.len() {
        let h = hash3(&input[pos..pos + 3]);
        let candidate = table[h];
        table[h] = pos as i64;
        let mut match_len = 0usize;
        let mut match_offset = 0usize;
        if candidate >= 0 {
            let cand = candidate as usize;
            let offset = pos - cand;
            if (1..=65536).contains(&offset) {
                let max_len = (input.len() - pos).min(130 + 65535);
                let mut len = 0;
                while len < max_len && input[cand + len] == input[pos + len] {
                    len += 1;
                }
                if len >= 4 {
                    match_len = len;
                    match_offset = offset;
                }
            }
        }
        if match_len >= 4 {
            flush_literals(&mut out, input, literal_start, pos);
            if match_len < 130 {
                // 130 would encode as 0xff, the escape byte.
                out.push(0x80 | (match_len - 3) as u8);
            } else {
                // 0xff escapes to a u16 extra length (total match
                // 130 + extra), so flat areas cost one token.
                out.push(0xff);
                out.extend_from_slice(&((match_len - 130) as u16).to_be_bytes());
            }
            out.extend_from_slice(&((match_offset - 1) as u16).to_be_bytes());
            // Index the tail of the match so following positions
            // can reference into it, without paying per byte.
            let tail = pos + match_len - 1;
            if tail + 3 <= input.len() {
                table[hash3(&input[tail..tail + 3])] = tail as i64;
            }
            pos += match_len;
            literal_start = pos;
        } else {
            pos += 1;
        }
    }
    flush_literals(&mut out, input, literal_start, input.len());
    out
}

/// Invert [`lz_compress`], producing exactly `expected_len` bytes.
/// Any inconsistency (overrun, bad offset, trailing input) is an
/// error, never a partial result.
fn lz_decompress(input: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity(expected_len);
    let mut pos = 0usize;
    while pos < input.len() {
        let ctrl = input[pos];
        pos += 1;
        if ctrl < 0x80 {
            let n = ctrl as usize + 1;
            if pos + n > input.len() {
                return Err("literal run overruns rect payload".to_string());
            }
            if out.len() + n > expected_len {
                return Err("rect payload decodes past its size".to_string());
            }
            out.extend_from_slice(&input[pos..pos + n]);
            pos += n;
        } else {
            let mut n = (ctrl & 0x7f) as usize + 3;
            if ctrl == 0xff {
                if pos + 2 > input.len() {
                    return Err("match token truncated".to_string());
                }
                n += u16::from_be_bytes([input[pos], input[pos + 1]]) as usize;
                pos += 2;
            }
            if pos + 2 > input.len() {
                return Err("match token truncated".to_string());
            }
            let offset = u16::from_be_bytes([input[pos], input[pos + 1]]) as usize + 1;
            pos += 2;
            if offset > out.len() {
                return Err("match offset before start of rect".to_string());
            }
            if out.len() + n > expected_len {
                return Err("rect payload decodes past its size".to_string());
            }
            let start = out.len() - offset;
            for i in 0..n {
                let byte = out[start + i];
                out.push(byte);
            }
        }
    }
    if out.len() != expected_len {
        return Err(format!(
            "rect payload decoded to {} bytes, expected {}",
            out.len(),
            expected_len
        ));
    }
    Ok(out)
}

/// Why a diff payload was not applied. In every case the
/// decoder's current frame is untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffError {
    /// The delta does not build on the frame we hold (dropped or
    /// reordered frame, resolution change, first frame was not a
    /// keyframe). Discard it and request a keyframe.
    NeedKeyframe(String),
    /// The payload is malformed or its CRC does not match the
    /// reconstruction. Discard it and request a keyframe; never
    /// display any part of it.
    Corrupt(String),
    /// A keyframe older than (or equal to) the frame we hold.
    /// Discard it silently; no keyframe request is needed.
    Stale,
}

impl fmt::Display for DiffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiffError::NeedKeyframe(m) => write!(f, "diff frame needs a keyframe: {}", m),
            DiffError::Corrupt(m) => write!(f, "corrupt diff frame: {}", m),
            DiffError::Stale => write!(f, "stale diff keyframe"),
        }
    }
}

impl std::error::Error for DiffError {}

/// Stateful diff decoder for one desktop session. See module docs.
pub struct DiffDecoder {
    reference: Option<Reference>,
    discarded_since_request: u32,
    request_outstanding: bool,
}

impl Default for DiffDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl DiffDecoder {
    pub fn new() -> DiffDecoder {
        DiffDecoder {
            reference: None,
            discarded_since_request: 0,
            request_outstanding: false,
        }
    }

    /// Forget the current frame (new session, format switch). The
    /// next delta will be refused until a keyframe arrives.
    pub fn reset(&mut self) {
        self.reference = None;
        self.discarded_since_request = 0;
        self.request_outstanding = false;
    }

    /// The reconstructed frame's pixels, once at least one
    /// keyframe has been applied.
    pub fn current_rgb(&self) -> Option<&[u8]> {
        self.reference.as_ref().map(|r| r.rgb.as_slice())
    }

    /// Sequence number of the reconstructed frame, if any.
    pub fn current_seq(&self) -> Option<u32> {
        self.reference.as_ref().map(|r| r.seq)
    }

    /// Size of the reconstructed frame, if any.
    pub fn current_size(&self) -> Option<(u16, u16)> {
        self.reference.as_ref().map(|r| (r.width, r.height))
    }

    /// Throttle for keyframe requests: call after an
    /// [`DiffError::NeedKeyframe`] or [`DiffError::Corrupt`]
    /// discard. Returns true for the first discard, then once per
    /// [`KEYFRAME_REQUEST_EVERY`] further discards, so a lost
    /// request is retried but a desynchronised stream cannot flood
    /// the control channel. A successfully applied frame re-arms
    /// the immediate request.
    pub fn should_request_keyframe(&mut self) -> bool {
        if !self.request_outstanding {
            self.request_outstanding = true;
            self.discarded_since_request = 0;
            return true;
        }
        self.discarded_since_request += 1;
        if self.discarded_since_request >= KEYFRAME_REQUEST_EVERY {
            self.discarded_since_request = 0;
            return true;
        }
        false
    }

    /// Apply one format-2 payload. On success returns whether the
    /// frame was a keyframe and [`DiffDecoder::current_rgb`] holds
    /// the reconstructed frame, pixel-exact. On error the previous
    /// frame (if any) is still current.
    pub fn apply(
        &mut self,
        seq: u32,
        width: u16,
        height: u16,
        payload: &[u8],
    ) -> Result<bool, DiffError> {
        let corrupt = |m: &str| DiffError::Corrupt(m.to_string());
        if width == 0 || height == 0 {
            return Err(corrupt("zero-size diff frame"));
        }
        if width as u64 * height as u64 > MAX_DIFF_PIXELS {
            return Err(corrupt("diff frame geometry over the pixel cap"));
        }
        if payload.len() < 12 {
            return Err(corrupt("diff payload shorter than its header"));
        }
        if payload[0] != DIFF_VERSION {
            return Err(DiffError::NeedKeyframe(format!(
                "unknown diff payload version {}",
                payload[0]
            )));
        }
        let flags = payload[1];
        if flags & !FLAG_KEYFRAME != 0 {
            return Err(corrupt("unknown diff payload flags"));
        }
        let keyframe = flags & FLAG_KEYFRAME != 0;
        let base_seq = u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
        let expected_crc =
            u32::from_be_bytes([payload[6], payload[7], payload[8], payload[9]]);
        let rect_count = u16::from_be_bytes([payload[10], payload[11]]) as usize;

        // Start from the right base image, or refuse the delta.
        let frame_len = width as usize * height as usize * 3;
        let mut image: Vec<u8>;
        if keyframe {
            if let Some(reference) = &self.reference {
                if !seq_is_newer(seq, reference.seq) {
                    return Err(DiffError::Stale);
                }
            }
            image = vec![0u8; frame_len];
        } else {
            match &self.reference {
                None => {
                    return Err(DiffError::NeedKeyframe(
                        "delta before any keyframe".to_string(),
                    ))
                }
                Some(reference) => {
                    if reference.width != width || reference.height != height {
                        return Err(DiffError::NeedKeyframe(
                            "delta after a resolution change".to_string(),
                        ));
                    }
                    if base_seq != reference.seq {
                        return Err(DiffError::NeedKeyframe(format!(
                            "delta base {} is not the held frame {}",
                            base_seq, reference.seq
                        )));
                    }
                    if !seq_is_newer(seq, base_seq) {
                        return Err(corrupt("delta seq is not newer than its base"));
                    }
                    image = reference.rgb.clone();
                }
            }
        }

        let stride = width as usize * 3;
        let mut pos = 12usize;
        for _ in 0..rect_count {
            if pos + 13 > payload.len() {
                return Err(corrupt("rect header overruns diff payload"));
            }
            let x = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as u32;
            let y = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as u32;
            let w = u16::from_be_bytes([payload[pos + 4], payload[pos + 5]]) as u32;
            let h = u16::from_be_bytes([payload[pos + 6], payload[pos + 7]]) as u32;
            let codec = payload[pos + 8];
            let len = u32::from_be_bytes([
                payload[pos + 9],
                payload[pos + 10],
                payload[pos + 11],
                payload[pos + 12],
            ]) as usize;
            pos += 13;
            if w == 0 || h == 0 || x + w > width as u32 || y + h > height as u32 {
                return Err(corrupt("rect outside the frame"));
            }
            if pos + len > payload.len() {
                return Err(corrupt("rect payload overruns diff payload"));
            }
            let rect_data = &payload[pos..pos + len];
            pos += len;
            let rect_len = w as usize * h as usize * 3;
            let packed = match codec {
                CODEC_RAW => {
                    if rect_data.len() != rect_len {
                        return Err(corrupt("raw rect has the wrong size"));
                    }
                    rect_data.to_vec()
                }
                CODEC_FILTERED_LZ => {
                    if rect_data.is_empty() {
                        return Err(corrupt("filtered rect without a filter byte"));
                    }
                    let filter = rect_data[0];
                    if !matches!(
                        filter,
                        FILTER_NONE | FILTER_SUB | FILTER_UP | FILTER_AVG
                    ) {
                        return Err(corrupt("unknown rect filter"));
                    }
                    let filtered = lz_decompress(&rect_data[1..], rect_len)
                        .map_err(DiffError::Corrupt)?;
                    unfilter_rect(&filtered, w as usize * 3, filter)
                }
                _ => return Err(corrupt("unknown rect codec")),
            };
            let row_bytes = w as usize * 3;
            for row in 0..h as usize {
                let dst = (y as usize + row) * stride + x as usize * 3;
                image[dst..dst + row_bytes]
                    .copy_from_slice(&packed[row * row_bytes..(row + 1) * row_bytes]);
            }
        }
        if pos != payload.len() {
            return Err(corrupt("trailing bytes in diff payload"));
        }
        if crate::desktop::crc32(&image) != expected_crc {
            return Err(corrupt("reconstructed frame CRC mismatch"));
        }
        self.reference = Some(Reference {
            seq,
            width,
            height,
            rgb: image,
        });
        self.request_outstanding = false;
        self.discarded_since_request = 0;
        Ok(keyframe)
    }
}

/// Invert [`filter_rect`]: predictors read the bytes already
/// rebuilt, mirroring the encoder reading the originals.
fn unfilter_rect(filtered: &[u8], row_bytes: usize, filter: u8) -> Vec<u8> {
    let mut out = vec![0u8; filtered.len()];
    for i in 0..filtered.len() {
        let col = i % row_bytes;
        let left = if col >= 3 { out[i - 3] } else { 0 };
        let up = if i >= row_bytes { out[i - row_bytes] } else { 0 };
        let predictor = match filter {
            FILTER_SUB => left,
            FILTER_UP => up,
            FILTER_AVG => ((left as u16 + up as u16) / 2) as u8,
            _ => 0,
        };
        out[i] = filtered[i].wrapping_add(predictor);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic desktop-like screen: flat panels, a gradient and
    /// text-like bars, so the codec sees realistic structure.
    fn screen(width: u16, height: u16) -> Vec<u8> {
        let (w, h) = (width as usize, height as usize);
        let mut rgb = vec![0u8; w * h * 3];
        for y in 0..h {
            for x in 0..w {
                let i = (y * w + x) * 3;
                let (r, g, b) = if y < 32 {
                    (30, 34, 44) // title bar
                } else if x < w / 4 {
                    (44, 52, 68) // sidebar
                } else if y % 24 < 3 && x > w / 4 + 16 {
                    (200, 205, 215) // text lines
                } else {
                    (
                        (x * 255 / w.max(1)) as u8,
                        (y * 255 / h.max(1)) as u8,
                        160,
                    )
                };
                rgb[i] = r;
                rgb[i + 1] = g;
                rgb[i + 2] = b;
            }
        }
        rgb
    }

    fn paint_rect(rgb: &mut [u8], width: u16, x: usize, y: usize, w: usize, h: usize, c: [u8; 3]) {
        let stride = width as usize * 3;
        for row in y..y + h {
            for col in x..x + w {
                let i = row * stride + col * 3;
                rgb[i..i + 3].copy_from_slice(&c);
            }
        }
    }

    /// Encode one frame and commit it, as a capture loop whose
    /// queue accepted the frame would.
    fn encode_commit(
        enc: &mut DiffEncoder,
        seq: u32,
        w: u16,
        h: u16,
        rgb: &[u8],
        force: bool,
    ) -> EncodedDiff {
        let encoded = enc.encode(seq, w, h, rgb, force).unwrap();
        enc.commit(&encoded, rgb.to_vec());
        encoded
    }

    #[test]
    fn keyframe_then_static_delta_is_near_zero() {
        let (w, h) = (640, 480);
        let rgb = screen(w, h);
        let mut enc = DiffEncoder::new();
        let mut dec = DiffDecoder::new();
        let key = encode_commit(&mut enc, 0, w, h, &rgb, false);
        assert!(key.keyframe, "first frame must be a keyframe");
        assert_eq!(dec.apply(0, w, h, &key.payload), Ok(true));
        assert_eq!(dec.current_rgb(), Some(rgb.as_slice()), "pixel-exact keyframe");
        // Static screen: header-only delta.
        let delta = encode_commit(&mut enc, 1, w, h, &rgb, false);
        assert!(!delta.keyframe);
        assert_eq!(delta.payload.len(), 12, "static delta is header only");
        assert_eq!(dec.apply(1, w, h, &delta.payload), Ok(false));
        assert_eq!(dec.current_rgb(), Some(rgb.as_slice()));
        assert_eq!(dec.current_seq(), Some(1));
    }

    #[test]
    fn small_and_large_changes_reconstruct_pixel_exact() {
        let (w, h) = (800, 600);
        let mut rgb = screen(w, h);
        let mut enc = DiffEncoder::new();
        let mut dec = DiffDecoder::new();
        let key = encode_commit(&mut enc, 0, w, h, &rgb, false);
        dec.apply(0, w, h, &key.payload).unwrap();
        // Small change: a cursor-sized block.
        paint_rect(&mut rgb, w, 400, 300, 16, 24, [255, 80, 80]);
        let delta = encode_commit(&mut enc, 1, w, h, &rgb, false);
        assert!(!delta.keyframe);
        assert!(
            delta.payload.len() < 1024,
            "small delta should be tiny, got {} bytes",
            delta.payload.len()
        );
        dec.apply(1, w, h, &delta.payload).unwrap();
        assert_eq!(dec.current_rgb(), Some(rgb.as_slice()));
        // Large change: half the screen repainted (still a delta).
        paint_rect(&mut rgb, w, 0, 0, 400, 600, [20, 120, 60]);
        let delta = encode_commit(&mut enc, 2, w, h, &rgb, false);
        assert!(!delta.keyframe);
        dec.apply(2, w, h, &delta.payload).unwrap();
        assert_eq!(dec.current_rgb(), Some(rgb.as_slice()));
        // Near-total change: encoder promotes to a keyframe.
        for byte in rgb.iter_mut() {
            *byte = byte.wrapping_add(97);
        }
        let frame = encode_commit(&mut enc, 3, w, h, &rgb, false);
        assert!(frame.keyframe, "near-total change must be a keyframe");
        dec.apply(3, w, h, &frame.payload).unwrap();
        assert_eq!(dec.current_rgb(), Some(rgb.as_slice()));
    }

    #[test]
    fn dropped_delta_desyncs_then_keyframe_recovers() {
        let (w, h) = (320, 240);
        let mut rgb = screen(w, h);
        let mut enc = DiffEncoder::new();
        let mut dec = DiffDecoder::new();
        let key = encode_commit(&mut enc, 0, w, h, &rgb, false);
        dec.apply(0, w, h, &key.payload).unwrap();
        paint_rect(&mut rgb, w, 10, 10, 40, 40, [255, 0, 0]);
        let _dropped = encode_commit(&mut enc, 1, w, h, &rgb, false);
        paint_rect(&mut rgb, w, 100, 100, 40, 40, [0, 255, 0]);
        let delta2 = encode_commit(&mut enc, 2, w, h, &rgb, false);
        // Delta 2 builds on the dropped delta 1: refused whole,
        // last good frame kept, keyframe requested at once.
        let before = dec.current_rgb().unwrap().to_vec();
        match dec.apply(2, w, h, &delta2.payload) {
            Err(DiffError::NeedKeyframe(_)) => {}
            other => panic!("expected NeedKeyframe, got {:?}", other),
        }
        assert_eq!(dec.current_rgb(), Some(before.as_slice()));
        assert!(dec.should_request_keyframe(), "first discard requests");
        assert!(!dec.should_request_keyframe(), "then throttled");
        // Encoder honours the request: next frame is a keyframe
        // and the decoder is pixel-exact again.
        paint_rect(&mut rgb, w, 200, 150, 30, 30, [0, 0, 255]);
        let key2 = encode_commit(&mut enc, 3, w, h, &rgb, true);
        assert!(key2.keyframe);
        assert_eq!(dec.apply(3, w, h, &key2.payload), Ok(true));
        assert_eq!(dec.current_rgb(), Some(rgb.as_slice()));
        // Re-armed: a fresh desync requests immediately again.
        paint_rect(&mut rgb, w, 0, 0, 20, 20, [9, 9, 9]);
        let _dropped = encode_commit(&mut enc, 4, w, h, &rgb, false);
        paint_rect(&mut rgb, w, 50, 50, 20, 20, [8, 8, 8]);
        let delta5 = encode_commit(&mut enc, 5, w, h, &rgb, false);
        assert!(matches!(
            dec.apply(5, w, h, &delta5.payload),
            Err(DiffError::NeedKeyframe(_))
        ));
        assert!(dec.should_request_keyframe());
    }

    #[test]
    fn uncommitted_frame_does_not_break_the_chain() {
        // Capture-queue drop: the encoder never commits frame 1,
        // so frame 2 diffs against frame 0 and applies cleanly.
        let (w, h) = (320, 240);
        let mut rgb = screen(w, h);
        let mut enc = DiffEncoder::new();
        let mut dec = DiffDecoder::new();
        let key = encode_commit(&mut enc, 0, w, h, &rgb, false);
        dec.apply(0, w, h, &key.payload).unwrap();
        paint_rect(&mut rgb, w, 10, 10, 40, 40, [255, 0, 0]);
        let _dropped = enc.encode(1, w, h, &rgb, false).unwrap(); // not committed
        paint_rect(&mut rgb, w, 100, 100, 40, 40, [0, 255, 0]);
        let delta = encode_commit(&mut enc, 2, w, h, &rgb, false);
        assert_eq!(dec.apply(2, w, h, &delta.payload), Ok(false));
        assert_eq!(dec.current_rgb(), Some(rgb.as_slice()));
    }

    #[test]
    fn corrupt_payloads_are_rejected_whole() {
        let (w, h) = (320, 240);
        let mut rgb = screen(w, h);
        let mut enc = DiffEncoder::new();
        let mut dec = DiffDecoder::new();
        let key = encode_commit(&mut enc, 0, w, h, &rgb, false);
        dec.apply(0, w, h, &key.payload).unwrap();
        let good = dec.current_rgb().unwrap().to_vec();
        paint_rect(&mut rgb, w, 10, 10, 64, 64, [123, 45, 67]);
        let delta = encode_commit(&mut enc, 1, w, h, &rgb, false);
        // Flip a byte inside the rect payload: CRC (or the LZ
        // structure) must catch it and keep the last good frame.
        let mut bad = delta.payload.clone();
        let at = bad.len() - 1;
        bad[at] ^= 0xff;
        assert!(matches!(
            dec.apply(1, w, h, &bad),
            Err(DiffError::Corrupt(_))
        ));
        assert_eq!(dec.current_rgb(), Some(good.as_slice()));
        // Truncation, trailing bytes, bad version, bad flags.
        assert!(dec.apply(1, w, h, &delta.payload[..8]).is_err());
        let mut trailing = delta.payload.clone();
        trailing.push(0);
        assert!(matches!(
            dec.apply(1, w, h, &trailing),
            Err(DiffError::Corrupt(_))
        ));
        let mut version = delta.payload.clone();
        version[0] = 99;
        assert!(matches!(
            dec.apply(1, w, h, &version),
            Err(DiffError::NeedKeyframe(_))
        ));
        let mut flags = delta.payload.clone();
        flags[1] = 0x40;
        assert!(matches!(
            dec.apply(1, w, h, &flags),
            Err(DiffError::Corrupt(_))
        ));
        assert_eq!(dec.current_rgb(), Some(good.as_slice()));
        // The intact delta still applies afterwards.
        assert_eq!(dec.apply(1, w, h, &delta.payload), Ok(false));
        assert_eq!(dec.current_rgb(), Some(rgb.as_slice()));
    }

    #[test]
    fn resolution_change_and_periodic_keyframes() {
        let mut enc = DiffEncoder::new();
        let mut dec = DiffDecoder::new();
        let rgb = screen(320, 240);
        let key = encode_commit(&mut enc, 0, 320, 240, &rgb, false);
        dec.apply(0, 320, 240, &key.payload).unwrap();
        // Resolution change: encoder must keyframe, decoder
        // accepts the new size.
        let rgb2 = screen(256, 192);
        let key2 = encode_commit(&mut enc, 1, 256, 192, &rgb2, false);
        assert!(key2.keyframe, "resolution change must keyframe");
        assert_eq!(dec.apply(1, 256, 192, &key2.payload), Ok(true));
        assert_eq!(dec.current_size(), Some((256, 192)));
        assert_eq!(dec.current_rgb(), Some(rgb2.as_slice()));
        // Periodic bound: KEYFRAME_INTERVAL deltas, then a
        // keyframe even on a static screen.
        let mut seq = 2u32;
        for _ in 0..KEYFRAME_INTERVAL {
            let delta = encode_commit(&mut enc, seq, 256, 192, &rgb2, false);
            assert!(!delta.keyframe, "delta {} before the bound", seq);
            dec.apply(seq, 256, 192, &delta.payload).unwrap();
            seq += 1;
        }
        let periodic = encode_commit(&mut enc, seq, 256, 192, &rgb2, false);
        assert!(periodic.keyframe, "periodic keyframe at the bound");
        dec.apply(seq, 256, 192, &periodic.payload).unwrap();
    }

    #[test]
    fn stale_keyframe_and_delta_before_keyframe() {
        let (w, h) = (160, 120);
        let rgb = screen(w, h);
        let mut enc = DiffEncoder::new();
        let key = encode_commit(&mut enc, 5, w, h, &rgb, false);
        let mut dec = DiffDecoder::new();
        // A delta with no reference is refused.
        let delta = encode_commit(&mut enc, 6, w, h, &rgb, false);
        assert!(matches!(
            dec.apply(6, w, h, &delta.payload),
            Err(DiffError::NeedKeyframe(_))
        ));
        dec.apply(5, w, h, &key.payload).unwrap();
        dec.apply(6, w, h, &delta.payload).unwrap();
        // Replaying the older keyframe is stale, not an error to
        // recover from, and does not rewind the picture.
        assert_eq!(dec.apply(5, w, h, &key.payload), Err(DiffError::Stale));
        assert_eq!(dec.current_seq(), Some(6));
    }

    #[test]
    fn lz_roundtrip_match_length_boundaries() {
        // Match lengths around the 130 escape boundary: 130 must
        // not encode as the 0xff escape byte itself.
        for len in [3usize, 4, 127, 128, 129, 130, 131, 132, 200, 259, 260, 261, 1000] {
            let flat = vec![7u8; len];
            let packed = lz_compress(&flat);
            assert_eq!(
                lz_decompress(&packed, len).unwrap(),
                flat,
                "flat len {}",
                len
            );
            let pattern: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let packed = lz_compress(&pattern);
            assert_eq!(
                lz_decompress(&packed, len).unwrap(),
                pattern,
                "pattern len {}",
                len
            );
        }
    }

    #[test]
    fn lz_roundtrip_patterns_and_noise() {
        let mut state = 0x1234_5678u32;
        let mut noise = Vec::new();
        for _ in 0..70_000 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            noise.push((state >> 24) as u8);
        }
        for input in [
            Vec::new(),
            vec![7u8; 1],
            vec![7u8; 100_000],
            (0..50_000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
            noise,
        ] {
            let packed = lz_compress(&input);
            let back = lz_decompress(&packed, input.len()).unwrap();
            assert_eq!(back, input);
        }
        // Flat input compresses hard; corrupt tokens are errors.
        assert!(lz_compress(&vec![0u8; 100_000]).len() < 3_000);
        assert!(lz_decompress(&[0x80, 0x00, 0x05], 10).is_err()); // offset past start
        assert!(lz_decompress(&[0x05, 1, 2], 6).is_err()); // literal overrun
        assert!(lz_decompress(&[0x00, 1], 5).is_err()); // short output
    }

    #[test]
    fn noisy_frame_falls_back_to_raw_rects() {
        // Incompressible pixels: rects go raw, reconstruction is
        // still pixel-exact, and the payload stays bounded by the
        // raw size plus bookkeeping.
        let (w, h) = (256, 192);
        let mut state = 0xdead_beefu32;
        let mut rgb = vec![0u8; w as usize * h as usize * 3];
        for byte in rgb.iter_mut() {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = (state >> 24) as u8;
        }
        let mut enc = DiffEncoder::new();
        let mut dec = DiffDecoder::new();
        let key = encode_commit(&mut enc, 0, w, h, &rgb, false);
        assert!(key.payload.len() <= rgb.len() + 64);
        dec.apply(0, w, h, &key.payload).unwrap();
        assert_eq!(dec.current_rgb(), Some(rgb.as_slice()));
    }

    #[test]
    fn encoder_rejects_bad_geometry() {
        let enc = DiffEncoder::new();
        assert!(enc.encode(0, 10, 10, &[0u8; 10], false).is_err());
        assert!(enc.encode(0, 0, 10, &[], false).is_err());
    }
}
