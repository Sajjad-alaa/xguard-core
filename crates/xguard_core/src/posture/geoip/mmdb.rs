//! Pure-Rust MaxMind DB v2 reader (zero external MMDB crate dependencies).
//!
//! Supports MMDB v2 metadata parsing, 24/28/32-bit search tree records, IPv4 and IPv6
//! search trees (including `::ffff:a.b.c.d` IPv4-mapped IPv6 lookups), pointers with
//! cycle protection, and full MMDB data type decoding.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const METADATA_MAX_SEARCH_BYTES: usize = 128 * 1024;
const DATA_SECTION_SEPARATOR_BYTES: usize = 16;
const MAX_DECODE_DEPTH: usize = 32;
const MAX_POINTER_HOPS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmdbError(pub String);

impl fmt::Display for MmdbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MmdbError {}

fn err(msg: impl Into<String>) -> MmdbError {
    MmdbError(msg.into())
}

/// Parsed metadata section of a MaxMind DB v2 file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmdbMetadata {
    pub node_count: u32,
    pub record_size: u16,
    pub ip_version: u16,
    pub database_type: String,
    pub binary_format_major_version: u16,
    pub binary_format_minor_version: u16,
    pub build_epoch: Option<i64>,
    pub languages: Vec<String>,
}

/// Geo-IP attributes extracted from a single MMDB record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MmdbRecord {
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub region_code: Option<String>,
    pub region_name: Option<String>,
    pub city: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ipv4Start {
    Node(u32),
    Record(u32),
}

/// In-memory MaxMind DB v2 reader.
#[derive(Debug, Clone)]
pub struct MmdbReader {
    bytes: Vec<u8>,
    metadata: MmdbMetadata,
    node_byte_size: usize,
    search_tree_size: usize,
    data_section_start: usize,
    data_section_end: usize,
    ipv4_start: Option<Ipv4Start>,
    has_subdivisions: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum DataValue {
    Utf8String(String),
    Double(f64),
    Bytes(Vec<u8>),
    Uint16(u16),
    Uint32(u32),
    Map(HashMap<String, DataValue>),
    Int32(i32),
    Uint64(u64),
    Uint128(u128),
    Array(Vec<DataValue>),
    Bool(bool),
    Float(f32),
}

impl DataValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Utf8String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&HashMap<String, DataValue>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[DataValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint16(v) => Some(u64::from(*v)),
            Self::Uint32(v) => Some(u64::from(*v)),
            Self::Uint64(v) => Some(*v),
            Self::Uint128(v) => u64::try_from(*v).ok(),
            Self::Int32(v) => u64::try_from(*v).ok(),
            _ => None,
        }
    }

    fn as_u16(&self) -> Option<u16> {
        self.as_u64().and_then(|v| u16::try_from(v).ok())
    }

    fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|v| u32::try_from(v).ok())
    }
}

impl MmdbReader {
    /// Parses and validates an MMDB v2 byte slice.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, MmdbError> {
        let marker_pos = find_metadata_marker(&bytes)?;
        let metadata_start = marker_pos + METADATA_MARKER.len();
        let metadata_slice = &bytes[metadata_start..];
        let (meta_value, _) = decode_at(metadata_slice, 0, 0, 0)?;
        let metadata = parse_metadata(&meta_value)?;

        let node_byte_size = usize::from(metadata.record_size) / 4;
        let search_tree_size = (metadata.node_count as usize)
            .checked_mul(node_byte_size)
            .ok_or_else(|| err("MMDB search tree size overflow"))?;
        let data_section_start = search_tree_size
            .checked_add(DATA_SECTION_SEPARATOR_BYTES)
            .ok_or_else(|| err("MMDB data section offset overflow"))?;
        if data_section_start > marker_pos {
            return Err(err(
                "MMDB search tree and separator exceed the metadata boundary",
            ));
        }
        let data_section_end = marker_pos;

        let mut reader = Self {
            bytes,
            metadata,
            node_byte_size,
            search_tree_size,
            data_section_start,
            data_section_end,
            ipv4_start: None,
            has_subdivisions: false,
        };
        if reader.metadata.ip_version == 6 {
            reader.ipv4_start = Some(reader.compute_ipv4_start()?);
        }
        reader.validate_sanity()?;
        reader.has_subdivisions = reader.detect_subdivisions();
        Ok(reader)
    }

    #[must_use]
    pub fn metadata(&self) -> &MmdbMetadata {
        &self.metadata
    }

    #[must_use]
    pub fn has_subdivisions(&self) -> bool {
        self.has_subdivisions
    }

    #[must_use]
    pub fn size_bytes(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Looks up Geo-IP metadata for `ip`. Returns `Ok(None)` when no record matches.
    pub fn lookup(&self, ip: IpAddr) -> Result<Option<MmdbRecord>, MmdbError> {
        let record = match (ip, self.metadata.ip_version) {
            (IpAddr::V4(v4), 4) => self.find_record_bits(&v4.octets(), 0, 32)?,
            (IpAddr::V6(v6), 4) => {
                let Some(v4) = v6.to_ipv4_mapped() else {
                    return Ok(None);
                };
                self.find_record_bits(&v4.octets(), 0, 32)?
            }
            (IpAddr::V4(v4), 6) => self.find_ipv4_in_v6(v4)?,
            (IpAddr::V6(v6), 6) => {
                let rec = self.find_record_bits(&v6.octets(), 0, 128)?;
                if rec == self.metadata.node_count
                    && let Some(v4) = v6.to_ipv4_mapped()
                {
                    self.find_ipv4_in_v6(v4)?
                } else {
                    rec
                }
            }
            _ => return Err(err("unsupported MMDB IP version")),
        };

        if record == self.metadata.node_count {
            return Ok(None);
        }
        let data_offset = self.resolve_data_offset(record)?;
        let data_slice = &self.bytes[self.data_section_start..self.data_section_end];
        let (value, _) = decode_at(data_slice, data_offset, 0, 0)?;
        Ok(Some(extract_record(&value)))
    }

    fn find_ipv4_in_v6(&self, v4: Ipv4Addr) -> Result<u32, MmdbError> {
        match self.ipv4_start {
            Some(Ipv4Start::Node(node)) => self.find_record_bits(&v4.octets(), node, 32),
            Some(Ipv4Start::Record(rec)) => Ok(rec),
            None => {
                let octets = Ipv6Addr::from(v4.to_bits() as u128).octets();
                self.find_record_bits(&octets, 0, 128)
            }
        }
    }

    fn compute_ipv4_start(&self) -> Result<Ipv4Start, MmdbError> {
        let mut node = 0u32;
        for _ in 0..96 {
            if node >= self.metadata.node_count {
                return Ok(Ipv4Start::Record(node));
            }
            node = self.read_record(node, false)?;
        }
        if node >= self.metadata.node_count {
            Ok(Ipv4Start::Record(node))
        } else {
            Ok(Ipv4Start::Node(node))
        }
    }

    fn find_record_bits(
        &self,
        addr_bytes: &[u8],
        start_node: u32,
        bit_count: usize,
    ) -> Result<u32, MmdbError> {
        let mut node = start_node;
        for bit_idx in 0..bit_count {
            if node >= self.metadata.node_count {
                break;
            }
            let byte = addr_bytes[bit_idx / 8];
            let bit = ((byte >> (7 - (bit_idx % 8))) & 1) == 1;
            node = self.read_record(node, bit)?;
        }
        if node > self.metadata.node_count {
            // Validate data pointer right away.
            let _ = self.resolve_data_offset(node)?;
        }
        Ok(node)
    }

    fn read_record(&self, node_index: u32, right: bool) -> Result<u32, MmdbError> {
        let offset = (node_index as usize)
            .checked_mul(self.node_byte_size)
            .ok_or_else(|| err("MMDB node offset overflow"))?;
        let end = offset + self.node_byte_size;
        if end > self.search_tree_size {
            return Err(err("MMDB node index out of search tree bounds"));
        }
        let node = &self.bytes[offset..end];
        let record = match self.metadata.record_size {
            24 => {
                if right {
                    u32::from_be_bytes([0, node[3], node[4], node[5]])
                } else {
                    u32::from_be_bytes([0, node[0], node[1], node[2]])
                }
            }
            28 => {
                if right {
                    (u32::from(node[3] & 0x0f) << 24)
                        | u32::from_be_bytes([0, node[4], node[5], node[6]])
                } else {
                    (u32::from(node[3] >> 4) << 24)
                        | u32::from_be_bytes([0, node[0], node[1], node[2]])
                }
            }
            32 => {
                if right {
                    u32::from_be_bytes([node[4], node[5], node[6], node[7]])
                } else {
                    u32::from_be_bytes([node[0], node[1], node[2], node[3]])
                }
            }
            other => return Err(err(format!("unsupported MMDB record size {other}"))),
        };
        Ok(record)
    }

    fn resolve_data_offset(&self, record: u32) -> Result<usize, MmdbError> {
        let min_data_record = self
            .metadata
            .node_count
            .checked_add(DATA_SECTION_SEPARATOR_BYTES as u32)
            .ok_or_else(|| err("MMDB record offset overflow"))?;
        if record < min_data_record {
            return Err(err("MMDB record points into the separator area"));
        }
        let offset = (record - min_data_record) as usize;
        let data_len = self.data_section_end - self.data_section_start;
        if offset >= data_len {
            return Err(err("MMDB record points past the data section"));
        }
        Ok(offset)
    }

    fn validate_sanity(&self) -> Result<(), MmdbError> {
        // Validate every search tree record is in-bounds so corrupt or truncated uploads fail
        // fast on upload instead of later during a client connection lookup.
        let min_data_record = self
            .metadata
            .node_count
            .checked_add(DATA_SECTION_SEPARATOR_BYTES as u32)
            .ok_or_else(|| err("MMDB record offset overflow"))?;
        let data_len = self.data_section_end - self.data_section_start;
        for node_idx in 0..self.metadata.node_count {
            for bit in [false, true] {
                let rec = self.read_record(node_idx, bit)?;
                if rec > self.metadata.node_count {
                    if rec < min_data_record || ((rec - min_data_record) as usize) >= data_len {
                        return Err(err("MMDB search tree contains out-of-bounds data record"));
                    }
                }
            }
        }
        // Verify node 0 data branches (if any) and probe lookup traversal + data decoding.
        for bit in [false, true] {
            let rec = self.read_record(0, bit)?;
            if rec > self.metadata.node_count {
                let offset = self.resolve_data_offset(rec)?;
                let data_slice = &self.bytes[self.data_section_start..self.data_section_end];
                let _ = decode_at(data_slice, offset, 0, 0)?;
            }
        }
        let _ = self.lookup(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))?;
        if self.metadata.ip_version == 6 {
            let _ = self.lookup(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888,
            )))?;
        }
        Ok(())
    }

    fn detect_subdivisions(&self) -> bool {
        let lower = self.metadata.database_type.to_ascii_lowercase();
        if lower.contains("city") || lower.contains("enterprise") || lower.contains("subdivision") {
            return true;
        }
        if lower.contains("country") || lower.contains("asn") {
            return false;
        }
        // Fallback for custom database types: check if the MMDB UTF-8 key "subdivisions"
        // (`0x40 | 12` = `0x4c` + "subdivisions") appears in the data section.
        const NEEDLE: &[u8] = b"\x4csubdivisions";
        let data_slice = &self.bytes[self.data_section_start..self.data_section_end];
        data_slice.windows(NEEDLE.len()).any(|w| w == NEEDLE)
    }
}

fn find_metadata_marker(bytes: &[u8]) -> Result<usize, MmdbError> {
    if bytes.len() < METADATA_MARKER.len() {
        return Err(err("file is too small to be an MMDB database"));
    }
    let search_start = bytes
        .len()
        .saturating_sub(METADATA_MAX_SEARCH_BYTES + METADATA_MARKER.len());
    let window = &bytes[search_start..];
    window
        .windows(METADATA_MARKER.len())
        .rposition(|w| w == METADATA_MARKER)
        .map(|pos| search_start + pos)
        .ok_or_else(|| err("missing MaxMind MMDB metadata marker"))
}

fn parse_metadata(value: &DataValue) -> Result<MmdbMetadata, MmdbError> {
    let map = value
        .as_map()
        .ok_or_else(|| err("MMDB metadata must be a map"))?;
    let major = map
        .get("binary_format_major_version")
        .and_then(DataValue::as_u16)
        .ok_or_else(|| err("MMDB metadata missing binary_format_major_version"))?;
    if major != 2 {
        return Err(err(format!(
            "unsupported MMDB binary format major version {major} (expected 2)"
        )));
    }
    let minor = map
        .get("binary_format_minor_version")
        .and_then(DataValue::as_u16)
        .unwrap_or(0);
    let node_count = map
        .get("node_count")
        .and_then(DataValue::as_u32)
        .filter(|&count| count > 0)
        .ok_or_else(|| err("MMDB metadata missing valid node_count"))?;
    let record_size = map
        .get("record_size")
        .and_then(DataValue::as_u16)
        .ok_or_else(|| err("MMDB metadata missing record_size"))?;
    if !matches!(record_size, 24 | 28 | 32) {
        return Err(err(format!("unsupported MMDB record_size {record_size}")));
    }
    let ip_version = map
        .get("ip_version")
        .and_then(DataValue::as_u16)
        .ok_or_else(|| err("MMDB metadata missing ip_version"))?;
    if !matches!(ip_version, 4 | 6) {
        return Err(err(format!("unsupported MMDB ip_version {ip_version}")));
    }
    let database_type = map
        .get("database_type")
        .and_then(DataValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err("MMDB metadata missing database_type"))?
        .to_owned();
    let build_epoch = map
        .get("build_epoch")
        .and_then(DataValue::as_u64)
        .and_then(|v| i64::try_from(v).ok());
    let languages = map
        .get("languages")
        .and_then(DataValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(DataValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    Ok(MmdbMetadata {
        node_count,
        record_size,
        ip_version,
        database_type,
        binary_format_major_version: major,
        binary_format_minor_version: minor,
        build_epoch,
        languages,
    })
}

fn read_byte(data: &[u8], pos: &mut usize) -> Result<u8, MmdbError> {
    let b = *data
        .get(*pos)
        .ok_or_else(|| err("unexpected end of MMDB data section"))?;
    *pos += 1;
    Ok(b)
}

fn read_slice<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], MmdbError> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| err("MMDB data length overflow"))?;
    if end > data.len() {
        return Err(err("unexpected end of MMDB data section"));
    }
    let slice = &data[*pos..end];
    *pos = end;
    Ok(slice)
}

fn read_payload_size(data: &[u8], pos: &mut usize, size_ctrl: u8) -> Result<usize, MmdbError> {
    match size_ctrl {
        0..=28 => Ok(usize::from(size_ctrl)),
        29 => {
            let b0 = usize::from(read_byte(data, pos)?);
            Ok(29 + b0)
        }
        30 => {
            let b = read_slice(data, pos, 2)?;
            Ok(285 + usize::from(u16::from_be_bytes([b[0], b[1]])))
        }
        31 => {
            let b = read_slice(data, pos, 3)?;
            Ok(65_821 + (u32::from_be_bytes([0, b[0], b[1], b[2]]) as usize))
        }
        _ => unreachable!(),
    }
}

fn decode_uint_be(slice: &[u8], max_bytes: usize) -> Result<u128, MmdbError> {
    if slice.len() > max_bytes {
        return Err(err(format!(
            "MMDB integer length {} exceeds maximum {max_bytes}",
            slice.len()
        )));
    }
    let mut acc = 0u128;
    for &b in slice {
        acc = (acc << 8) | u128::from(b);
    }
    Ok(acc)
}

fn decode_at(
    data: &[u8],
    offset: usize,
    depth: usize,
    pointer_hops: usize,
) -> Result<(DataValue, usize), MmdbError> {
    if depth > MAX_DECODE_DEPTH {
        return Err(err("MMDB data nesting exceeds maximum depth"));
    }
    if pointer_hops > MAX_POINTER_HOPS {
        return Err(err("MMDB pointer chain exceeds maximum depth"));
    }
    let mut pos = offset;
    let ctrl = read_byte(data, &mut pos)?;
    let mut type_num = ctrl >> 5;
    let size_ctrl = ctrl & 0x1f;

    if type_num == 1 {
        let ptr_size = (ctrl >> 3) & 0x03;
        let top_bits = u32::from(ctrl & 0x07);
        let target = match ptr_size {
            0 => {
                let b0 = u32::from(read_byte(data, &mut pos)?);
                (top_bits << 8) | b0
            }
            1 => {
                let b = read_slice(data, &mut pos, 2)?;
                ((top_bits << 16) | (u32::from(b[0]) << 8) | u32::from(b[1])) + 2048
            }
            2 => {
                let b = read_slice(data, &mut pos, 3)?;
                ((top_bits << 24)
                    | (u32::from(b[0]) << 16)
                    | (u32::from(b[1]) << 8)
                    | u32::from(b[2]))
                    + 526_336
            }
            3 => {
                let b = read_slice(data, &mut pos, 4)?;
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            }
            _ => unreachable!(),
        } as usize;
        if target >= data.len() {
            return Err(err("MMDB pointer target out of bounds"));
        }
        let (value, _) = decode_at(data, target, depth, pointer_hops + 1)?;
        return Ok((value, pos));
    }

    if type_num == 0 {
        let ext = read_byte(data, &mut pos)?;
        type_num = ext
            .checked_add(7)
            .ok_or_else(|| err("invalid extended MMDB data type"))?;
    }

    if type_num == 14 {
        let b = match size_ctrl {
            0 => false,
            1 => true,
            other => {
                return Err(err(format!("invalid MMDB boolean payload size {other}")));
            }
        };
        return Ok((DataValue::Bool(b), pos));
    }

    let payload_size = read_payload_size(data, &mut pos, size_ctrl)?;
    let value = match type_num {
        2 => {
            let slice = read_slice(data, &mut pos, payload_size)?;
            let s = std::str::from_utf8(slice)
                .map_err(|_| err("invalid UTF-8 string in MMDB data"))?
                .to_owned();
            DataValue::Utf8String(s)
        }
        3 => {
            if payload_size != 8 {
                return Err(err("MMDB double must be 8 bytes"));
            }
            let slice = read_slice(data, &mut pos, 8)?;
            DataValue::Double(f64::from_be_bytes(slice.try_into().unwrap()))
        }
        4 => {
            let slice = read_slice(data, &mut pos, payload_size)?;
            DataValue::Bytes(slice.to_vec())
        }
        5 => {
            let slice = read_slice(data, &mut pos, payload_size)?;
            DataValue::Uint16(decode_uint_be(slice, 2)? as u16)
        }
        6 => {
            let slice = read_slice(data, &mut pos, payload_size)?;
            DataValue::Uint32(decode_uint_be(slice, 4)? as u32)
        }
        7 => {
            let remaining = data.len().saturating_sub(pos);
            if payload_size.saturating_mul(2) > remaining {
                return Err(err("MMDB map length exceeds remaining data"));
            }
            let mut map = HashMap::with_capacity(payload_size);
            for _ in 0..payload_size {
                let (key_val, next_pos) = decode_at(data, pos, depth + 1, 0)?;
                pos = next_pos;
                let key = match key_val {
                    DataValue::Utf8String(s) => s,
                    _ => return Err(err("MMDB map key must be a UTF-8 string")),
                };
                let (val, next_pos) = decode_at(data, pos, depth + 1, 0)?;
                pos = next_pos;
                map.insert(key, val);
            }
            DataValue::Map(map)
        }
        8 => {
            let slice = read_slice(data, &mut pos, payload_size)?;
            if slice.len() > 4 {
                return Err(err("MMDB int32 length exceeds 4 bytes"));
            }
            let val = if slice.len() == 4 {
                i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])
            } else {
                decode_uint_be(slice, 4)? as i32
            };
            DataValue::Int32(val)
        }
        9 => {
            let slice = read_slice(data, &mut pos, payload_size)?;
            DataValue::Uint64(decode_uint_be(slice, 8)? as u64)
        }
        10 => {
            let slice = read_slice(data, &mut pos, payload_size)?;
            DataValue::Uint128(decode_uint_be(slice, 16)?)
        }
        11 => {
            let remaining = data.len().saturating_sub(pos);
            if payload_size > remaining {
                return Err(err("MMDB array length exceeds remaining data"));
            }
            let mut items = Vec::with_capacity(payload_size);
            for _ in 0..payload_size {
                let (item, next_pos) = decode_at(data, pos, depth + 1, 0)?;
                pos = next_pos;
                items.push(item);
            }
            DataValue::Array(items)
        }
        15 => {
            if payload_size != 4 {
                return Err(err("MMDB float must be 4 bytes"));
            }
            let slice = read_slice(data, &mut pos, 4)?;
            DataValue::Float(f32::from_be_bytes(slice.try_into().unwrap()))
        }
        other => {
            return Err(err(format!("unsupported MMDB data type {other}")));
        }
    };
    Ok((value, pos))
}

fn non_empty_trimmed(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn english_name(map: &HashMap<String, DataValue>, section: &str) -> Option<String> {
    let names = map.get(section)?.as_map()?.get("names")?.as_map()?;
    non_empty_trimmed(names.get("en").and_then(DataValue::as_str))
}

/// Normalizes an ISO 3166-2 subdivision code as `<CC>-<SUB>` uppercase without doubling `<CC>-`.
#[must_use]
pub(crate) fn normalize_region_code(
    country_code: Option<&str>,
    raw_subdivision: Option<&str>,
) -> Option<String> {
    let sub = raw_subdivision?.trim().to_ascii_uppercase();
    if sub.is_empty() {
        return None;
    }
    if let Some(cc) = country_code {
        let cc_upper = cc.trim().to_ascii_uppercase();
        if !cc_upper.is_empty() {
            let prefix = format!("{cc_upper}-");
            if sub.starts_with(&prefix) {
                return Some(sub);
            }
            return Some(format!("{prefix}{sub}"));
        }
    }
    sub.contains('-').then_some(sub)
}

fn extract_record(value: &DataValue) -> MmdbRecord {
    let Some(root) = value.as_map() else {
        return MmdbRecord::default();
    };
    let country_iso = root
        .get("country")
        .and_then(DataValue::as_map)
        .and_then(|c| c.get("iso_code"))
        .and_then(DataValue::as_str)
        .or_else(|| {
            root.get("registered_country")
                .and_then(DataValue::as_map)
                .and_then(|c| c.get("iso_code"))
                .and_then(DataValue::as_str)
        });
    let country_code = non_empty_trimmed(country_iso).map(|c| c.to_ascii_uppercase());
    let country_name =
        english_name(root, "country").or_else(|| english_name(root, "registered_country"));

    let first_subdivision = root
        .get("subdivisions")
        .and_then(DataValue::as_array)
        .and_then(|arr| arr.first())
        .and_then(DataValue::as_map);
    let raw_sub_iso = first_subdivision
        .and_then(|s| s.get("iso_code"))
        .and_then(DataValue::as_str);
    let region_code = normalize_region_code(country_code.as_deref(), raw_sub_iso);
    let region_name = first_subdivision
        .and_then(|s| s.get("names"))
        .and_then(DataValue::as_map)
        .and_then(|names| non_empty_trimmed(names.get("en").and_then(DataValue::as_str)));

    let city = english_name(root, "city");

    MmdbRecord {
        country_code,
        country_name,
        region_code,
        region_name,
        city,
    }
}

/// Synthetic MMDB v2 builder for unit and integration tests.
#[cfg(any(test, feature = "test-support"))]
pub mod test_builder {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    #[derive(Debug, Clone)]
    pub enum TestValue {
        Utf8(String),
        Uint16(u16),
        Uint32(u32),
        Uint64(u64),
        Bool(bool),
        Array(Vec<TestValue>),
        Map(Vec<(String, TestValue)>),
    }

    pub struct MmdbBuilder {
        ip_version: u16,
        record_size: u16,
        database_type: String,
        build_epoch: u64,
        routes: Vec<(Vec<u8>, u8, TestValue)>,
    }

    impl MmdbBuilder {
        #[must_use]
        pub fn new(ip_version: u16, record_size: u16, database_type: &str) -> Self {
            Self {
                ip_version,
                record_size,
                database_type: database_type.to_owned(),
                build_epoch: 1_760_000_000,
                routes: Vec::new(),
            }
        }

        pub fn insert_v4(&mut self, ip: Ipv4Addr, prefix: u8, value: TestValue) {
            self.routes.push((ip.octets().to_vec(), prefix, value));
        }

        pub fn insert_v6(&mut self, ip: Ipv6Addr, prefix: u8, value: TestValue) {
            self.routes.push((ip.octets().to_vec(), prefix, value));
        }

        pub fn insert_ip(&mut self, ip: IpAddr, prefix: u8, value: TestValue) {
            match ip {
                IpAddr::V4(v4) => {
                    if self.ip_version == 6 {
                        let mapped_v6 = Ipv6Addr::from(v4.to_bits() as u128);
                        self.insert_v6(mapped_v6, prefix.saturating_add(96), value);
                    } else {
                        self.insert_v4(v4, prefix, value);
                    }
                }
                IpAddr::V6(v6) => self.insert_v6(v6, prefix, value),
            }
        }

        #[must_use]
        pub fn build(&self) -> Vec<u8> {
            struct Node {
                left: Target,
                right: Target,
            }
            #[derive(Clone, Copy)]
            enum Target {
                Empty,
                Node(usize),
                DataOffset(usize),
            }

            let mut data_section = Vec::new();
            let mut nodes = vec![Node {
                left: Target::Empty,
                right: Target::Empty,
            }];

            for (octets, prefix, val) in &self.routes {
                let data_offset = data_section.len();
                encode_test_value(val, &mut data_section);
                let mut cur = 0usize;
                let max_bits = usize::from(*prefix);
                for bit_idx in 0..max_bits {
                    let byte = octets[bit_idx / 8];
                    let bit = ((byte >> (7 - (bit_idx % 8))) & 1) == 1;
                    let is_last = bit_idx + 1 == max_bits;
                    if is_last {
                        if bit {
                            nodes[cur].right = Target::DataOffset(data_offset);
                        } else {
                            nodes[cur].left = Target::DataOffset(data_offset);
                        }
                    } else {
                        let next = if bit {
                            nodes[cur].right
                        } else {
                            nodes[cur].left
                        };
                        match next {
                            Target::Node(idx) => cur = idx,
                            Target::Empty | Target::DataOffset(_) => {
                                let idx = nodes.len();
                                nodes.push(Node {
                                    left: Target::Empty,
                                    right: Target::Empty,
                                });
                                if bit {
                                    nodes[cur].right = Target::Node(idx);
                                } else {
                                    nodes[cur].left = Target::Node(idx);
                                }
                                cur = idx;
                            }
                        }
                    }
                }
            }

            let node_count = u32::try_from(nodes.len()).expect("too many nodes");
            let encode_target = |target: Target| -> u32 {
                match target {
                    Target::Empty => node_count,
                    Target::Node(idx) => idx as u32,
                    Target::DataOffset(off) => {
                        node_count + DATA_SECTION_SEPARATOR_BYTES as u32 + off as u32
                    }
                }
            };

            let mut out = Vec::new();
            for node in &nodes {
                let left = encode_target(node.left);
                let right = encode_target(node.right);
                match self.record_size {
                    24 => {
                        let l = left.to_be_bytes();
                        let r = right.to_be_bytes();
                        out.extend_from_slice(&l[1..4]);
                        out.extend_from_slice(&r[1..4]);
                    }
                    28 => {
                        let l = left.to_be_bytes();
                        let r = right.to_be_bytes();
                        let mid = ((l[0] & 0x0f) << 4) | (r[0] & 0x0f);
                        out.extend_from_slice(&l[1..4]);
                        out.push(mid);
                        out.extend_from_slice(&r[1..4]);
                    }
                    32 => {
                        out.extend_from_slice(&left.to_be_bytes());
                        out.extend_from_slice(&right.to_be_bytes());
                    }
                    other => panic!("unsupported record size {other}"),
                }
            }

            out.extend_from_slice(&[0u8; DATA_SECTION_SEPARATOR_BYTES]);
            out.extend_from_slice(&data_section);
            out.extend_from_slice(METADATA_MARKER);

            let meta = TestValue::Map(vec![
                ("binary_format_major_version".into(), TestValue::Uint16(2)),
                ("binary_format_minor_version".into(), TestValue::Uint16(0)),
                ("build_epoch".into(), TestValue::Uint64(self.build_epoch)),
                (
                    "database_type".into(),
                    TestValue::Utf8(self.database_type.clone()),
                ),
                ("ip_version".into(), TestValue::Uint16(self.ip_version)),
                (
                    "languages".into(),
                    TestValue::Array(vec![TestValue::Utf8("en".into())]),
                ),
                ("node_count".into(), TestValue::Uint32(node_count)),
                ("record_size".into(), TestValue::Uint16(self.record_size)),
            ]);
            encode_test_value(&meta, &mut out);
            out
        }
    }

    fn write_ctrl_and_size(type_num: u8, size: usize, out: &mut Vec<u8>) {
        let (size_ctrl, extra) = if size < 29 {
            (size as u8, Vec::new())
        } else if size < 285 {
            (29, vec![(size - 29) as u8])
        } else if size < 65_821 {
            let v = (size - 285) as u16;
            (30, v.to_be_bytes().to_vec())
        } else {
            let v = (size - 65_821) as u32;
            let b = v.to_be_bytes();
            (31, b[1..4].to_vec())
        };
        if type_num < 8 {
            out.push((type_num << 5) | size_ctrl);
        } else {
            out.push(size_ctrl);
            out.push(type_num - 7);
        }
        out.extend_from_slice(&extra);
    }

    fn encode_uint(type_num: u8, value: u64, out: &mut Vec<u8>) {
        if value == 0 {
            write_ctrl_and_size(type_num, 0, out);
            return;
        }
        let bytes = value.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(8);
        let payload = &bytes[first_nz..];
        write_ctrl_and_size(type_num, payload.len(), out);
        out.extend_from_slice(payload);
    }

    fn encode_test_value(value: &TestValue, out: &mut Vec<u8>) {
        match value {
            TestValue::Utf8(s) => {
                write_ctrl_and_size(2, s.len(), out);
                out.extend_from_slice(s.as_bytes());
            }
            TestValue::Uint16(v) => encode_uint(5, u64::from(*v), out),
            TestValue::Uint32(v) => encode_uint(6, u64::from(*v), out),
            TestValue::Uint64(v) => encode_uint(9, *v, out),
            TestValue::Bool(b) => {
                out.push(if *b { 1 } else { 0 });
                out.push(14 - 7);
            }
            TestValue::Array(items) => {
                write_ctrl_and_size(11, items.len(), out);
                for item in items {
                    encode_test_value(item, out);
                }
            }
            TestValue::Map(entries) => {
                write_ctrl_and_size(7, entries.len(), out);
                for (k, v) in entries {
                    write_ctrl_and_size(2, k.len(), out);
                    out.extend_from_slice(k.as_bytes());
                    encode_test_value(v, out);
                }
            }
        }
    }

    #[must_use]
    pub fn geo_record_value(
        country_code: Option<&str>,
        country_name: Option<&str>,
        region_code: Option<&str>,
        region_name: Option<&str>,
        city: Option<&str>,
    ) -> TestValue {
        let mut root = Vec::new();
        if country_code.is_some() || country_name.is_some() {
            let mut country = Vec::new();
            if let Some(cc) = country_code {
                country.push(("iso_code".into(), TestValue::Utf8(cc.into())));
            }
            if let Some(name) = country_name {
                country.push((
                    "names".into(),
                    TestValue::Map(vec![("en".into(), TestValue::Utf8(name.into()))]),
                ));
            }
            root.push(("country".into(), TestValue::Map(country)));
        }
        if region_code.is_some() || region_name.is_some() {
            let mut sub = Vec::new();
            if let Some(rc) = region_code {
                sub.push(("iso_code".into(), TestValue::Utf8(rc.into())));
            }
            if let Some(rn) = region_name {
                sub.push((
                    "names".into(),
                    TestValue::Map(vec![("en".into(), TestValue::Utf8(rn.into()))]),
                ));
            }
            root.push((
                "subdivisions".into(),
                TestValue::Array(vec![TestValue::Map(sub)]),
            ));
        }
        if let Some(city_name) = city {
            root.push((
                "city".into(),
                TestValue::Map(vec![(
                    "names".into(),
                    TestValue::Map(vec![("en".into(), TestValue::Utf8(city_name.into()))]),
                )]),
            ));
        }
        TestValue::Map(root)
    }
}
