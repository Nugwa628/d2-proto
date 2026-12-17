//! Shared stash codec: vanilla version 105 ([`Stash`]) and extended profile ([`ExtendedStash`]).
//! A file is a concatenation of independently length-prefixed sections. Keep section order, flags
//! and padding intact. Tab edits never rewrite the Chronicle and discoveries never rewrite item records.

mod chronicle;
mod extended;
pub use chronicle::{ChronicleEntry, ChronicleKind};
pub use extended::{ExtendedSection, ExtendedStash};

use std::io::{self, Error, ErrorKind};
use d2_bits::{Reader, Writer};
use d2_items::layout::d2r_item::{D2rItem, Params as ItemParams, StashStack};
use d2_tables::SaveTables;
use crate::layout::d2r_item_lists::Record;
use crate::layout::d2r_stash::{Chronicle, D2rStash, Header, Items, Params};

pub const SHARED_PAGES: usize = 5;
pub const SECTION_COUNT: usize = SHARED_PAGES + 2;
pub const GOLD_LIMIT: u32 = 2_500_000;
pub const MATERIAL_LIMIT: u8 = 99;
pub const VANILLA_STASH_FORMAT: u32 = 2;
pub const VANILLA_STASH_VERSION: u32 = 105;
pub const EXTENDED_STASH_FORMAT: u32 = 2;
pub const EXTENDED_STASH_VERSION: u32 = crate::d2r::EXTENDED_VERSION;
pub const TAB_KIND_REGULAR: u8 = 0;
pub const TAB_KIND_ADVANCED: u8 = 1;
pub const TAB_KIND_CHRONICLE: u8 = 2;
pub const TAB_KIND_EXTENDED_GRID: u8 = 3;
pub const TAB_KIND_EXTENDED_ADVANCED: u8 = 4;
pub const EXTENDED_GRID_WIDTH: u8 = crate::d2r::EXTENDED_CUSTOM_GRID_WIDTH;
pub const EXTENDED_GRID_HEIGHT: u8 = crate::d2r::EXTENDED_CUSTOM_GRID_HEIGHT;
pub const EXTENDED_GRID_MAX_ITEMS: usize = (EXTENDED_GRID_WIDTH as usize) * (EXTENDED_GRID_HEIGHT as usize);
const REGULAR: u8 = TAB_KIND_REGULAR;
const ADVANCED: u8 = TAB_KIND_ADVANCED;
const CHRONICLE: u8 = TAB_KIND_CHRONICLE;

fn invalid(message: impl std::fmt::Display) -> Error {
    Error::new(ErrorKind::InvalidData, message.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stash {
    pub pages: [Tab; SHARED_PAGES],
    pub materials: Tab,
    chronicle: Vec<u8>,
    order: [u8; SECTION_COUNT],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tab {
    pub gold: u32,
    pub items: Vec<Record>,
    header: Header,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub code: [u8; 4],
    pub x: u8,
    pub y: u8,
    /// Number of material units in this stack. Non-material records count as one.
    pub count: u32,
}

pub(super) fn header_with(format: u32, version: u32, kind: u8) -> Header {
    Header { format, version, kind, reserved: vec![0; 3], extra: vec![0; 36], ..Header::default() }
}

pub(super) fn check_header_version(h: &Header, extended: bool) -> io::Result<()> {
    if extended {
        if h.version == VANILLA_STASH_VERSION {
            return Err(invalid(
                "raw retail/unimported stash (version 105); convert it with d2r_extended_save_import first",
            ));
        }
        if h.format != EXTENDED_STASH_FORMAT || h.version != EXTENDED_STASH_VERSION {
            return Err(invalid(format!(
                "expected extended shared stash format {EXTENDED_STASH_FORMAT} version {EXTENDED_STASH_VERSION:#x}, got {} {:#x}",
                h.format, h.version
            )));
        }
    } else {
        if h.version == EXTENDED_STASH_VERSION {
            return Err(invalid("extended shared stash format; vanilla readers cannot open it"));
        }
        if h.format != VANILLA_STASH_FORMAT || h.version != VANILLA_STASH_VERSION {
            return Err(invalid(format!(
                "expected vanilla shared stash format {VANILLA_STASH_FORMAT} version {VANILLA_STASH_VERSION}, got {} {}",
                h.format, h.version
            )));
        }
    }
    Ok(())
}

/// Return the exact file slices used by the native vanilla transfer. A length in
/// the header includes that header. Never search item bytes for the next magic.
pub fn sections(bytes: &[u8]) -> io::Result<[&[u8]; SECTION_COUNT]> {
    sections_fixed(bytes, false)
}

/// Return the exact file slices used by the native extended transfer.
pub fn sections_extended(bytes: &[u8]) -> io::Result<[&[u8]; SECTION_COUNT]> {
    sections_fixed(bytes, true)
}

/// Return the exact file slices for either a vanilla or extended native transfer
/// (never mixing both), along with whether the stash uses the extended profile.
pub fn sections_any(bytes: &[u8]) -> io::Result<([&[u8]; SECTION_COUNT], bool)> {
    let h = Header::read(&mut Reader::new(bytes), &Params {}).map_err(invalid)?;
    let extended = h.version == EXTENDED_STASH_VERSION;
    Ok((sections_fixed(bytes, extended)?, extended))
}

fn sections_fixed(mut bytes: &[u8], extended: bool) -> io::Result<[&[u8]; SECTION_COUNT]> {
    let mut files = [&[][..]; SECTION_COUNT];
    let mut counts = [0; 3];
    for file in &mut files {
        let h = Header::read(&mut Reader::new(bytes), &Params {}).map_err(invalid)?;
        check_header_version(&h, extended)?;
        if h.kind > CHRONICLE {
            return Err(invalid("extended stash tab kind requires ExtendedStash"));
        }
        let (part, rest) = bytes.split_at_checked(usize::from(h.length))
            .ok_or_else(|| invalid("truncated stash section"))?;
        counts[usize::from(h.kind)] += 1;
        let section = D2rStash::decode(part).map_err(invalid)?;
        if let Some(c) = section.chronicle {
            chronicle::validate(&c, &section.trailing)?;
        } else if let Some(list) = section.items {
            if (h.kind == REGULAR && list.count > 100)
                || usize::from(list.count) > section.trailing.len() / 6
                || (list.count == 0 && !section.trailing.is_empty())
            {
                return Err(invalid("invalid stash item count"));
            }
        }
        *file = part;
        bytes = rest;
    }
    if counts != [SHARED_PAGES, 1, 1] || !bytes.is_empty() {
        return Err(invalid("incomplete or unexpected stash sections"));
    }
    Ok(files)
}

pub fn item_code(item: &D2rItem) -> io::Result<[u8; 4]> {
    if let Some(c) = &item.compact {
        if c.ear.is_some() {
            return Ok(*b"ear ");
        }
        if let Some(coded) = &c.coded {
            return Ok(coded.code.to_le_bytes());
        }
    } else if let Some(b) = &item.complete {
        return Ok(b.code.to_le_bytes());
    }
    Err(invalid("missing stash item code"))
}

pub fn stack_count(item: &D2rItem) -> io::Result<Option<u8>> {
    let stack = item.compact.as_ref().and_then(|b| b.stash_stack.as_ref())
        .or_else(|| item.complete.as_ref().and_then(|b| b.rest.stash_stack.as_ref()));
    match stack {
        Some(StashStack { present: false, size: None }) => Ok(None),
        Some(StashStack { present: true, size: Some(n) }) => Ok(Some(*n)),
        _ => Err(invalid("invalid shared stash stack size")),
    }
}

/// Preserve the distinction between an ordinary eligible item (Some(0))
/// and an item without the optional count field (None). Gameplay applies
/// the material tab limit separately from lossless file decoding.
pub fn set_stack_count(item: &mut D2rItem, count: Option<u8>) -> io::Result<()> {
    let slot = if let Some(c) = &mut item.compact {
        &mut c.stash_stack
    } else {
        &mut item.complete.as_mut().ok_or_else(|| invalid("missing stash item"))?.rest.stash_stack
    };
    *slot = Some(StashStack { present: count.is_some(), size: count });
    Ok(())
}

fn read_record(reader: &mut Reader<'_>, tables: &dyn SaveTables, item_version: u32, socket: bool) -> io::Result<Record> {
    let item = D2rItem::read(reader, &ItemParams { version: i64::from(item_version) }, tables).map_err(invalid)?;
    let count = item.complete.as_ref().map_or(0, |b| b.rest.n_socketed);
    if socket && (count != 0 || item.mode != 6) {
        return Err(invalid("invalid or nested socket filler"));
    }
    let code = item_code(&item)?;
    if tables.base(code).is_none() {
        return Err(invalid("unknown item in stash"));
    }
    let mut socketed = Vec::new();
    for _ in 0..count {
        socketed.push(read_record(reader, tables, item_version, true)?);
    }
    Ok(Record { item, socketed })
}

impl Tab {
    /// Creates an empty extended stash tab with the specified kind (`TAB_KIND_*`).
    pub fn empty_extended(kind: u8) -> Self {
        Self { header: header_with(EXTENDED_STASH_FORMAT, EXTENDED_STASH_VERSION, kind), gold: 0, items: Vec::new() }
    }

    pub(crate) fn from_parts(gold: u32, items: Vec<Record>, mut header: Header) -> Self {
        header.gold = 0;
        header.length = 0;
        Self { gold, items, header }
    }

    pub fn kind(&self) -> u8 {
        self.header.kind
    }

    pub fn withdraw_only(&self) -> bool {
        self.header.withdraw_only != 0
    }

    pub fn season(&self) -> u16 {
        self.header.season
    }

    pub fn projection(&self) -> io::Result<Vec<Entry>> {
        self.items.iter().map(|r| {
            let pos = r.item.stored.as_ref().ok_or_else(|| invalid("missing stash coordinates"))?;
            let count = stack_count(&r.item)?;
            Ok(Entry {
                code: item_code(&r.item)?, x: pos.x, y: pos.y,
                count: u32::from(count.unwrap_or(1).max(1)),
            })
        }).collect()
    }

    pub(super) fn parse(section: D2rStash, tables: &dyn SaveTables, item_version: u32) -> io::Result<Self> {
        let mut h = section.header;
        let gold = std::mem::take(&mut h.gold);
        h.length = 0;
        let mut items = Vec::new();
        let mut reader = Reader::new(&section.trailing);
        let count = section.items.ok_or_else(|| invalid("missing stash list"))?.count;
        for _ in 0..count {
            let record = read_record(&mut reader, tables, item_version, false)?;
            let pos = record.item.stored.as_ref().ok_or_else(|| invalid("missing stored position"))?;
            let bad_pos = match h.kind {
                TAB_KIND_REGULAR => pos.x >= 10 || pos.y >= 10,
                TAB_KIND_EXTENDED_GRID => pos.x >= EXTENDED_GRID_WIDTH || pos.y >= EXTENDED_GRID_HEIGHT,
                _ => false,
            };
            if record.item.mode != 0 || bad_pos {
                return Err(invalid("invalid stash item position"));
            }
            stack_count(&record.item)?;
            items.push(record);
        }
        if !reader.eof() {
            return Err(invalid("extra bytes after stash items"));
        }
        Ok(Self { gold, items, header: h })
    }

    pub(super) fn write(&self, out: &mut Vec<u8>, tables: Option<&dyn SaveTables>) -> io::Result<()> {
        let count = u16::try_from(self.items.len()).map_err(invalid)?;
        let mut writer = Writer::default();
        for r in &self.items {
            if r.socketed.iter().any(|child| !child.socketed.is_empty()) {
                return Err(invalid("nested sockets in stash"));
            }
            r.write(&mut writer, tables.ok_or_else(|| invalid("missing stash tables"))?).map_err(invalid)?;
        }
        let trailing = writer.finish();
        let mut header = self.header.clone();
        header.gold = self.gold;
        header.length = u16::try_from(68 + trailing.len()).map_err(invalid)?;
        out.extend(D2rStash { header, items: Some(Items { count }), chronicle: None, trailing }.encode());
        Ok(())
    }
}

impl Stash {
    /// A new non-seasonal vanilla stash, with an empty Chronicle and deterministic padding.
    pub fn empty() -> Self {
        Self::empty_with(VANILLA_STASH_FORMAT, VANILLA_STASH_VERSION)
    }

    /// A new non-seasonal extended stash with the fixed 5+1+1 layout and extended version header.
    pub fn empty_extended() -> Self {
        Self::empty_with(EXTENDED_STASH_FORMAT, EXTENDED_STASH_VERSION)
    }

    fn empty_with(format: u32, version: u32) -> Self {
        let tab = |kind| Tab { header: header_with(format, version, kind), gold: 0, items: Vec::new() };
        let chronicle = D2rStash {
            header: Header { length: 148, ..header_with(format, version, CHRONICLE) },
            items: None,
            chronicle: Some(Chronicle { reserved: vec![0; 8], ..Chronicle::default() }),
            trailing: vec![0; 64],
        }.encode();
        Self {
            pages: std::array::from_fn(|_| tab(REGULAR)), materials: tab(ADVANCED),
            chronicle, order: [REGULAR, REGULAR, REGULAR, REGULAR, REGULAR, ADVANCED, CHRONICLE],
        }
    }

    pub fn empty_bytes() -> Vec<u8> {
        Self::empty().write(None).expect("fixed empty stash has no item records")
    }

    pub fn empty_extended_bytes() -> Vec<u8> {
        Self::empty_extended().write(None).expect("fixed empty extended stash has no item records")
    }

    /// The complete Chronicle section, including its header and any writer padding.
    pub fn chronicle(&self) -> &[u8] {
        &self.chronicle
    }

    pub fn parse_native(bytes: &[u8], tables: &dyn SaveTables) -> io::Result<Self> {
        let extended = tables.data_profile().is_extended();
        let item_version = if extended { EXTENDED_STASH_VERSION } else { VANILLA_STASH_VERSION };
        let mut stash = if extended { Self::empty_extended() } else { Self::empty() };
        let mut pages = stash.pages.iter_mut();
        for (i, part) in sections_fixed(bytes, extended)?.into_iter().enumerate() {
            let section = D2rStash::decode(part).map_err(invalid)?;
            stash.order[i] = section.header.kind;
            match section.header.kind {
                REGULAR => *pages.next().ok_or_else(|| invalid("extra stash page"))? = Tab::parse(section, tables, item_version)?,
                ADVANCED => stash.materials = Tab::parse(section, tables, item_version)?,
                CHRONICLE => stash.chronicle = part.to_vec(),
                _ => return Err(invalid("unknown stash section")),
            }
        }
        Ok(stash)
    }

    fn write(&self, tables: Option<&dyn SaveTables>) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut pages = self.pages.iter();
        for k in self.order {
            match k {
                REGULAR => pages.next().ok_or_else(|| invalid("extra stash page"))?.write(&mut out, tables)?,
                ADVANCED => self.materials.write(&mut out, tables)?,
                CHRONICLE => out.extend_from_slice(&self.chronicle),
                _ => return Err(invalid("unknown stash section")),
            }
        }
        Ok(out)
    }

    pub fn encode_native(&self, tables: &dyn SaveTables) -> io::Result<Vec<u8>> {
        let extended = tables.data_profile().is_extended();
        for tab in self.pages.iter().chain([&self.materials]) {
            check_header_version(&tab.header, extended)?;
        }
        let ch = Header::read(&mut Reader::new(&self.chronicle), &Params {}).map_err(invalid)?;
        check_header_version(&ch, extended)?;
        let out = self.write(Some(tables))?;
        if &Self::parse_native(&out, tables)? != self {
            return Err(invalid("stash fields changed during encoding"));
        }
        Ok(out)
    }
}
