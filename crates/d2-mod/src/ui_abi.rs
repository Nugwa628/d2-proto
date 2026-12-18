//! Versioned binary ABI (`UI_ABI_VERSION = 1`) for the retained HUD layer and panel services.
//!
//! Every message is `[ui_abi_ver: u8 = 1]` followed by a service-specific body, written with the
//! little-endian idioms of [`crate::binary`]: `bool` = `u8 0|1`, `Option<T>` = `[present: u8]` +
//! `T`, `String` = `[len: u16 LE]` + UTF-8 bytes, `Vec<T>` = `[count: u16 LE]` + items, `enum` =
//! `[tag: u8]` + variant fields. All `f32` values must be finite. The service a message belongs to
//! is identified by the `SVC_*` constants, not by a type byte in the payload.
//!
//! Hard caps ([`MAX_LAYER_COMMANDS`], [`MAX_FLOATS`], [`MAX_TEXT_BYTES`], ...) are enforced on both
//! encode and decode, always before any allocation sized by an untrusted count. The [`golden`]
//! module locks exact byte vectors so other-language SDKs can assert byte-for-byte parity.

use serde::{Deserialize, Serialize};

use crate::binary::{BinReader, BinWriter};

/// Version written as byte 0 of every UI ABI message.
pub const UI_ABI_VERSION: u8 = 1;

/// Maximum number of [`HudCommand`]s in one retained layer.
pub const MAX_LAYER_COMMANDS: usize = 4096;
/// Maximum number of [`FloatText`] entries in one spawn-float batch.
pub const MAX_FLOATS: usize = 256;
/// Maximum UTF-8 byte length of any display text (text, labels, values, names, tab titles).
pub const MAX_TEXT_BYTES: usize = 256;
/// Maximum UTF-8 byte length of any identifier (layer, panel, node ids and sprite sheet names).
pub const MAX_ID_BYTES: usize = 128;
/// Maximum number of slots in one [`HudCommand::IconStrip`].
pub const MAX_ICON_SLOTS: usize = 256;
/// Maximum number of units in one `query_units` response.
pub const MAX_QUERY_UNITS: usize = 1024;
/// Maximum number of active state ids in a [`HudHeroSnapshot`].
pub const MAX_ACTIVE_STATES: usize = 256;
/// Maximum number of nodes in one panel tree.
pub const MAX_PANEL_NODES: usize = 1024;
/// Maximum nesting depth of a panel tree (root = depth 1).
pub const MAX_PANEL_DEPTH: usize = 8;
/// Maximum number of children of one container node.
pub const MAX_PANEL_CHILDREN: usize = 256;
/// Maximum number of tabs in one [`PanelNode::TabBar`].
pub const MAX_PANEL_TABS: usize = 32;
/// Maximum number of rows in one `set_rows` request.
pub const MAX_PANEL_ROWS: usize = 1024;

pub const SVC_HUD_SET_LAYER: &str = "mod:hud.set_layer";
pub const SVC_HUD_CLEAR_LAYER: &str = "mod:hud.clear_layer";
pub const SVC_HUD_SPAWN_FLOAT: &str = "mod:hud.spawn_float";
pub const SVC_HUD_QUERY_UNITS: &str = "mod:hud.query_units";
pub const SVC_HUD_QUERY_HERO: &str = "mod:hud.query_hero";
pub const SVC_UI_PANEL_OPEN: &str = "mod:ui.panel.open";
pub const SVC_UI_PANEL_CLOSE: &str = "mod:ui.panel.close";
pub const SVC_UI_PANEL_SET_TREE: &str = "mod:ui.panel.set_tree";
pub const SVC_UI_PANEL_SET_ROWS: &str = "mod:ui.panel.set_rows";

type R<T> = Result<T, String>;

// ---------------------------------------------------------------------------
// Primitive helpers
// ---------------------------------------------------------------------------

fn put_f32(w: &mut BinWriter, v: f32, what: &str) -> R<()> {
    if !v.is_finite() {
        return Err(format!("{what} must be finite"));
    }
    w.write_f32(v);
    Ok(())
}

fn get_f32(r: &mut BinReader<'_>, what: &str) -> R<f32> {
    let v = r.read_f32()?;
    if !v.is_finite() {
        return Err(format!("{what} must be finite"));
    }
    Ok(v)
}

fn put_str(w: &mut BinWriter, s: &str, cap: usize, what: &str) -> R<()> {
    if s.len() > cap {
        return Err(format!("{what} is {} bytes (max {cap})", s.len()));
    }
    w.write_str(s)
}

fn get_str(r: &mut BinReader<'_>, cap: usize, what: &str) -> R<String> {
    let len = usize::from(r.read_u16()?);
    if len > cap {
        return Err(format!("{what} is {len} bytes (max {cap})"));
    }
    let bytes = r.read_raw(len)?.to_vec();
    String::from_utf8(bytes).map_err(|e| format!("{what} is not valid UTF-8: {e}"))
}

fn put_text(w: &mut BinWriter, s: &str, what: &str) -> R<()> {
    put_str(w, s, MAX_TEXT_BYTES, what)
}

fn get_text(r: &mut BinReader<'_>, what: &str) -> R<String> {
    get_str(r, MAX_TEXT_BYTES, what)
}

fn put_id(w: &mut BinWriter, s: &str, what: &str) -> R<()> {
    put_str(w, s, MAX_ID_BYTES, what)
}

fn get_id(r: &mut BinReader<'_>, what: &str) -> R<String> {
    get_str(r, MAX_ID_BYTES, what)
}

fn put_count(w: &mut BinWriter, n: usize, cap: usize, what: &str) -> R<()> {
    if n > cap {
        return Err(format!("{what} count {n} exceeds max {cap}"));
    }
    w.write_u16(n as u16);
    Ok(())
}

fn get_count(r: &mut BinReader<'_>, cap: usize, what: &str) -> R<usize> {
    let n = usize::from(r.read_u16()?);
    if n > cap {
        return Err(format!("{what} count {n} exceeds max {cap}"));
    }
    Ok(n)
}

fn put_opt<T>(
    w: &mut BinWriter,
    v: &Option<T>,
    put: impl FnOnce(&mut BinWriter, &T) -> R<()>,
) -> R<()> {
    match v {
        Some(inner) => {
            w.write_bool(true);
            put(w, inner)
        }
        None => {
            w.write_bool(false);
            Ok(())
        }
    }
}

fn get_opt<T>(
    r: &mut BinReader<'_>,
    get: impl FnOnce(&mut BinReader<'_>) -> R<T>,
) -> R<Option<T>> {
    if r.read_bool()? { get(r).map(Some) } else { Ok(None) }
}

fn bad_tag(what: &str, tag: u8) -> String {
    format!("invalid {what} discriminant {tag}")
}

fn read_header(r: &mut BinReader<'_>) -> R<()> {
    let ver = r.read_u8()?;
    if ver != UI_ABI_VERSION {
        return Err(format!(
            "unsupported UI ABI version {ver} (expected {UI_ABI_VERSION})"
        ));
    }
    Ok(())
}

/// A version-prefixed UI ABI message with a canonical binary encoding.
pub trait UiAbiCodec: Sized {
    fn write_body(&self, w: &mut BinWriter) -> Result<(), String>;
    fn read_body(r: &mut BinReader<'_>) -> Result<Self, String>;

    /// Encodes `[UI_ABI_VERSION]` + body, enforcing every hard cap.
    fn encode(&self) -> Result<Vec<u8>, String> {
        let mut w = BinWriter::new();
        w.write_u8(UI_ABI_VERSION);
        self.write_body(&mut w)?;
        Ok(w.into_bytes())
    }

    /// Decodes a message, rejecting wrong versions, truncation, bad tags, cap overruns and
    /// trailing bytes.
    fn decode(data: &[u8]) -> Result<Self, String> {
        let mut r = BinReader::new(data);
        read_header(&mut r)?;
        let v = Self::read_body(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}

// ---------------------------------------------------------------------------
// Anchors
// ---------------------------------------------------------------------------

/// Layout anchor: nine screen points followed by six named UI rectangles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Anchor {
    TopLeft,
    TopCenter,
    TopRight,
    MiddleLeft,
    Center,
    MiddleRight,
    BottomLeft,
    BottomCenter,
    BottomRight,
    AutomapInfo,
    Inventory,
    Stash,
    Vendor,
    Character,
    Belt,
}

impl Anchor {
    pub const ALL: [Anchor; 15] = [
        Anchor::TopLeft,
        Anchor::TopCenter,
        Anchor::TopRight,
        Anchor::MiddleLeft,
        Anchor::Center,
        Anchor::MiddleRight,
        Anchor::BottomLeft,
        Anchor::BottomCenter,
        Anchor::BottomRight,
        Anchor::AutomapInfo,
        Anchor::Inventory,
        Anchor::Stash,
        Anchor::Vendor,
        Anchor::Character,
        Anchor::Belt,
    ];

    pub fn to_tag(self) -> u8 {
        self as u8
    }

    pub fn from_tag(tag: u8) -> R<Self> {
        Self::ALL
            .get(usize::from(tag))
            .copied()
            .ok_or_else(|| bad_tag("anchor", tag))
    }
}

/// An [`Anchor`] plus a pixel offset from it.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct AnchoredPos {
    pub anchor: Anchor,
    pub dx: f32,
    pub dy: f32,
}

impl AnchoredPos {
    pub fn new(anchor: Anchor, dx: f32, dy: f32) -> Self {
        Self { anchor, dx, dy }
    }

    fn write(&self, w: &mut BinWriter) -> R<()> {
        w.write_u8(self.anchor.to_tag());
        put_f32(w, self.dx, "anchor dx")?;
        put_f32(w, self.dy, "anchor dy")
    }

    fn read(r: &mut BinReader<'_>) -> R<Self> {
        let anchor = Anchor::from_tag(r.read_u8()?)?;
        let dx = get_f32(r, "anchor dx")?;
        let dy = get_f32(r, "anchor dy")?;
        Ok(Self { anchor, dx, dy })
    }
}

// ---------------------------------------------------------------------------
// HUD layer commands
// ---------------------------------------------------------------------------

/// Horizontal text alignment relative to the anchored position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextAlign {
    Left,
    Center,
    Right,
}

impl TextAlign {
    fn from_tag(tag: u8) -> R<Self> {
        match tag {
            0 => Ok(Self::Left),
            1 => Ok(Self::Center),
            2 => Ok(Self::Right),
            other => Err(bad_tag("text align", other)),
        }
    }
}

/// Slot fill order of an [`HudCommand::IconStrip`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StripFill {
    RowMajor,
    ColMajor,
}

impl StripFill {
    fn from_tag(tag: u8) -> R<Self> {
        match tag {
            0 => Ok(Self::RowMajor),
            1 => Ok(Self::ColMajor),
            other => Err(bad_tag("strip fill", other)),
        }
    }
}

/// One slot of an icon strip (for example a buff icon with an expiry).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IconSlot {
    pub sprite: String,
    pub label: String,
    pub expires_at_ms: Option<u64>,
    pub value: Option<String>,
}

impl IconSlot {
    fn write(&self, w: &mut BinWriter) -> R<()> {
        put_id(w, &self.sprite, "icon slot sprite")?;
        put_text(w, &self.label, "icon slot label")?;
        put_opt(w, &self.expires_at_ms, |w, v| {
            w.write_u64(*v);
            Ok(())
        })?;
        put_opt(w, &self.value, |w, v| put_text(w, v, "icon slot value"))
    }

    fn read(r: &mut BinReader<'_>) -> R<Self> {
        Ok(Self {
            sprite: get_id(r, "icon slot sprite")?,
            label: get_text(r, "icon slot label")?,
            expires_at_ms: get_opt(r, |r| r.read_u64())?,
            value: get_opt(r, |r| get_text(r, "icon slot value"))?,
        })
    }
}

/// When a unit health bar is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitBarMode {
    Damaged,
    Hovered,
    Always,
}

impl UnitBarMode {
    fn from_tag(tag: u8) -> R<Self> {
        match tag {
            0 => Ok(Self::Damaged),
            1 => Ok(Self::Hovered),
            2 => Ok(Self::Always),
            other => Err(bad_tag("unit bar mode", other)),
        }
    }
}

/// Declarative rule drawing health bars over units; `colours` is indexed by rarity.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct UnitBarRule {
    pub mode: UnitBarMode,
    pub rarity_mask: u8,
    pub w: f32,
    pub h: f32,
    pub up: f32,
    pub colours: [u32; 6],
}

impl UnitBarRule {
    fn write(&self, w: &mut BinWriter) -> R<()> {
        w.write_u8(self.mode as u8);
        w.write_u8(self.rarity_mask);
        put_f32(w, self.w, "unit bar w")?;
        put_f32(w, self.h, "unit bar h")?;
        put_f32(w, self.up, "unit bar up")?;
        for c in self.colours {
            w.write_u32(c);
        }
        Ok(())
    }

    fn read(r: &mut BinReader<'_>) -> R<Self> {
        let mode = UnitBarMode::from_tag(r.read_u8()?)?;
        let rarity_mask = r.read_u8()?;
        let w = get_f32(r, "unit bar w")?;
        let h = get_f32(r, "unit bar h")?;
        let up = get_f32(r, "unit bar up")?;
        let mut colours = [0u32; 6];
        for c in &mut colours {
            *c = r.read_u32()?;
        }
        Ok(Self { mode, rarity_mask, w, h, up, colours })
    }
}

/// Where a floating text is anchored.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FloatAnchor {
    Unit { unit_id: u32 },
    World { x: f32, y: f32 },
}

/// Short-lived rising text (damage numbers, pickups).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FloatText {
    pub anchor: FloatAnchor,
    pub text: String,
    pub rgba: u32,
    pub pt: f32,
    pub ttl_ms: u32,
    pub rise: f32,
}

impl FloatText {
    fn write(&self, w: &mut BinWriter) -> R<()> {
        match self.anchor {
            FloatAnchor::Unit { unit_id } => {
                w.write_u8(0);
                w.write_u32(unit_id);
            }
            FloatAnchor::World { x, y } => {
                w.write_u8(1);
                put_f32(w, x, "float world x")?;
                put_f32(w, y, "float world y")?;
            }
        }
        put_text(w, &self.text, "float text")?;
        w.write_u32(self.rgba);
        put_f32(w, self.pt, "float pt")?;
        w.write_u32(self.ttl_ms);
        put_f32(w, self.rise, "float rise")
    }

    fn read(r: &mut BinReader<'_>) -> R<Self> {
        let anchor = match r.read_u8()? {
            0 => FloatAnchor::Unit { unit_id: r.read_u32()? },
            1 => FloatAnchor::World {
                x: get_f32(r, "float world x")?,
                y: get_f32(r, "float world y")?,
            },
            other => return Err(bad_tag("float anchor", other)),
        };
        Ok(Self {
            anchor,
            text: get_text(r, "float text")?,
            rgba: r.read_u32()?,
            pt: get_f32(r, "float pt")?,
            ttl_ms: r.read_u32()?,
            rise: get_f32(r, "float rise")?,
        })
    }
}

/// One retained draw command inside a HUD layer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HudCommand {
    Rect {
        pos: AnchoredPos,
        w: f32,
        h: f32,
        fill: u32,
        border: u32,
        border_width: f32,
    },
    Text {
        pos: AnchoredPos,
        text: String,
        rgba: u32,
        pt: f32,
        align: TextAlign,
    },
    Sprite {
        pos: AnchoredPos,
        sheet: String,
        frame: u32,
        tint: u32,
        w: f32,
        h: f32,
    },
    Bar {
        pos: AnchoredPos,
        w: f32,
        h: f32,
        fraction: f32,
        fg: u32,
        bg: u32,
        border: u32,
    },
    IconStrip {
        pos: AnchoredPos,
        cols: u16,
        rows: u16,
        fill: StripFill,
        slots: Vec<IconSlot>,
    },
    UnitBarRule(UnitBarRule),
    FloatText(FloatText),
}

impl HudCommand {
    fn write(&self, w: &mut BinWriter) -> R<()> {
        match self {
            Self::Rect { pos, w: rw, h, fill, border, border_width } => {
                w.write_u8(1);
                pos.write(w)?;
                put_f32(w, *rw, "rect w")?;
                put_f32(w, *h, "rect h")?;
                w.write_u32(*fill);
                w.write_u32(*border);
                put_f32(w, *border_width, "rect border_width")
            }
            Self::Text { pos, text, rgba, pt, align } => {
                w.write_u8(2);
                pos.write(w)?;
                put_text(w, text, "text")?;
                w.write_u32(*rgba);
                put_f32(w, *pt, "text pt")?;
                w.write_u8(*align as u8);
                Ok(())
            }
            Self::Sprite { pos, sheet, frame, tint, w: sw, h } => {
                w.write_u8(3);
                pos.write(w)?;
                put_id(w, sheet, "sprite sheet")?;
                w.write_u32(*frame);
                w.write_u32(*tint);
                put_f32(w, *sw, "sprite w")?;
                put_f32(w, *h, "sprite h")
            }
            Self::Bar { pos, w: bw, h, fraction, fg, bg, border } => {
                w.write_u8(4);
                pos.write(w)?;
                put_f32(w, *bw, "bar w")?;
                put_f32(w, *h, "bar h")?;
                put_f32(w, *fraction, "bar fraction")?;
                w.write_u32(*fg);
                w.write_u32(*bg);
                w.write_u32(*border);
                Ok(())
            }
            Self::IconStrip { pos, cols, rows, fill, slots } => {
                w.write_u8(5);
                pos.write(w)?;
                w.write_u16(*cols);
                w.write_u16(*rows);
                w.write_u8(*fill as u8);
                put_count(w, slots.len(), MAX_ICON_SLOTS, "icon strip slot")?;
                slots.iter().try_for_each(|s| s.write(w))
            }
            Self::UnitBarRule(rule) => {
                w.write_u8(6);
                rule.write(w)
            }
            Self::FloatText(f) => {
                w.write_u8(7);
                f.write(w)
            }
        }
    }

    fn read(r: &mut BinReader<'_>) -> R<Self> {
        match r.read_u8()? {
            1 => Ok(Self::Rect {
                pos: AnchoredPos::read(r)?,
                w: get_f32(r, "rect w")?,
                h: get_f32(r, "rect h")?,
                fill: r.read_u32()?,
                border: r.read_u32()?,
                border_width: get_f32(r, "rect border_width")?,
            }),
            2 => Ok(Self::Text {
                pos: AnchoredPos::read(r)?,
                text: get_text(r, "text")?,
                rgba: r.read_u32()?,
                pt: get_f32(r, "text pt")?,
                align: TextAlign::from_tag(r.read_u8()?)?,
            }),
            3 => Ok(Self::Sprite {
                pos: AnchoredPos::read(r)?,
                sheet: get_id(r, "sprite sheet")?,
                frame: r.read_u32()?,
                tint: r.read_u32()?,
                w: get_f32(r, "sprite w")?,
                h: get_f32(r, "sprite h")?,
            }),
            4 => Ok(Self::Bar {
                pos: AnchoredPos::read(r)?,
                w: get_f32(r, "bar w")?,
                h: get_f32(r, "bar h")?,
                fraction: get_f32(r, "bar fraction")?,
                fg: r.read_u32()?,
                bg: r.read_u32()?,
                border: r.read_u32()?,
            }),
            5 => {
                let pos = AnchoredPos::read(r)?;
                let cols = r.read_u16()?;
                let rows = r.read_u16()?;
                let fill = StripFill::from_tag(r.read_u8()?)?;
                let n = get_count(r, MAX_ICON_SLOTS, "icon strip slot")?;
                let slots = (0..n).map(|_| IconSlot::read(r)).collect::<R<Vec<_>>>()?;
                Ok(Self::IconStrip { pos, cols, rows, fill, slots })
            }
            6 => Ok(Self::UnitBarRule(UnitBarRule::read(r)?)),
            7 => Ok(Self::FloatText(FloatText::read(r)?)),
            other => Err(bad_tag("hud command", other)),
        }
    }
}

/// `mod:hud.set_layer` request: replaces the retained layer `layer_id` with `commands`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SetLayer {
    pub layer_id: String,
    pub commands: Vec<HudCommand>,
}

impl UiAbiCodec for SetLayer {
    fn write_body(&self, w: &mut BinWriter) -> R<()> {
        put_id(w, &self.layer_id, "layer id")?;
        put_count(w, self.commands.len(), MAX_LAYER_COMMANDS, "layer command")?;
        self.commands.iter().try_for_each(|c| c.write(w))
    }

    fn read_body(r: &mut BinReader<'_>) -> R<Self> {
        let layer_id = get_id(r, "layer id")?;
        let n = get_count(r, MAX_LAYER_COMMANDS, "layer command")?;
        let commands = (0..n).map(|_| HudCommand::read(r)).collect::<R<Vec<_>>>()?;
        Ok(Self { layer_id, commands })
    }
}

/// `mod:hud.clear_layer` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearLayer {
    pub layer_id: String,
}

impl UiAbiCodec for ClearLayer {
    fn write_body(&self, w: &mut BinWriter) -> R<()> {
        put_id(w, &self.layer_id, "layer id")
    }

    fn read_body(r: &mut BinReader<'_>) -> R<Self> {
        Ok(Self { layer_id: get_id(r, "layer id")? })
    }
}

/// `mod:hud.spawn_float` request: a single float is a batch of one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SpawnFloats {
    pub floats: Vec<FloatText>,
}

impl UiAbiCodec for SpawnFloats {
    fn write_body(&self, w: &mut BinWriter) -> R<()> {
        put_count(w, self.floats.len(), MAX_FLOATS, "float")?;
        self.floats.iter().try_for_each(|f| f.write(w))
    }

    fn read_body(r: &mut BinReader<'_>) -> R<Self> {
        let n = get_count(r, MAX_FLOATS, "float")?;
        let floats = (0..n).map(|_| FloatText::read(r)).collect::<R<Vec<_>>>()?;
        Ok(Self { floats })
    }
}

impl SpawnFloats {
    pub fn single(float: FloatText) -> Self {
        Self { floats: vec![float] }
    }
}

// ---------------------------------------------------------------------------
// Query services
// ---------------------------------------------------------------------------

/// `mod:hud.query_units` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryUnitsRequest {
    pub max_units: u16,
    pub include_corpses: bool,
    pub hovered_only: bool,
}

impl UiAbiCodec for QueryUnitsRequest {
    fn write_body(&self, w: &mut BinWriter) -> R<()> {
        if usize::from(self.max_units) > MAX_QUERY_UNITS {
            return Err(format!("max_units {} exceeds max {MAX_QUERY_UNITS}", self.max_units));
        }
        w.write_u16(self.max_units);
        w.write_bool(self.include_corpses);
        w.write_bool(self.hovered_only);
        Ok(())
    }

    fn read_body(r: &mut BinReader<'_>) -> R<Self> {
        let max_units = r.read_u16()?;
        if usize::from(max_units) > MAX_QUERY_UNITS {
            return Err(format!("max_units {max_units} exceeds max {MAX_QUERY_UNITS}"));
        }
        Ok(Self {
            max_units,
            include_corpses: r.read_bool()?,
            hovered_only: r.read_bool()?,
        })
    }
}

/// One unit as seen by the HUD. `flags` uses the `WORLD_UNIT_FLAG_*` bits of [`crate::binary`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HudUnitSnapshot {
    pub unit_id: u32,
    pub unit_type: u8,
    pub class_id: u16,
    pub rarity: u8,
    pub flags: u8,
    pub hp: i32,
    pub max_hp: i32,
    pub world_x: i32,
    pub world_y: i32,
    pub screen_x: f32,
    pub screen_y: f32,
    pub hovered: bool,
    pub name: String,
}

impl HudUnitSnapshot {
    fn write(&self, w: &mut BinWriter) -> R<()> {
        w.write_u32(self.unit_id);
        w.write_u8(self.unit_type);
        w.write_u16(self.class_id);
        w.write_u8(self.rarity);
        w.write_u8(self.flags);
        w.write_i32(self.hp);
        w.write_i32(self.max_hp);
        w.write_i32(self.world_x);
        w.write_i32(self.world_y);
        put_f32(w, self.screen_x, "unit screen_x")?;
        put_f32(w, self.screen_y, "unit screen_y")?;
        w.write_bool(self.hovered);
        put_text(w, &self.name, "unit name")
    }

    fn read(r: &mut BinReader<'_>) -> R<Self> {
        Ok(Self {
            unit_id: r.read_u32()?,
            unit_type: r.read_u8()?,
            class_id: r.read_u16()?,
            rarity: r.read_u8()?,
            flags: r.read_u8()?,
            hp: r.read_i32()?,
            max_hp: r.read_i32()?,
            world_x: r.read_i32()?,
            world_y: r.read_i32()?,
            screen_x: get_f32(r, "unit screen_x")?,
            screen_y: get_f32(r, "unit screen_y")?,
            hovered: r.read_bool()?,
            name: get_text(r, "unit name")?,
        })
    }
}

/// `mod:hud.query_units` response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QueryUnitsResponse {
    pub units: Vec<HudUnitSnapshot>,
}

impl UiAbiCodec for QueryUnitsResponse {
    fn write_body(&self, w: &mut BinWriter) -> R<()> {
        put_count(w, self.units.len(), MAX_QUERY_UNITS, "unit")?;
        self.units.iter().try_for_each(|u| u.write(w))
    }

    fn read_body(r: &mut BinReader<'_>) -> R<Self> {
        let n = get_count(r, MAX_QUERY_UNITS, "unit")?;
        let units = (0..n).map(|_| HudUnitSnapshot::read(r)).collect::<R<Vec<_>>>()?;
        Ok(Self { units })
    }
}

/// `mod:hud.query_hero` request (empty body).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryHeroRequest;

impl UiAbiCodec for QueryHeroRequest {
    fn write_body(&self, _w: &mut BinWriter) -> R<()> {
        Ok(())
    }

    fn read_body(_r: &mut BinReader<'_>) -> R<Self> {
        Ok(Self)
    }
}

/// `mod:hud.query_hero` response: the local player's vitals and position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HudHeroSnapshot {
    pub unit_id: u32,
    pub class_id: u8,
    pub level: u16,
    pub hp: i32,
    pub max_hp: i32,
    pub mp: i32,
    pub max_mp: i32,
    pub stamina: i32,
    pub max_stamina: i32,
    pub world_x: i32,
    pub world_y: i32,
    pub area_id: u32,
    pub flags: u32,
    pub active_states: Vec<u16>,
}

impl UiAbiCodec for HudHeroSnapshot {
    fn write_body(&self, w: &mut BinWriter) -> R<()> {
        w.write_u32(self.unit_id);
        w.write_u8(self.class_id);
        w.write_u16(self.level);
        w.write_i32(self.hp);
        w.write_i32(self.max_hp);
        w.write_i32(self.mp);
        w.write_i32(self.max_mp);
        w.write_i32(self.stamina);
        w.write_i32(self.max_stamina);
        w.write_i32(self.world_x);
        w.write_i32(self.world_y);
        w.write_u32(self.area_id);
        w.write_u32(self.flags);
        put_count(w, self.active_states.len(), MAX_ACTIVE_STATES, "active state")?;
        self.active_states.iter().for_each(|s| w.write_u16(*s));
        Ok(())
    }

    fn read_body(r: &mut BinReader<'_>) -> R<Self> {
        let unit_id = r.read_u32()?;
        let class_id = r.read_u8()?;
        let level = r.read_u16()?;
        let hp = r.read_i32()?;
        let max_hp = r.read_i32()?;
        let mp = r.read_i32()?;
        let max_mp = r.read_i32()?;
        let stamina = r.read_i32()?;
        let max_stamina = r.read_i32()?;
        let world_x = r.read_i32()?;
        let world_y = r.read_i32()?;
        let area_id = r.read_u32()?;
        let flags = r.read_u32()?;
        let n = get_count(r, MAX_ACTIVE_STATES, "active state")?;
        let active_states = (0..n).map(|_| r.read_u16()).collect::<R<Vec<_>>>()?;
        Ok(Self {
            unit_id,
            class_id,
            level,
            hp,
            max_hp,
            mp,
            max_mp,
            stamina,
            max_stamina,
            world_x,
            world_y,
            area_id,
            flags,
            active_states,
        })
    }
}

// ---------------------------------------------------------------------------
// Panels
// ---------------------------------------------------------------------------

/// One node of a declarative panel tree.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PanelNode {
    Window {
        id: String,
        title: String,
        w: f32,
        h: f32,
        children: Vec<PanelNode>,
    },
    TabBar {
        id: String,
        tabs: Vec<String>,
        selected: u16,
    },
    List {
        id: String,
        virtual_count: u32,
        search: bool,
        row_height: f32,
    },
    TextBlock {
        id: String,
        text: String,
        rgba: u32,
    },
    Button {
        id: String,
        label: String,
        enabled: bool,
    },
    Row {
        id: String,
        children: Vec<PanelNode>,
    },
    TextInput {
        id: String,
        value: String,
        placeholder: String,
    },
}

impl PanelNode {
    fn write(&self, w: &mut BinWriter, depth: usize, nodes: &mut usize) -> R<()> {
        if depth > MAX_PANEL_DEPTH {
            return Err(format!("panel tree deeper than {MAX_PANEL_DEPTH}"));
        }
        *nodes += 1;
        if *nodes > MAX_PANEL_NODES {
            return Err(format!("panel tree has more than {MAX_PANEL_NODES} nodes"));
        }
        match self {
            Self::Window { id, title, w: ww, h, children } => {
                w.write_u8(1);
                put_id(w, id, "panel node id")?;
                put_text(w, title, "window title")?;
                put_f32(w, *ww, "window w")?;
                put_f32(w, *h, "window h")?;
                put_count(w, children.len(), MAX_PANEL_CHILDREN, "panel child")?;
                children.iter().try_for_each(|c| c.write(w, depth + 1, nodes))
            }
            Self::TabBar { id, tabs, selected } => {
                w.write_u8(2);
                put_id(w, id, "panel node id")?;
                put_count(w, tabs.len(), MAX_PANEL_TABS, "tab")?;
                tabs.iter().try_for_each(|t| put_text(w, t, "tab title"))?;
                w.write_u16(*selected);
                Ok(())
            }
            Self::List { id, virtual_count, search, row_height } => {
                w.write_u8(3);
                put_id(w, id, "panel node id")?;
                w.write_u32(*virtual_count);
                w.write_bool(*search);
                put_f32(w, *row_height, "list row_height")
            }
            Self::TextBlock { id, text, rgba } => {
                w.write_u8(4);
                put_id(w, id, "panel node id")?;
                put_text(w, text, "text block")?;
                w.write_u32(*rgba);
                Ok(())
            }
            Self::Button { id, label, enabled } => {
                w.write_u8(5);
                put_id(w, id, "panel node id")?;
                put_text(w, label, "button label")?;
                w.write_bool(*enabled);
                Ok(())
            }
            Self::Row { id, children } => {
                w.write_u8(6);
                put_id(w, id, "panel node id")?;
                put_count(w, children.len(), MAX_PANEL_CHILDREN, "panel child")?;
                children.iter().try_for_each(|c| c.write(w, depth + 1, nodes))
            }
            Self::TextInput { id, value, placeholder } => {
                w.write_u8(7);
                put_id(w, id, "panel node id")?;
                put_text(w, value, "text input value")?;
                put_text(w, placeholder, "text input placeholder")
            }
        }
    }

    fn read(r: &mut BinReader<'_>, depth: usize, nodes: &mut usize) -> R<Self> {
        if depth > MAX_PANEL_DEPTH {
            return Err(format!("panel tree deeper than {MAX_PANEL_DEPTH}"));
        }
        *nodes += 1;
        if *nodes > MAX_PANEL_NODES {
            return Err(format!("panel tree has more than {MAX_PANEL_NODES} nodes"));
        }
        let read_children = |r: &mut BinReader<'_>, nodes: &mut usize| -> R<Vec<PanelNode>> {
            let n = get_count(r, MAX_PANEL_CHILDREN, "panel child")?;
            (0..n).map(|_| PanelNode::read(r, depth + 1, nodes)).collect()
        };
        match r.read_u8()? {
            1 => Ok(Self::Window {
                id: get_id(r, "panel node id")?,
                title: get_text(r, "window title")?,
                w: get_f32(r, "window w")?,
                h: get_f32(r, "window h")?,
                children: read_children(r, nodes)?,
            }),
            2 => {
                let id = get_id(r, "panel node id")?;
                let n = get_count(r, MAX_PANEL_TABS, "tab")?;
                let tabs = (0..n).map(|_| get_text(r, "tab title")).collect::<R<Vec<_>>>()?;
                Ok(Self::TabBar { id, tabs, selected: r.read_u16()? })
            }
            3 => Ok(Self::List {
                id: get_id(r, "panel node id")?,
                virtual_count: r.read_u32()?,
                search: r.read_bool()?,
                row_height: get_f32(r, "list row_height")?,
            }),
            4 => Ok(Self::TextBlock {
                id: get_id(r, "panel node id")?,
                text: get_text(r, "text block")?,
                rgba: r.read_u32()?,
            }),
            5 => Ok(Self::Button {
                id: get_id(r, "panel node id")?,
                label: get_text(r, "button label")?,
                enabled: r.read_bool()?,
            }),
            6 => Ok(Self::Row {
                id: get_id(r, "panel node id")?,
                children: read_children(r, nodes)?,
            }),
            7 => Ok(Self::TextInput {
                id: get_id(r, "panel node id")?,
                value: get_text(r, "text input value")?,
                placeholder: get_text(r, "text input placeholder")?,
            }),
            other => Err(bad_tag("panel node", other)),
        }
    }
}

/// One materialised row of a virtual list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelRow {
    pub index: u32,
    pub text: String,
    pub sprite: Option<String>,
    pub rgba: u32,
}

impl PanelRow {
    fn write(&self, w: &mut BinWriter) -> R<()> {
        w.write_u32(self.index);
        put_text(w, &self.text, "row text")?;
        put_opt(w, &self.sprite, |w, s| put_id(w, s, "row sprite"))?;
        w.write_u32(self.rgba);
        Ok(())
    }

    fn read(r: &mut BinReader<'_>) -> R<Self> {
        Ok(Self {
            index: r.read_u32()?,
            text: get_text(r, "row text")?,
            sprite: get_opt(r, |r| get_id(r, "row sprite"))?,
            rgba: r.read_u32()?,
        })
    }
}

/// `mod:ui.panel.open` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPanel {
    pub panel_id: String,
}

impl UiAbiCodec for OpenPanel {
    fn write_body(&self, w: &mut BinWriter) -> R<()> {
        put_id(w, &self.panel_id, "panel id")
    }

    fn read_body(r: &mut BinReader<'_>) -> R<Self> {
        Ok(Self { panel_id: get_id(r, "panel id")? })
    }
}

/// `mod:ui.panel.close` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosePanel {
    pub panel_id: String,
}

impl UiAbiCodec for ClosePanel {
    fn write_body(&self, w: &mut BinWriter) -> R<()> {
        put_id(w, &self.panel_id, "panel id")
    }

    fn read_body(r: &mut BinReader<'_>) -> R<Self> {
        Ok(Self { panel_id: get_id(r, "panel id")? })
    }
}

/// `mod:ui.panel.set_tree` request: replaces the whole tree of `panel_id`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SetPanelTree {
    pub panel_id: String,
    pub root: PanelNode,
}

impl UiAbiCodec for SetPanelTree {
    fn write_body(&self, w: &mut BinWriter) -> R<()> {
        put_id(w, &self.panel_id, "panel id")?;
        self.root.write(w, 1, &mut 0)
    }

    fn read_body(r: &mut BinReader<'_>) -> R<Self> {
        let panel_id = get_id(r, "panel id")?;
        let root = PanelNode::read(r, 1, &mut 0)?;
        Ok(Self { panel_id, root })
    }
}

/// `mod:ui.panel.set_rows` request: materialises rows of the virtual list `list_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetPanelRows {
    pub panel_id: String,
    pub list_id: String,
    pub rows: Vec<PanelRow>,
}

impl UiAbiCodec for SetPanelRows {
    fn write_body(&self, w: &mut BinWriter) -> R<()> {
        put_id(w, &self.panel_id, "panel id")?;
        put_id(w, &self.list_id, "list id")?;
        if self.rows.len() > MAX_PANEL_ROWS {
            return Err(format!("panel row count {} exceeds max {MAX_PANEL_ROWS}", self.rows.len()));
        }
        w.write_u16(self.rows.len() as u16);
        self.rows.iter().try_for_each(|row| row.write(w))
    }

    fn read_body(r: &mut BinReader<'_>) -> R<Self> {
        let panel_id = get_id(r, "panel id")?;
        let list_id = get_id(r, "list id")?;
        let n = get_count(r, MAX_PANEL_ROWS, "panel row")?;
        let rows = (0..n).map(|_| PanelRow::read(r)).collect::<R<Vec<_>>>()?;
        Ok(Self { panel_id, list_id, rows })
    }
}

/// What happened inside a panel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PanelEventKind {
    ButtonClick { node_id: String },
    TabSelect { node_id: String, index: u16 },
    ListScroll { node_id: String, first_visible: u32 },
    ListSelect { node_id: String, index: u32 },
    SearchChange { node_id: String, text: String },
    Close,
    TextChange { node_id: String, text: String },
}

/// A user interaction in panel `panel_id`, delivered through the `ui.panel.event` hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelEvent {
    pub panel_id: String,
    pub kind: PanelEventKind,
}

impl UiAbiCodec for PanelEvent {
    fn write_body(&self, w: &mut BinWriter) -> R<()> {
        put_id(w, &self.panel_id, "panel id")?;
        match &self.kind {
            PanelEventKind::ButtonClick { node_id } => {
                w.write_u8(1);
                put_id(w, node_id, "node id")
            }
            PanelEventKind::TabSelect { node_id, index } => {
                w.write_u8(2);
                put_id(w, node_id, "node id")?;
                w.write_u16(*index);
                Ok(())
            }
            PanelEventKind::ListScroll { node_id, first_visible } => {
                w.write_u8(3);
                put_id(w, node_id, "node id")?;
                w.write_u32(*first_visible);
                Ok(())
            }
            PanelEventKind::ListSelect { node_id, index } => {
                w.write_u8(4);
                put_id(w, node_id, "node id")?;
                w.write_u32(*index);
                Ok(())
            }
            PanelEventKind::SearchChange { node_id, text } => {
                w.write_u8(5);
                put_id(w, node_id, "node id")?;
                put_text(w, text, "search text")
            }
            PanelEventKind::Close => {
                w.write_u8(6);
                Ok(())
            }
            PanelEventKind::TextChange { node_id, text } => {
                w.write_u8(7);
                put_id(w, node_id, "node id")?;
                put_text(w, text, "input text")
            }
        }
    }

    fn read_body(r: &mut BinReader<'_>) -> R<Self> {
        let panel_id = get_id(r, "panel id")?;
        let kind = match r.read_u8()? {
            1 => PanelEventKind::ButtonClick { node_id: get_id(r, "node id")? },
            2 => PanelEventKind::TabSelect {
                node_id: get_id(r, "node id")?,
                index: r.read_u16()?,
            },
            3 => PanelEventKind::ListScroll {
                node_id: get_id(r, "node id")?,
                first_visible: r.read_u32()?,
            },
            4 => PanelEventKind::ListSelect {
                node_id: get_id(r, "node id")?,
                index: r.read_u32()?,
            },
            5 => PanelEventKind::SearchChange {
                node_id: get_id(r, "node id")?,
                text: get_text(r, "search text")?,
            },
            6 => PanelEventKind::Close,
            7 => PanelEventKind::TextChange {
                node_id: get_id(r, "node id")?,
                text: get_text(r, "input text")?,
            },
            other => return Err(bad_tag("panel event", other)),
        };
        Ok(Self { panel_id, kind })
    }
}

// ---------------------------------------------------------------------------
// Golden vectors
// ---------------------------------------------------------------------------

/// Deterministic expected values and exact encoded bytes shared with other-language SDKs.
pub mod golden {
    use super::*;

    pub fn set_layer() -> SetLayer {
        SetLayer {
            layer_id: "hud".to_owned(),
            commands: vec![
                HudCommand::Rect {
                    pos: AnchoredPos::new(Anchor::TopLeft, 4.0, 8.0),
                    w: 100.0,
                    h: 20.0,
                    fill: 0x11223344,
                    border: 0xAABBCCDD,
                    border_width: 1.0,
                },
                HudCommand::Text {
                    pos: AnchoredPos::new(Anchor::Belt, 0.0, -2.5),
                    text: "Hi".to_owned(),
                    rgba: 0xFFFFFFFF,
                    pt: 12.0,
                    align: TextAlign::Center,
                },
                HudCommand::IconStrip {
                    pos: AnchoredPos::new(Anchor::AutomapInfo, 0.0, 0.0),
                    cols: 4,
                    rows: 1,
                    fill: StripFill::ColMajor,
                    slots: vec![IconSlot {
                        sprite: "buff".to_owned(),
                        label: "B".to_owned(),
                        expires_at_ms: Some(5000),
                        value: Some("x2".to_owned()),
                    }],
                },
                HudCommand::UnitBarRule(UnitBarRule {
                    mode: UnitBarMode::Hovered,
                    rarity_mask: 0x3F,
                    w: 40.0,
                    h: 4.0,
                    up: 60.0,
                    colours: [1, 2, 3, 4, 5, 6],
                }),
            ],
        }
    }

    pub const SET_LAYER_BYTES: &[u8] = &[
        0x01, 0x03, 0x00, 0x68, 0x75, 0x64, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x80, 0x40, 0x00, 0x00, 0x00, 0x41, 0x00, 0x00, 0xC8, 0x42, 0x00, 0x00,
        0xA0, 0x41, 0x44, 0x33, 0x22, 0x11, 0xDD, 0xCC, 0xBB, 0xAA, 0x00, 0x00,
        0x80, 0x3F, 0x02, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0xC0,
        0x02, 0x00, 0x48, 0x69, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x40, 0x41,
        0x01, 0x05, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x04, 0x00, 0x62, 0x75, 0x66, 0x66,
        0x01, 0x00, 0x42, 0x01, 0x88, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x02, 0x00, 0x78, 0x32, 0x06, 0x01, 0x3F, 0x00, 0x00, 0x20, 0x42,
        0x00, 0x00, 0x80, 0x40, 0x00, 0x00, 0x70, 0x42, 0x01, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
    ];

    pub fn clear_layer() -> ClearLayer {
        ClearLayer { layer_id: "hud".to_owned() }
    }

    pub const CLEAR_LAYER_BYTES: &[u8] = &[
        0x01, 0x03, 0x00, 0x68, 0x75, 0x64,
    ];

    pub fn spawn_floats() -> SpawnFloats {
        SpawnFloats {
            floats: vec![
                FloatText {
                    anchor: FloatAnchor::Unit { unit_id: 7 },
                    text: "-12".to_owned(),
                    rgba: 0xFF0000FF,
                    pt: 14.0,
                    ttl_ms: 1500,
                    rise: 32.0,
                },
                FloatText {
                    anchor: FloatAnchor::World { x: 1.5, y: -2.0 },
                    text: "+1".to_owned(),
                    rgba: 0x00FF00FF,
                    pt: 10.0,
                    ttl_ms: 800,
                    rise: 0.5,
                },
            ],
        }
    }

    pub const SPAWN_FLOATS_BYTES: &[u8] = &[
        0x01, 0x02, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x03, 0x00, 0x2D, 0x31,
        0x32, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x60, 0x41, 0xDC, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x42, 0x01, 0x00, 0x00, 0xC0, 0x3F, 0x00, 0x00,
        0x00, 0xC0, 0x02, 0x00, 0x2B, 0x31, 0xFF, 0x00, 0xFF, 0x00, 0x00, 0x00,
        0x20, 0x41, 0x20, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3F,
    ];

    pub fn query_units_request() -> QueryUnitsRequest {
        QueryUnitsRequest { max_units: 64, include_corpses: false, hovered_only: true }
    }

    pub const QUERY_UNITS_REQUEST_BYTES: &[u8] = &[
        0x01, 0x40, 0x00, 0x00, 0x01,
    ];

    pub fn query_units_response() -> QueryUnitsResponse {
        QueryUnitsResponse {
            units: vec![HudUnitSnapshot {
                unit_id: 0x0102_0304,
                unit_type: 1,
                class_id: 258,
                rarity: 2,
                flags: 0b101,
                hp: 750,
                max_hp: 1000,
                world_x: -12,
                world_y: 34,
                screen_x: 320.5,
                screen_y: 240.0,
                hovered: true,
                name: "Fallen".to_owned(),
            }],
        }
    }

    pub const QUERY_UNITS_RESPONSE_BYTES: &[u8] = &[
        0x01, 0x01, 0x00, 0x04, 0x03, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x05,
        0xEE, 0x02, 0x00, 0x00, 0xE8, 0x03, 0x00, 0x00, 0xF4, 0xFF, 0xFF, 0xFF,
        0x22, 0x00, 0x00, 0x00, 0x00, 0x40, 0xA0, 0x43, 0x00, 0x00, 0x70, 0x43,
        0x01, 0x06, 0x00, 0x46, 0x61, 0x6C, 0x6C, 0x65, 0x6E,
    ];

    pub fn query_hero_response() -> HudHeroSnapshot {
        HudHeroSnapshot {
            unit_id: 1,
            class_id: 3,
            level: 99,
            hp: 1200,
            max_hp: 1500,
            mp: 300,
            max_mp: 400,
            stamina: 200,
            max_stamina: 256,
            world_x: 5120,
            world_y: -4890,
            area_id: 40,
            flags: 0x8000_0001,
            active_states: vec![9, 0x0102],
        }
    }

    pub const QUERY_HERO_RESPONSE_BYTES: &[u8] = &[
        0x01, 0x01, 0x00, 0x00, 0x00, 0x03, 0x63, 0x00, 0xB0, 0x04, 0x00, 0x00,
        0xDC, 0x05, 0x00, 0x00, 0x2C, 0x01, 0x00, 0x00, 0x90, 0x01, 0x00, 0x00,
        0xC8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00,
        0xE6, 0xEC, 0xFF, 0xFF, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x80,
        0x02, 0x00, 0x09, 0x00, 0x02, 0x01,
    ];

    pub fn set_panel_tree() -> SetPanelTree {
        SetPanelTree {
            panel_id: "p".to_owned(),
            root: PanelNode::Window {
                id: "w".to_owned(),
                title: "T".to_owned(),
                w: 300.0,
                h: 200.0,
                children: vec![
                    PanelNode::TabBar {
                        id: "tabs".to_owned(),
                        tabs: vec!["A".to_owned(), "B".to_owned()],
                        selected: 1,
                    },
                    PanelNode::List {
                        id: "l".to_owned(),
                        virtual_count: 100_000,
                        search: true,
                        row_height: 18.0,
                    },
                    PanelNode::Row {
                        id: "r".to_owned(),
                        children: vec![
                            PanelNode::TextBlock {
                                id: "t".to_owned(),
                                text: "hi".to_owned(),
                                rgba: 0xFFFFFFFF,
                            },
                            PanelNode::Button {
                                id: "b".to_owned(),
                                label: "OK".to_owned(),
                                enabled: true,
                            },
                        ],
                    },
                ],
            },
        }
    }

    pub const SET_PANEL_TREE_BYTES: &[u8] = &[
        0x01, 0x01, 0x00, 0x70, 0x01, 0x01, 0x00, 0x77, 0x01, 0x00, 0x54, 0x00,
        0x00, 0x96, 0x43, 0x00, 0x00, 0x48, 0x43, 0x03, 0x00, 0x02, 0x04, 0x00,
        0x74, 0x61, 0x62, 0x73, 0x02, 0x00, 0x01, 0x00, 0x41, 0x01, 0x00, 0x42,
        0x01, 0x00, 0x03, 0x01, 0x00, 0x6C, 0xA0, 0x86, 0x01, 0x00, 0x01, 0x00,
        0x00, 0x90, 0x41, 0x06, 0x01, 0x00, 0x72, 0x02, 0x00, 0x04, 0x01, 0x00,
        0x74, 0x02, 0x00, 0x68, 0x69, 0xFF, 0xFF, 0xFF, 0xFF, 0x05, 0x01, 0x00,
        0x62, 0x02, 0x00, 0x4F, 0x4B, 0x01,
    ];

    pub fn set_panel_rows() -> SetPanelRows {
        SetPanelRows {
            panel_id: "p".to_owned(),
            list_id: "l".to_owned(),
            rows: vec![
                PanelRow {
                    index: 5,
                    text: "row".to_owned(),
                    sprite: Some("ic".to_owned()),
                    rgba: 0xFFFFFFFF,
                },
                PanelRow { index: 6, text: "x".to_owned(), sprite: None, rgba: 0 },
            ],
        }
    }

    pub const SET_PANEL_ROWS_BYTES: &[u8] = &[
        0x01, 0x01, 0x00, 0x70, 0x01, 0x00, 0x6C, 0x02, 0x00, 0x05, 0x00, 0x00,
        0x00, 0x03, 0x00, 0x72, 0x6F, 0x77, 0x01, 0x02, 0x00, 0x69, 0x63, 0xFF,
        0xFF, 0xFF, 0xFF, 0x06, 0x00, 0x00, 0x00, 0x01, 0x00, 0x78, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];

    pub fn panel_event() -> PanelEvent {
        PanelEvent {
            panel_id: "p".to_owned(),
            kind: PanelEventKind::SearchChange {
                node_id: "l".to_owned(),
                text: "axe".to_owned(),
            },
        }
    }

    pub const PANEL_EVENT_BYTES: &[u8] = &[
        0x01, 0x01, 0x00, 0x70, 0x05, 0x01, 0x00, 0x6C, 0x03, 0x00, 0x61, 0x78,
        0x65,
    ];

    /// Every golden vector as `(name, encoded bytes)`, for dumping into other-language SDK tests.
    pub const ALL: &[(&str, &[u8])] = &[
        ("set_layer", SET_LAYER_BYTES),
        ("clear_layer", CLEAR_LAYER_BYTES),
        ("spawn_floats", SPAWN_FLOATS_BYTES),
        ("query_units_request", QUERY_UNITS_REQUEST_BYTES),
        ("query_units_response", QUERY_UNITS_RESPONSE_BYTES),
        ("query_hero_response", QUERY_HERO_RESPONSE_BYTES),
        ("set_panel_tree", SET_PANEL_TREE_BYTES),
        ("set_panel_rows", SET_PANEL_ROWS_BYTES),
        ("panel_event", PANEL_EVENT_BYTES),
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt<T: UiAbiCodec + PartialEq + std::fmt::Debug>(v: &T) -> Vec<u8> {
        let bytes = v.encode().unwrap();
        assert_eq!(bytes[0], UI_ABI_VERSION);
        assert_eq!(&T::decode(&bytes).unwrap(), v);
        bytes
    }

    fn json_rt<T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(v: &T) {
        let json = serde_json::to_string(v).unwrap();
        assert_eq!(&serde_json::from_str::<T>(&json).unwrap(), v, "{json}");
    }

    fn pos() -> AnchoredPos {
        AnchoredPos::new(Anchor::Center, 1.5, -2.5)
    }

    fn one_of_each_command() -> Vec<HudCommand> {
        vec![
            HudCommand::Rect { pos: pos(), w: 10.0, h: 5.0, fill: 1, border: 2, border_width: 0.5 },
            HudCommand::Text {
                pos: pos(),
                text: "hello".to_owned(),
                rgba: 0xAABBCCDD,
                pt: 16.0,
                align: TextAlign::Right,
            },
            HudCommand::Sprite {
                pos: pos(),
                sheet: "icons".to_owned(),
                frame: 12,
                tint: 0xFFFFFFFF,
                w: 24.0,
                h: 24.0,
            },
            HudCommand::Bar {
                pos: pos(),
                w: 80.0,
                h: 6.0,
                fraction: 0.75,
                fg: 3,
                bg: 4,
                border: 5,
            },
            HudCommand::IconStrip {
                pos: pos(),
                cols: 3,
                rows: 2,
                fill: StripFill::RowMajor,
                slots: vec![
                    IconSlot {
                        sprite: "a".to_owned(),
                        label: "A".to_owned(),
                        expires_at_ms: None,
                        value: None,
                    },
                    IconSlot {
                        sprite: "b".to_owned(),
                        label: "B".to_owned(),
                        expires_at_ms: Some(u64::MAX),
                        value: Some("9".to_owned()),
                    },
                ],
            },
            HudCommand::UnitBarRule(UnitBarRule {
                mode: UnitBarMode::Always,
                rarity_mask: 0b101,
                w: 30.0,
                h: 3.0,
                up: 50.0,
                colours: [10, 20, 30, 40, 50, 60],
            }),
            HudCommand::UnitBarRule(UnitBarRule {
                mode: UnitBarMode::Damaged,
                rarity_mask: 0,
                w: 1.0,
                h: 1.0,
                up: 0.0,
                colours: [0; 6],
            }),
            HudCommand::FloatText(golden::spawn_floats().floats[1].clone()),
        ]
    }

    fn float(text: &str) -> FloatText {
        FloatText {
            anchor: FloatAnchor::Unit { unit_id: 1 },
            text: text.to_owned(),
            rgba: 0,
            pt: 1.0,
            ttl_ms: 1,
            rise: 0.0,
        }
    }

    #[test]
    fn constants_are_locked() {
        assert_eq!(UI_ABI_VERSION, 1);
        assert_eq!(MAX_LAYER_COMMANDS, 4096);
        assert_eq!(MAX_FLOATS, 256);
        assert_eq!(MAX_TEXT_BYTES, 256);
        assert_eq!(SVC_HUD_SET_LAYER, "mod:hud.set_layer");
        assert_eq!(SVC_HUD_CLEAR_LAYER, "mod:hud.clear_layer");
        assert_eq!(SVC_HUD_SPAWN_FLOAT, "mod:hud.spawn_float");
        assert_eq!(SVC_HUD_QUERY_UNITS, "mod:hud.query_units");
        assert_eq!(SVC_HUD_QUERY_HERO, "mod:hud.query_hero");
        assert_eq!(SVC_UI_PANEL_OPEN, "mod:ui.panel.open");
        assert_eq!(SVC_UI_PANEL_CLOSE, "mod:ui.panel.close");
        assert_eq!(SVC_UI_PANEL_SET_TREE, "mod:ui.panel.set_tree");
        assert_eq!(SVC_UI_PANEL_SET_ROWS, "mod:ui.panel.set_rows");
        for id in [
            SVC_HUD_SET_LAYER,
            SVC_HUD_CLEAR_LAYER,
            SVC_HUD_SPAWN_FLOAT,
            SVC_HUD_QUERY_UNITS,
            SVC_HUD_QUERY_HERO,
            SVC_UI_PANEL_OPEN,
            SVC_UI_PANEL_CLOSE,
            SVC_UI_PANEL_SET_TREE,
            SVC_UI_PANEL_SET_ROWS,
        ] {
            assert!(crate::hooks::is_custom_hook_id(id), "{id}");
        }
    }

    #[test]
    fn every_anchor_roundtrips_with_stable_tags() {
        for (i, a) in Anchor::ALL.iter().enumerate() {
            assert_eq!(a.to_tag(), i as u8);
            assert_eq!(Anchor::from_tag(i as u8).unwrap(), *a);
            let layer = SetLayer {
                layer_id: "l".to_owned(),
                commands: vec![HudCommand::Rect {
                    pos: AnchoredPos::new(*a, -1.0, 2.0),
                    w: 1.0,
                    h: 1.0,
                    fill: 0,
                    border: 0,
                    border_width: 0.0,
                }],
            };
            rt(&layer);
            json_rt(&layer);
        }
        assert!(Anchor::from_tag(15).is_err());
    }

    #[test]
    fn every_hud_command_variant_roundtrips_binary_and_json() {
        let layer = SetLayer { layer_id: "all".to_owned(), commands: one_of_each_command() };
        rt(&layer);
        json_rt(&layer);
        for cmd in one_of_each_command() {
            rt(&SetLayer { layer_id: "one".to_owned(), commands: vec![cmd] });
        }
        rt(&SetLayer { layer_id: String::new(), commands: vec![] });
    }

    #[test]
    fn layer_and_float_requests_roundtrip() {
        rt(&ClearLayer { layer_id: "x".to_owned() });
        json_rt(&ClearLayer { layer_id: "x".to_owned() });
        rt(&SpawnFloats::single(float("1")));
        rt(&golden::spawn_floats());
        json_rt(&golden::spawn_floats());
    }

    #[test]
    fn query_codecs_roundtrip() {
        rt(&golden::query_units_request());
        rt(&golden::query_units_response());
        rt(&QueryUnitsResponse { units: vec![] });
        rt(&golden::query_hero_response());
        assert_eq!(QueryHeroRequest.encode().unwrap(), vec![UI_ABI_VERSION]);
        rt(&QueryHeroRequest);
        json_rt(&golden::query_units_response());
        json_rt(&golden::query_hero_response());
    }

    #[test]
    fn panel_codecs_roundtrip() {
        rt(&golden::set_panel_tree());
        json_rt(&golden::set_panel_tree());
        rt(&golden::set_panel_rows());
        json_rt(&golden::set_panel_rows());
        rt(&OpenPanel { panel_id: "p".to_owned() });
        rt(&ClosePanel { panel_id: "p".to_owned() });
        json_rt(&OpenPanel { panel_id: "p".to_owned() });
        for node in [
            PanelNode::TabBar { id: "t".to_owned(), tabs: vec![], selected: 0 },
            PanelNode::List { id: "l".to_owned(), virtual_count: u32::MAX, search: false, row_height: 1.0 },
            PanelNode::TextBlock { id: "x".to_owned(), text: String::new(), rgba: 7 },
            PanelNode::Button { id: "b".to_owned(), label: "b".to_owned(), enabled: false },
            PanelNode::Row { id: "r".to_owned(), children: vec![] },
            PanelNode::TextInput { id: "in".to_owned(), value: "42".to_owned(), placeholder: "num".to_owned() },
            PanelNode::Window { id: "w".to_owned(), title: "w".to_owned(), w: 1.0, h: 2.0, children: vec![] },
        ] {
            let msg = SetPanelTree { panel_id: "p".to_owned(), root: node };
            rt(&msg);
            json_rt(&msg);
        }
    }

    #[test]
    fn every_panel_event_kind_roundtrips() {
        let kinds = [
            PanelEventKind::ButtonClick { node_id: "b".to_owned() },
            PanelEventKind::TabSelect { node_id: "t".to_owned(), index: 2 },
            PanelEventKind::ListScroll { node_id: "l".to_owned(), first_visible: 40 },
            PanelEventKind::ListSelect { node_id: "l".to_owned(), index: 41 },
            PanelEventKind::SearchChange { node_id: "l".to_owned(), text: "q".to_owned() },
            PanelEventKind::Close,
            PanelEventKind::TextChange { node_id: "in".to_owned(), text: "99".to_owned() },
        ];
        for kind in kinds {
            let ev = PanelEvent { panel_id: "p".to_owned(), kind };
            rt(&ev);
            json_rt(&ev);
        }
        rt(&golden::panel_event());
    }

    fn check_golden<T: UiAbiCodec + PartialEq + std::fmt::Debug>(v: &T, bytes: &[u8]) {
        assert_eq!(v.encode().unwrap(), bytes);
        assert_eq!(&T::decode(bytes).unwrap(), v);
    }

    #[test]
    fn golden_vectors_are_byte_exact() {
        check_golden(&golden::set_layer(), golden::SET_LAYER_BYTES);
        check_golden(&golden::clear_layer(), golden::CLEAR_LAYER_BYTES);
        check_golden(&golden::spawn_floats(), golden::SPAWN_FLOATS_BYTES);
        check_golden(&golden::query_units_request(), golden::QUERY_UNITS_REQUEST_BYTES);
        check_golden(&golden::query_units_response(), golden::QUERY_UNITS_RESPONSE_BYTES);
        check_golden(&golden::query_hero_response(), golden::QUERY_HERO_RESPONSE_BYTES);
        check_golden(&golden::set_panel_tree(), golden::SET_PANEL_TREE_BYTES);
        check_golden(&golden::set_panel_rows(), golden::SET_PANEL_ROWS_BYTES);
        check_golden(&golden::panel_event(), golden::PANEL_EVENT_BYTES);
        assert_eq!(golden::ALL.len(), 9);
        assert!(golden::ALL.iter().all(|(_, b)| b[0] == UI_ABI_VERSION));
    }

    #[test]
    fn golden_clear_layer_and_query_request_literals() {
        assert_eq!(golden::CLEAR_LAYER_BYTES, &[0x01, 0x03, 0x00, b'h', b'u', b'd']);
        assert_eq!(golden::QUERY_UNITS_REQUEST_BYTES, &[0x01, 0x40, 0x00, 0x00, 0x01]);
        assert_eq!(golden::PANEL_EVENT_BYTES, &[
            0x01, 0x01, 0x00, b'p', 0x05, 0x01, 0x00, b'l', 0x03, 0x00, b'a', b'x', b'e',
        ]);
    }

    #[test]
    fn text_input_and_text_change_golden_bytes_and_truncation() {
        let tree = SetPanelTree {
            panel_id: "p".to_owned(),
            root: PanelNode::TextInput {
                id: "i".to_owned(),
                value: "42".to_owned(),
                placeholder: "lvl".to_owned(),
            },
        };
        let tree_bytes: &[u8] = &[
            0x01, 0x01, 0x00, b'p', 0x07, 0x01, 0x00, b'i', 0x02, 0x00, b'4', b'2', 0x03, 0x00,
            b'l', b'v', b'l',
        ];
        check_golden(&tree, tree_bytes);
        json_rt(&tree);
        for cut in 0..tree_bytes.len() {
            assert!(SetPanelTree::decode(&tree_bytes[..cut]).is_err(), "cut {cut}");
        }

        let event = PanelEvent {
            panel_id: "p".to_owned(),
            kind: PanelEventKind::TextChange {
                node_id: "i".to_owned(),
                text: "99".to_owned(),
            },
        };
        let event_bytes: &[u8] = &[
            0x01, 0x01, 0x00, b'p', 0x07, 0x01, 0x00, b'i', 0x02, 0x00, b'9', b'9',
        ];
        check_golden(&event, event_bytes);
        json_rt(&event);
        for cut in 0..event_bytes.len() {
            assert!(PanelEvent::decode(&event_bytes[..cut]).is_err(), "cut {cut}");
        }
    }

    #[test]
    fn rejects_wrong_version() {
        let mut bytes = golden::set_layer().encode().unwrap();
        bytes[0] = 2;
        let err = SetLayer::decode(&bytes).unwrap_err();
        assert!(err.contains("unsupported UI ABI version 2"), "{err}");
        assert!(ClearLayer::decode(&[0, 0, 0]).is_err());
        assert!(QueryHeroRequest::decode(&[9]).is_err());
        assert!(SetLayer::decode(&[]).is_err());
    }

    #[test]
    fn rejects_truncated_input_at_every_length() {
        for (name, bytes) in golden::ALL {
            for cut in 0..bytes.len() {
                let t = &bytes[..cut];
                let failed = match *name {
                    "set_layer" => SetLayer::decode(t).is_err(),
                    "clear_layer" => ClearLayer::decode(t).is_err(),
                    "spawn_floats" => SpawnFloats::decode(t).is_err(),
                    "query_units_request" => QueryUnitsRequest::decode(t).is_err(),
                    "query_units_response" => QueryUnitsResponse::decode(t).is_err(),
                    "query_hero_response" => HudHeroSnapshot::decode(t).is_err(),
                    "set_panel_tree" => SetPanelTree::decode(t).is_err(),
                    "set_panel_rows" => SetPanelRows::decode(t).is_err(),
                    "panel_event" => PanelEvent::decode(t).is_err(),
                    other => panic!("unknown vector {other}"),
                };
                assert!(failed, "{name} truncated to {cut} bytes decoded");
            }
        }
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = golden::clear_layer().encode().unwrap();
        bytes.push(0);
        assert!(ClearLayer::decode(&bytes).unwrap_err().contains("trailing"));
        let mut bytes = QueryHeroRequest.encode().unwrap();
        bytes.push(0);
        assert!(QueryHeroRequest::decode(&bytes).is_err());
    }

    #[test]
    fn rejects_invalid_discriminants() {
        let base = SetLayer {
            layer_id: String::new(),
            commands: vec![HudCommand::Rect {
                pos: AnchoredPos::new(Anchor::TopLeft, 0.0, 0.0),
                w: 0.0,
                h: 0.0,
                fill: 0,
                border: 0,
                border_width: 0.0,
            }],
        }
        .encode()
        .unwrap();
        // [ver][id len 2][count 2][cmd tag][anchor tag]
        assert_eq!(base[5], 1);
        let mut bad_cmd = base.clone();
        bad_cmd[5] = 8;
        assert!(SetLayer::decode(&bad_cmd).unwrap_err().contains("hud command"));
        let mut bad_anchor = base.clone();
        bad_anchor[6] = 15;
        assert!(SetLayer::decode(&bad_anchor).unwrap_err().contains("anchor"));

        let text = |align: u8| {
            let mut b = SetLayer {
                layer_id: String::new(),
                commands: vec![HudCommand::Text {
                    pos: pos(),
                    text: String::new(),
                    rgba: 0,
                    pt: 1.0,
                    align: TextAlign::Left,
                }],
            }
            .encode()
            .unwrap();
            let last = b.len() - 1;
            b[last] = align;
            b
        };
        assert!(SetLayer::decode(&text(3)).unwrap_err().contains("text align"));

        let mut ev = golden::panel_event().encode().unwrap();
        ev[4] = 8;
        assert!(PanelEvent::decode(&ev).unwrap_err().contains("panel event"));
        let mut tree = golden::set_panel_tree().encode().unwrap();
        tree[4] = 8;
        assert!(SetPanelTree::decode(&tree).unwrap_err().contains("panel node"));
        tree[4] = 9;
        assert!(SetPanelTree::decode(&tree).unwrap_err().contains("panel node"));
        let mut bool_bad = QueryUnitsRequest { max_units: 1, include_corpses: false, hovered_only: false }
            .encode()
            .unwrap();
        bool_bad[3] = 2;
        assert!(QueryUnitsRequest::decode(&bool_bad).is_err());
    }

    #[test]
    fn rejects_too_many_layer_commands() {
        let cmd = HudCommand::Rect {
            pos: pos(),
            w: 1.0,
            h: 1.0,
            fill: 0,
            border: 0,
            border_width: 0.0,
        };
        let at_cap = SetLayer {
            layer_id: "l".to_owned(),
            commands: vec![cmd.clone(); MAX_LAYER_COMMANDS],
        };
        let bytes = rt(&at_cap);
        let over = SetLayer {
            layer_id: "l".to_owned(),
            commands: vec![cmd; MAX_LAYER_COMMANDS + 1],
        };
        assert!(over.encode().unwrap_err().contains("exceeds max 4096"));
        // Forged count of 4097 with no body must fail on the cap, not on allocation.
        let mut forged = bytes[..4].to_vec();
        forged.extend_from_slice(&4097u16.to_le_bytes());
        assert!(SetLayer::decode(&forged).unwrap_err().contains("exceeds max 4096"));
    }

    #[test]
    fn rejects_too_many_floats() {
        let at_cap = SpawnFloats { floats: vec![float("x"); MAX_FLOATS] };
        rt(&at_cap);
        let over = SpawnFloats { floats: vec![float("x"); MAX_FLOATS + 1] };
        assert!(over.encode().unwrap_err().contains("exceeds max 256"));
        let forged = [UI_ABI_VERSION, 0x01, 0x01];
        assert!(SpawnFloats::decode(&forged).unwrap_err().contains("exceeds max 256"));
    }

    #[test]
    fn rejects_oversized_text_everywhere() {
        let ok = "a".repeat(MAX_TEXT_BYTES);
        let big = "a".repeat(MAX_TEXT_BYTES + 1);
        // Text command.
        let text_cmd = |t: &str| SetLayer {
            layer_id: "l".to_owned(),
            commands: vec![HudCommand::Text {
                pos: pos(),
                text: t.to_owned(),
                rgba: 0,
                pt: 1.0,
                align: TextAlign::Left,
            }],
        };
        rt(&text_cmd(&ok));
        assert!(text_cmd(&big).encode().unwrap_err().contains("max 256"));
        // Decode side: hand-forge an over-long text.
        let mut forged = text_cmd("").encode().unwrap();
        let len_at = forged.len() - 1 - 4 - 4 - 2;
        forged[len_at..len_at + 2].copy_from_slice(&257u16.to_le_bytes());
        forged.splice(len_at + 2..len_at + 2, big.bytes());
        assert!(SetLayer::decode(&forged).unwrap_err().contains("max 256"));
        // FloatText.
        assert!(SpawnFloats::single(float(&big)).encode().is_err());
        rt(&SpawnFloats::single(float(&ok)));
        // IconSlot label and value.
        let strip = |label: &str, value: Option<&str>| SetLayer {
            layer_id: "l".to_owned(),
            commands: vec![HudCommand::IconStrip {
                pos: pos(),
                cols: 1,
                rows: 1,
                fill: StripFill::RowMajor,
                slots: vec![IconSlot {
                    sprite: "s".to_owned(),
                    label: label.to_owned(),
                    expires_at_ms: None,
                    value: value.map(str::to_owned),
                }],
            }],
        };
        rt(&strip(&ok, Some(&ok)));
        assert!(strip(&big, None).encode().is_err());
        assert!(strip("l", Some(&big)).encode().is_err());
        // Unit name, panel text and search text.
        let mut unit = golden::query_units_response();
        unit.units[0].name = big.clone();
        assert!(unit.encode().is_err());
        let tb = PanelNode::TextBlock { id: "t".to_owned(), text: big.clone(), rgba: 0 };
        assert!(SetPanelTree { panel_id: "p".to_owned(), root: tb }.encode().is_err());
        let search = PanelEvent {
            panel_id: "p".to_owned(),
            kind: PanelEventKind::SearchChange { node_id: "n".to_owned(), text: big.clone() },
        };
        assert!(search.encode().is_err());
        let long_id = "i".repeat(MAX_ID_BYTES + 1);
        for ti in [
            PanelNode::TextInput { id: long_id.clone(), value: String::new(), placeholder: String::new() },
            PanelNode::TextInput { id: "n".to_owned(), value: big.clone(), placeholder: String::new() },
            PanelNode::TextInput { id: "n".to_owned(), value: String::new(), placeholder: big.clone() },
        ] {
            assert!(SetPanelTree { panel_id: "p".to_owned(), root: ti }.encode().is_err());
        }
        rt(&SetPanelTree {
            panel_id: "p".to_owned(),
            root: PanelNode::TextInput { id: "n".to_owned(), value: ok.clone(), placeholder: ok.clone() },
        });
        for ev in [
            PanelEventKind::TextChange { node_id: long_id.clone(), text: String::new() },
            PanelEventKind::TextChange { node_id: "n".to_owned(), text: big.clone() },
        ] {
            assert!(PanelEvent { panel_id: "p".to_owned(), kind: ev }.encode().is_err());
        }
        rt(&PanelEvent {
            panel_id: "p".to_owned(),
            kind: PanelEventKind::TextChange { node_id: "n".to_owned(), text: ok.clone() },
        });
        assert!(ClearLayer { layer_id: long_id }.encode().is_err());
    }

    #[test]
    fn rejects_invalid_utf8_and_non_finite_floats() {
        let mut bytes = golden::clear_layer().encode().unwrap();
        bytes[3] = 0xFF;
        assert!(ClearLayer::decode(&bytes).unwrap_err().contains("UTF-8"));
        let mut cmd = one_of_each_command().remove(0);
        if let HudCommand::Rect { w, .. } = &mut cmd {
            *w = f32::NAN;
        }
        assert!(SetLayer { layer_id: "l".to_owned(), commands: vec![cmd] }.encode().is_err());
        let mut hero = golden::query_units_response().encode().unwrap();
        let nan = f32::NAN.to_le_bytes();
        let at = 1 + 2 + 4 + 1 + 2 + 1 + 1 + 4 * 4;
        hero[at..at + 4].copy_from_slice(&nan);
        assert!(QueryUnitsResponse::decode(&hero).unwrap_err().contains("finite"));
    }

    #[test]
    fn rejects_panel_tree_limits() {
        let mut node = PanelNode::Row { id: "r".to_owned(), children: vec![] };
        for _ in 0..MAX_PANEL_DEPTH - 1 {
            node = PanelNode::Row { id: "r".to_owned(), children: vec![node] };
        }
        let ok = SetPanelTree { panel_id: "p".to_owned(), root: node.clone() };
        rt(&ok);
        let deep = SetPanelTree {
            panel_id: "p".to_owned(),
            root: PanelNode::Row { id: "r".to_owned(), children: vec![node] },
        };
        assert!(deep.encode().unwrap_err().contains("deeper"));

        let leaf = PanelNode::Button { id: "b".to_owned(), label: String::new(), enabled: true };
        let wide = |n: usize| SetPanelTree {
            panel_id: "p".to_owned(),
            root: PanelNode::Row { id: "r".to_owned(), children: vec![leaf.clone(); n] },
        };
        rt(&wide(MAX_PANEL_CHILDREN));
        assert!(wide(MAX_PANEL_CHILDREN + 1).encode().is_err());
        let rows = |n: usize| PanelNode::Row {
            id: "r".to_owned(),
            children: vec![
                PanelNode::Row { id: "a".to_owned(), children: vec![leaf.clone(); MAX_PANEL_CHILDREN] };
                n
            ],
        };
        // 1 + n * (1 + 256) nodes: n = 3 stays under 1024, n = 4 goes over.
        rt(&SetPanelTree { panel_id: "p".to_owned(), root: rows(3) });
        let err = SetPanelTree { panel_id: "p".to_owned(), root: rows(4) }.encode().unwrap_err();
        assert!(err.contains("nodes"), "{err}");

        let tabs = PanelNode::TabBar {
            id: "t".to_owned(),
            tabs: vec!["x".to_owned(); MAX_PANEL_TABS + 1],
            selected: 0,
        };
        assert!(SetPanelTree { panel_id: "p".to_owned(), root: tabs }.encode().is_err());

        let row = PanelRow { index: 0, text: String::new(), sprite: None, rgba: 0 };
        let set_rows = |n: usize| SetPanelRows {
            panel_id: "p".to_owned(),
            list_id: "l".to_owned(),
            rows: vec![row.clone(); n],
        };
        rt(&set_rows(MAX_PANEL_ROWS));
        assert!(set_rows(MAX_PANEL_ROWS + 1).encode().is_err());
    }

    #[test]
    fn rejects_other_caps() {
        let slot = IconSlot {
            sprite: "s".to_owned(),
            label: String::new(),
            expires_at_ms: None,
            value: None,
        };
        let strip = |n: usize| SetLayer {
            layer_id: "l".to_owned(),
            commands: vec![HudCommand::IconStrip {
                pos: pos(),
                cols: 1,
                rows: 1,
                fill: StripFill::RowMajor,
                slots: vec![slot.clone(); n],
            }],
        };
        rt(&strip(MAX_ICON_SLOTS));
        assert!(strip(MAX_ICON_SLOTS + 1).encode().is_err());
        let mut hero = golden::query_hero_response();
        hero.active_states = vec![0; MAX_ACTIVE_STATES + 1];
        assert!(hero.encode().is_err());
        let units = QueryUnitsResponse {
            units: vec![golden::query_units_response().units[0].clone(); MAX_QUERY_UNITS + 1],
        };
        assert!(units.encode().is_err());
        let req = QueryUnitsRequest { max_units: 1025, include_corpses: false, hovered_only: false };
        assert!(req.encode().is_err());
    }
}
