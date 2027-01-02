//! Declarative `mod.toml` manifests and composable, conflict-aware data patches.
//!
//! Instead of replacing whole `.txt` or `.json` files, data-driven patches target individual
//! `(table, row_key, column)` cells or JSON pointers/keys. Two mods that edit different columns of
//! the same item row (or insert different rows) merge cleanly; same-cell writes compose
//! deterministically by load order and are logged in [`PatchLog`].

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use d2_tables::DataProfile;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::hooks::{
    AssetParseJson, AssetReadRaw, HookFlow, LocalizationResolve, Phase, PluginId,
    ShaderResolveWgsl, TableParseTsv,
};
use crate::net::OpcodeMask;
pub use crate::plugin::{
    CAP_DEBUG, CAP_HUD, CAP_INPUT, CAP_PANEL, CAP_TELEMETRY, CAP_WORLD_READ,
};
use crate::plugin::{LogLevel, ModContext, ModPlugin, PluginMetadata};
use crate::tsv::TsvTable;
use crate::{ModError, ModResult};

fn default_true() -> bool {
    true
}

fn default_version() -> String {
    "0.1.0".to_owned()
}

fn default_key_column() -> String {
    "code".to_owned()
}

fn default_nth() -> usize {
    1
}

fn capability_bit(name: &str) -> Option<u32> {
    Some(match name {
        "hud" => CAP_HUD,
        "panel" => CAP_PANEL,
        "world_read" => CAP_WORLD_READ,
        "input" => CAP_INPUT,
        "debug" => CAP_DEBUG,
        "telemetry" => CAP_TELEMETRY,
        _ => return None,
    })
}

/// Execution side targeted by a mod package.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModSide {
    /// Loaded on both client and server (default).
    #[default]
    Both,
    /// Client-only mod (ignored by dedicated/embedded `d2-server`).
    Client,
    /// Server-side mod.
    Server,
}

/// Declarative packet opcode subscriptions in `mod.toml` (`[hooks]`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModHooksConfig {
    /// Client-to-server D2GS opcodes this mod wants to intercept (`0x00..=0xFF`).
    #[serde(default)]
    pub c2s_opcodes: Vec<u8>,
    /// Server-to-client D2GS opcodes this mod wants to intercept (`0x00..=0xFF`).
    #[serde(default)]
    pub s2c_opcodes: Vec<u8>,
}

/// Free-form mod settings from the `[config]` table of `mod.toml`, read by the mod's own code.
///
/// Sections nest (`[config.stash]`), and values use the TOML types. An absent table is empty.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ModConfig(BTreeMap<String, toml::Value>);

impl ModConfig {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Looks up a value by dotted path (`"stash.pages"`).
    pub fn get(&self, path: &str) -> Option<&toml::Value> {
        let mut parts = path.split('.');
        let mut value = self.0.get(parts.next()?)?;
        for part in parts {
            value = value.as_table()?.get(part)?;
        }
        Some(value)
    }

    pub fn get_bool(&self, path: &str) -> Option<bool> {
        self.get(path)?.as_bool()
    }

    pub fn get_i64(&self, path: &str) -> Option<i64> {
        self.get(path)?.as_integer()
    }

    pub fn get_str(&self, path: &str) -> Option<&str> {
        self.get(path)?.as_str()
    }
}

/// One `[[credits]]` attribution entry in `mod.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditEntry {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// SPDX license identifier of the credited work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// One `[[keybinds]]` declaration: an action the host binds to a key for this mod.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeybindDecl {
    pub id: String,
    pub label: String,
    /// Default key name; unbound when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// Secondary default key name; unbound when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_default: Option<String>,
}

/// Format of a loot filter file shipped by a mod.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LootFilterFormat {
    Advanced,
    Bh,
}

/// One `[[loot_filters]]` declaration: a filter file relative to the mod directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LootFilterDecl {
    pub format: LootFilterFormat,
    pub path: String,
}

/// One `[[reference_panels]]` declaration: a static reference document shown in a host panel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferencePanelDecl {
    pub id: String,
    pub title: String,
    /// File relative to the mod directory.
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// Declarative mod manifest loaded from `mods/<mod-id>/mod.toml`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModManifest {
    pub id: String,
    pub name: String,
    #[serde(default = "default_version")]
    pub version: String,
    /// Minimum compatible version required during D2R mod handshake (defaults to `version`).
    #[serde(default)]
    pub min_version: Option<String>,
    /// Whether joining clients must have this server mod installed at `>= min_version` (default: `true`).
    #[serde(default = "default_true")]
    pub required: bool,
    /// Explicit client-only flag (e.g. visual/shader/ragdoll mods ignored by `d2-server`).
    #[serde(default)]
    pub client_only: bool,
    /// Optional execution scope (`"both"` [default], `"client"`, `"server"`).
    #[serde(default)]
    pub side: ModSide,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub load_order: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub conflicts: Vec<String>,
    #[serde(
        default,
        with = "optional_profile",
        skip_serializing_if = "Option::is_none"
    )]
    pub data_profile: Option<DataProfile>,
    /// Rules identifier interpreted by the game host.
    #[serde(default)]
    pub game_rules: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asset_overlays: Vec<AssetOverlayRoot>,
    /// Optional relative path to a compiled Core WebAssembly module (`*.wasm`).
    #[serde(default)]
    pub wasm_module: Option<String>,
    /// Client-side Wasm module; replaces `wasm_module` on the client and is never loaded by a server.
    #[serde(default)]
    pub wasm_client_module: Option<String>,
    /// Server-side Wasm module; replaces `wasm_module` on the server and is never loaded by a client.
    #[serde(default)]
    pub wasm_server_module: Option<String>,
    /// Local capabilities such as `"world.command"`. Peers cannot grant them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    /// Optional name of a compiled-in Rust [`ModPlugin`] registered in [`crate::BuiltinPluginRegistry`].
    #[serde(default)]
    pub builtin_plugin: Option<String>,
    /// Declarative table and JSON patches merged via the hook pipeline.
    #[serde(default)]
    pub data_patches: DataPatches,
    /// Optional whole-file raw asset overrides keyed by virtual `data/...` path.
    #[serde(default)]
    pub raw_overrides: Vec<RawAssetOverride>,
    /// Optional custom WGSL shader overrides keyed by shader slot name.
    #[serde(default)]
    pub shader_overrides: Vec<ShaderOverride>,
    /// Optional localization string overrides keyed by localization key.
    #[serde(default)]
    pub localization_overrides: Vec<LocalizationOverride>,
    /// Optional declarative on-demand D2GS packet opcode subscriptions (`[hooks]`).
    #[serde(default)]
    pub hooks: ModHooksConfig,
    /// Free-form mod settings (`[config]`), interpreted by the mod's plugin or the host.
    #[serde(default, skip_serializing_if = "ModConfig::is_empty")]
    pub config: ModConfig,
    /// SPDX license expression of the mod.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credits: Vec<CreditEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keybinds: Vec<KeybindDecl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loot_filters: Vec<LootFilterDecl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reference_panels: Vec<ReferencePanelDecl>,
    /// Requested host capabilities (`"hud"`, `"panel"`, `"world_read"`, `"input"`, `"debug"`, `"telemetry"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

impl ModManifest {
    /// Parses a `mod.toml` string and validates identifiers and overlay paths.
    pub fn parse_toml(input: &str) -> ModResult<Self> {
        let manifest: Self =
            toml::from_str(input).map_err(|e| ModError::Manifest(e.to_string()))?;
        PluginId::new(&manifest.id)?;
        for dep in &manifest.dependencies {
            PluginId::new(dep)?;
        }
        for conflict in &manifest.conflicts {
            PluginId::new(conflict)?;
        }
        if let Some(rules) = &manifest.game_rules {
            PluginId::new(rules).map_err(|_| {
                ModError::Manifest(format!("invalid game_rules identifier {rules:?}"))
            })?;
        }
        for overlay in &manifest.asset_overlays {
            overlay.validated_paths()?;
        }
        for cap in &manifest.capabilities {
            if capability_bit(cap).is_none() {
                return Err(ModError::Manifest(format!("unknown capability {cap:?}")));
            }
        }
        for kb in &manifest.keybinds {
            if kb.default.as_deref().is_some_and(|k| k.trim().is_empty()) {
                return Err(ModError::Manifest(format!(
                    "empty default keybind for {:?}",
                    kb.id
                )));
            }
            if kb
                .secondary_default
                .as_deref()
                .is_some_and(|k| k.trim().is_empty())
            {
                return Err(ModError::Manifest(format!(
                    "empty secondary_default keybind for {:?}",
                    kb.id
                )));
            }
        }
        Ok(manifest)
    }

    /// Reads and parses a `mod.toml` file from disk.
    pub fn load_from_file(path: &Path) -> ModResult<Self> {
        let raw = std::fs::read_to_string(path)?;
        Self::parse_toml(&raw)
    }

    pub fn has_data_layer(&self) -> bool {
        !self.data_patches.tables.is_empty()
            || !self.data_patches.json.is_empty()
            || !self.raw_overrides.is_empty()
            || !self.asset_overlays.is_empty()
            || !self.shader_overrides.is_empty()
            || !self.localization_overrides.is_empty()
    }

    /// Minimum compatible peer version advertised in `ModManifest` (`0xE9`).
    pub fn effective_min_version(&self) -> &str {
        self.min_version.as_deref().unwrap_or(&self.version)
    }

    /// Returns `true` when explicitly marked client-only (`client_only = true` or `side = "client"`).
    pub fn is_client_only(&self) -> bool {
        self.client_only || self.side == ModSide::Client
    }

    /// Returns `true` if this manifest carries any server-relevant content (table patches,
    /// server raw asset overrides, Wasm module, built-in plugin, or `side = "server"`).
    /// Pure visual/UI/shader/localization mods return `false` so `d2-server` skips them cleanly.
    pub fn has_server_content(&self) -> bool {
        if self.is_client_only() {
            return false;
        }
        if self.side == ModSide::Server
            || self.data_profile.is_some()
            || self.game_rules.is_some()
            || !self.asset_overlays.is_empty()
            || !self.data_patches.tables.is_empty()
            || !self.hooks.c2s_opcodes.is_empty()
            || !self.hooks.s2c_opcodes.is_empty()
            || self.wasm_module.is_some()
            || self.wasm_server_module.is_some()
            || self.builtin_plugin.is_some()
        {
            return true;
        }
        self.raw_overrides
            .iter()
            .any(|r| is_server_raw_asset(&r.virtual_path))
    }

    /// Wasm module path for one side: the side-specific module when set, else `wasm_module`.
    pub fn wasm_module_for_side(&self, server: bool) -> Option<&str> {
        let side_specific = if server {
            &self.wasm_server_module
        } else {
            &self.wasm_client_module
        };
        side_specific.as_deref().or(self.wasm_module.as_deref())
    }

    /// Bitmask of the declared `capabilities` (`CAP_*` constants); unknown names are ignored.
    pub fn capabilities_mask(&self) -> u32 {
        self.capabilities
            .iter()
            .filter_map(|c| capability_bit(c))
            .fold(0, |mask, bit| mask | bit)
    }

    pub fn to_metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: PluginId::from(self.id.as_str()),
            name: self.name.clone(),
            version: self.version.clone(),
            min_version: self.effective_min_version().to_owned(),
            required: self.required,
            description: self.description.clone(),
            load_order: self.load_order,
            dependencies: self
                .dependencies
                .iter()
                .map(|s| PluginId::from(s.as_str()))
                .collect(),
            conflicts: self
                .conflicts
                .iter()
                .map(|s| PluginId::from(s.as_str()))
                .collect(),
            c2s_opcodes: OpcodeMask::from_opcodes(&self.hooks.c2s_opcodes),
            s2c_opcodes: OpcodeMask::from_opcodes(&self.hooks.s2c_opcodes),
            capabilities: self.capabilities_mask(),
        }
    }
}

fn is_server_raw_asset(virtual_path: &str) -> bool {
    let lower = virtual_path.replace('\\', "/").to_ascii_lowercase();
    lower.contains("data/global/excel/")
        || lower.ends_with(".txt")
        || lower.ends_with(".bin")
        || lower.ends_with(".ds1")
        || lower.ends_with(".dt1")
}

/// Container for declarative table and JSON patches inside `mod.toml`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DataPatches {
    #[serde(default)]
    pub tables: Vec<TablePatch>,
    #[serde(default)]
    pub json: Vec<JsonPatch>,
}

/// Operation applied to a keyed TSV table cell or row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TablePatchOp {
    Set,
    Add,
    Mul,
    Append,
    RemoveRow,
    InsertRow,
}

/// Keyed patch targeting a single D2 Excel `.txt` table row/cell.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TablePatch {
    /// Table name (`"weapons"`, `"armor"`, `"misc"`, `"skills"`, etc.) or virtual path.
    pub table: String,
    /// Key column name used to locate the target row (default: `"code"`).
    #[serde(default = "default_key_column")]
    pub key_column: String,
    /// Row key value matched in `key_column` (unused for `insert_row`).
    #[serde(default)]
    pub row_key: String,
    /// 1-based occurrence index when multiple rows share the same key (default: `1`).
    #[serde(default = "default_nth")]
    pub nth: usize,
    /// Target column header name (required for `set`, `add`, `mul`, `append`).
    #[serde(default)]
    pub column: Option<String>,
    pub op: TablePatchOp,
    /// String value for `set` / `append` (also accepted as a numeric string for `add` / `mul`).
    #[serde(default)]
    pub value: Option<String>,
    /// Numeric delta/factor for `add` / `mul`.
    #[serde(default)]
    pub number: Option<f64>,
    /// Column->value map for `insert_row`.
    #[serde(default)]
    pub cells: BTreeMap<String, String>,
    /// Optional hook phase override (default: `Phase::Before`).
    #[serde(default)]
    pub phase: Option<Phase>,
    /// Optional hook priority override (default: manifest `load_order`).
    #[serde(default)]
    pub priority: Option<i32>,
}

/// Operation applied to a JSON configuration or string file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonPatchOp {
    Set,
    Merge,
    Remove,
    Append,
}

/// Keyed JSON patch supporting both RFC 6901 JSON pointers and D2R string-array key matches.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JsonPatch {
    /// Virtual asset path (normalized lowercase, e.g. `"data/local/lng/strings/item-names.json"`).
    pub path: String,
    /// RFC 6901 JSON Pointer (e.g. `"/hud/scale"` or `"/0/enUS"`).
    #[serde(default)]
    pub pointer: Option<String>,
    /// Key value to match inside a D2R JSON array of objects (e.g. `Key = "hax"`).
    #[serde(default)]
    pub match_key: Option<String>,
    /// Field name compared against `match_key` (default: `"Key"`).
    #[serde(default)]
    pub match_field: Option<String>,
    /// Field name to modify on the matched array object (e.g. `"enUS"`).
    #[serde(default)]
    pub field: Option<String>,
    pub op: JsonPatchOp,
    #[serde(default)]
    pub value: Option<Value>,
    #[serde(default)]
    pub phase: Option<Phase>,
    #[serde(default)]
    pub priority: Option<i32>,
}

mod optional_profile {
    use super::DataProfile;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        profile: &Option<DataProfile>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        profile.as_ref().map(DataProfile::as_str).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<DataProfile>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| s.parse())
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

/// Loose files under `dir` map to the same relative paths under `virtual_prefix`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetOverlayRoot {
    pub dir: String,
    #[serde(default)]
    pub virtual_prefix: String,
    #[serde(default)]
    pub priority: i32,
}

impl AssetOverlayRoot {
    fn validated_paths(&self) -> ModResult<(PathBuf, String)> {
        let dir = validate_relative_mod_dir(&self.dir)?;
        let prefix = if self.virtual_prefix.is_empty() {
            String::new()
        } else {
            normalize_virtual_asset_path(&self.virtual_prefix)?
        };
        Ok((dir, prefix))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAssetOverlay {
    pub dir: PathBuf,
    pub virtual_prefix: String,
    pub priority: i32,
    pub mod_order: usize,
    pub declaration_order: usize,
}

/// Supply active mods in load order. Apply the result in order, with later writes winning.
pub fn resolve_asset_overlays<'a>(
    mods: impl IntoIterator<Item = (&'a Path, &'a ModManifest)>,
) -> ModResult<Vec<ResolvedAssetOverlay>> {
    let mut roots = Vec::new();
    for (mod_order, (base, manifest)) in mods.into_iter().enumerate() {
        for (declaration_order, root) in manifest.asset_overlays.iter().enumerate() {
            let (dir, virtual_prefix) = root.validated_paths()?;
            roots.push(ResolvedAssetOverlay {
                dir: base.join(dir),
                virtual_prefix,
                priority: root.priority,
                mod_order,
                declaration_order,
            });
        }
    }
    roots.sort_by_key(|r| (r.priority, r.mod_order, r.declaration_order));
    Ok(roots)
}

fn checked_asset_path(raw: &str) -> ModResult<String> {
    let mut path = String::new();
    for part in raw.split(['/', '\\']).filter(|part| !part.is_empty()) {
        if matches!(part, "." | "..") || part.contains(':') || part.contains(char::is_control) {
            return Err(ModError::Manifest(format!("invalid asset path {raw:?}")));
        }
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(part);
    }
    if path.is_empty() {
        return Err(ModError::Manifest("empty asset path".into()));
    }
    Ok(path)
}

/// Canonical VFS key. Leading separators denote the virtual root.
pub fn normalize_virtual_asset_path(raw: &str) -> ModResult<String> {
    let mut path = checked_asset_path(raw)?;
    path.make_ascii_lowercase();
    Ok(path)
}

/// Lexical validation only. Filesystem walkers must also guard against symlink escapes.
pub fn validate_relative_mod_dir(raw: &str) -> ModResult<PathBuf> {
    if raw.starts_with(['/', '\\']) {
        return Err(ModError::Manifest(format!(
            "absolute mod directory {raw:?}"
        )));
    }
    checked_asset_path(raw).map(PathBuf::from)
}

/// Raw byte override for an asset virtual path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawAssetOverride {
    pub virtual_path: String,
    pub file_path: String,
    #[serde(default)]
    pub priority: Option<i32>,
}

/// Custom WGSL shader override for a named engine/client shader slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShaderOverride {
    pub slot: String,
    #[serde(default)]
    pub wgsl_path: Option<String>,
    #[serde(default)]
    pub wgsl: Option<String>,
    #[serde(default)]
    pub priority: Option<i32>,
}

/// Declarative localization override registered onto `localization.resolve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalizationOverride {
    pub key: String,
    /// Optional locale filter (e.g. `"enUS"`); when omitted, applies to all locales.
    #[serde(default)]
    pub locale: Option<String>,
    pub text: String,
    #[serde(default)]
    pub priority: Option<i32>,
}

/// Classification of two mods writing the same `(table, row, column)` cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchConflictKind {
    /// Later mod replaced the cell value (`Set` over an earlier mod's write).
    Override,
    /// Later mod composed on top of an earlier mod's write (`Add`, `Mul`, or `Append`).
    Composed,
}

/// Deterministic provenance record emitted whenever two distinct mods write the same cell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchConflict {
    pub target: String,
    pub previous_mod: PluginId,
    pub current_mod: PluginId,
    pub kind: PatchConflictKind,
    pub previous_value: String,
    pub new_value: String,
}

/// Shared conflict & provenance log across all active [`DataPatchPlugin`] instances.
#[derive(Clone, Debug, Default)]
pub struct PatchLog {
    inner: Arc<Mutex<PatchLogInner>>,
}

#[derive(Debug, Default)]
struct PatchLogInner {
    owners: HashMap<String, (PluginId, String)>,
    conflicts: Vec<PatchConflict>,
}

impl PatchLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_write(
        &self,
        target_key: String,
        mod_id: &PluginId,
        new_value: &str,
        composing: bool,
    ) -> Option<PatchConflict> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let conflict = if let Some((prev_mod, prev_val)) = guard.owners.get(&target_key) {
            if prev_mod != mod_id {
                let c = PatchConflict {
                    target: target_key.clone(),
                    previous_mod: prev_mod.clone(),
                    current_mod: mod_id.clone(),
                    kind: if composing {
                        PatchConflictKind::Composed
                    } else {
                        PatchConflictKind::Override
                    },
                    previous_value: prev_val.clone(),
                    new_value: new_value.to_owned(),
                };
                guard.conflicts.push(c.clone());
                Some(c)
            } else {
                None
            }
        } else {
            None
        };
        guard
            .owners
            .insert(target_key, (mod_id.clone(), new_value.to_owned()));
        conflict
    }

    pub fn conflicts(&self) -> Vec<PatchConflict> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .conflicts
            .clone()
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.owners.clear();
        guard.conflicts.clear();
    }
}

/// Built-in [`ModPlugin`] that executes declarative `mod.toml` patches by registering onto the
/// standard `table.parse_tsv`, `asset.parse_json`, `asset.read_raw`, and `shader.resolve_wgsl`
/// hooks.
pub struct DataPatchPlugin {
    manifest: ModManifest,
    mod_dir: Option<PathBuf>,
    patch_log: PatchLog,
}

impl DataPatchPlugin {
    pub fn new(manifest: ModManifest, mod_dir: Option<PathBuf>, patch_log: PatchLog) -> Self {
        Self {
            manifest,
            mod_dir,
            patch_log,
        }
    }
}

impl ModPlugin for DataPatchPlugin {
    fn metadata(&self) -> PluginMetadata {
        self.manifest.to_metadata()
    }

    fn on_enable(&mut self, ctx: &mut ModContext) -> ModResult<()> {
        let default_prio = self.manifest.load_order;
        let plugin_id = ctx.plugin_id().clone();
        let logger = Arc::clone(ctx.logger());

        // 1. Register TSV table patches grouped by (phase, priority).
        let mut table_groups: BTreeMap<(Phase, i32), Vec<TablePatch>> = BTreeMap::new();
        for patch in &self.manifest.data_patches.tables {
            let phase = patch.phase.unwrap_or(Phase::Before);
            let prio = patch.priority.unwrap_or(default_prio);
            table_groups
                .entry((phase, prio))
                .or_default()
                .push(patch.clone());
        }
        for ((phase, prio), patches) in table_groups {
            let log = self.patch_log.clone();
            let pid = plugin_id.clone();
            let logger = Arc::clone(&logger);
            ctx.register_hook::<TableParseTsv, _>(phase, prio, move |payload| {
                let target_table = payload.table_name.to_ascii_lowercase();
                for patch in &patches {
                    if TsvTable::table_name_from_path(&patch.table) != target_table {
                        continue;
                    }
                    apply_table_patch(&mut payload.table, &target_table, patch, &pid, &log, &*logger);
                }
                HookFlow::Continue
            });
        }

        // 2. Register JSON patches grouped by (phase, priority).
        let mut json_groups: BTreeMap<(Phase, i32), Vec<JsonPatch>> = BTreeMap::new();
        for patch in &self.manifest.data_patches.json {
            let phase = patch.phase.unwrap_or(Phase::Before);
            let prio = patch.priority.unwrap_or(default_prio);
            json_groups
                .entry((phase, prio))
                .or_default()
                .push(patch.clone());
        }
        for ((phase, prio), patches) in json_groups {
            let log = self.patch_log.clone();
            let pid = plugin_id.clone();
            let logger = Arc::clone(&logger);
            ctx.register_hook::<AssetParseJson, _>(phase, prio, move |payload| {
                let norm = normalize_virtual_path(&payload.path);
                for patch in &patches {
                    let patch_norm = normalize_virtual_path(&patch.path);
                    if norm != patch_norm && !norm.ends_with(&patch_norm) {
                        continue;
                    }
                    apply_json_patch(&mut payload.value, &norm, patch, &pid, &log, &*logger);
                }
                HookFlow::Continue
            });
        }

        // 3. Register raw asset overrides.
        for ov in &self.manifest.raw_overrides {
            let target_path = normalize_virtual_path(&ov.virtual_path);
            let file_path = resolve_mod_file(self.mod_dir.as_deref(), &ov.file_path)?;
            let prio = ov.priority.unwrap_or(default_prio);
            let logger = Arc::clone(&logger);
            let pid = plugin_id.clone();
            ctx.register_hook::<AssetReadRaw, _>(Phase::Replace, prio, move |payload| {
                if normalize_virtual_path(&payload.path) == target_path {
                    match std::fs::read(&file_path) {
                        Ok(bytes) => payload.bytes = bytes,
                        Err(err) => logger.log(
                            pid.as_str(),
                            LogLevel::Error,
                            &format!("failed to read raw override '{}': {err}", file_path.display()),
                        ),
                    }
                }
                HookFlow::Continue
            });
        }

        // 4. Register WGSL shader overrides.
        for ov in &self.manifest.shader_overrides {
            let slot = ov.slot.clone();
            let wgsl_source = if let Some(inline) = &ov.wgsl {
                inline.clone()
            } else if let Some(rel) = &ov.wgsl_path {
                let full = resolve_mod_file(self.mod_dir.as_deref(), rel)?;
                std::fs::read_to_string(&full).map_err(|e| {
                    ModError::Asset(format!("failed to read shader override '{}': {e}", full.display()))
                })?
            } else {
                return Err(ModError::Manifest(format!(
                    "shader override for slot '{}' requires either 'wgsl' or 'wgsl_path'",
                    ov.slot
                )));
            };
            let prio = ov.priority.unwrap_or(default_prio);
            ctx.register_hook::<ShaderResolveWgsl, _>(Phase::Replace, prio, move |payload| {
                if payload.slot == slot {
                    payload.wgsl = wgsl_source.clone();
                }
                HookFlow::Continue
            });
        }

        // 5. Register localization overrides grouped by priority.
        let mut loc_groups: BTreeMap<i32, Vec<LocalizationOverride>> = BTreeMap::new();
        for ov in &self.manifest.localization_overrides {
            let prio = ov.priority.unwrap_or(default_prio);
            loc_groups.entry(prio).or_default().push(ov.clone());
        }
        for (prio, overrides) in loc_groups {
            ctx.register_hook::<LocalizationResolve, _>(Phase::Replace, prio, move |payload| {
                for ov in &overrides {
                    if payload.key != ov.key {
                        continue;
                    }
                    if let Some(target_locale) = &ov.locale {
                        if !payload.locale.eq_ignore_ascii_case(target_locale) {
                            continue;
                        }
                    }
                    payload.text = Some(ov.text.clone());
                }
                HookFlow::Continue
            });
        }

        Ok(())
    }
}

fn resolve_mod_file(mod_dir: Option<&Path>, rel: &str) -> ModResult<PathBuf> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ModError::Manifest(format!(
            "mod file path '{rel}' must be relative and stay inside the mod directory"
        )));
    }
    match mod_dir {
        Some(dir) => Ok(dir.join(rel_path)),
        None => Ok(rel_path.to_path_buf()),
    }
}

pub(crate) fn normalize_virtual_path(path: &str) -> String {
    let s = path.replace('\\', "/").to_ascii_lowercase();
    s.strip_prefix("data:")
        .unwrap_or(&s)
        .trim_start_matches('/')
        .to_owned()
}

fn parse_numeric_operand(patch: &TablePatch) -> Option<f64> {
    patch
        .number
        .or_else(|| patch.value.as_deref().and_then(|s| s.trim().parse::<f64>().ok()))
}

fn format_table_number(val: f64, prefer_int: bool) -> String {
    if prefer_int || (val.fract().abs() < 1e-9 && val.abs() < 1e15) {
        format!("{}", val.round() as i64)
    } else {
        let s = format!("{val:.6}");
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

fn apply_table_patch(
    table: &mut TsvTable,
    table_name: &str,
    patch: &TablePatch,
    plugin_id: &PluginId,
    patch_log: &PatchLog,
    logger: &dyn crate::plugin::ModLogger,
) {
    match patch.op {
        TablePatchOp::InsertRow => {
            table.insert_row(&patch.cells);
            let target = format!(
                "{table_name}[insert:{}]",
                patch
                    .cells
                    .get(&patch.key_column)
                    .map(String::as_str)
                    .unwrap_or("*")
            );
            patch_log.record_write(target, plugin_id, "inserted", false);
        }
        TablePatchOp::RemoveRow => {
            if let Some(row_idx) =
                table.find_row_index_nth(&patch.key_column, &patch.row_key, patch.nth)
            {
                table.remove_row(row_idx);
                let target = format!("{table_name}[{}={}]", patch.key_column, patch.row_key);
                if let Some(conflict) = patch_log.record_write(target, plugin_id, "removed", false) {
                    log_conflict(logger, &conflict);
                }
            }
        }
        TablePatchOp::Set | TablePatchOp::Add | TablePatchOp::Mul | TablePatchOp::Append => {
            let Some(col) = patch.column.as_deref() else {
                logger.log(
                    plugin_id.as_str(),
                    LogLevel::Warn,
                    &format!("table patch on '{table_name}' missing 'column'"),
                );
                return;
            };
            let Some(row_idx) =
                table.find_row_index_nth(&patch.key_column, &patch.row_key, patch.nth)
            else {
                return;
            };
            let Some(current) = table.get_cell(row_idx, col).map(str::to_owned) else {
                return;
            };

            let (new_val, composing) = match patch.op {
                TablePatchOp::Set => (patch.value.clone().unwrap_or_default(), false),
                TablePatchOp::Append => {
                    let suffix = patch.value.as_deref().unwrap_or("");
                    (format!("{current}{suffix}"), true)
                }
                TablePatchOp::Add => {
                    let Some(delta) = parse_numeric_operand(patch) else {
                        return;
                    };
                    let base: f64 = current.trim().parse().unwrap_or(0.0);
                    let prefer_int = !current.contains('.') && delta.fract().abs() < 1e-9;
                    (format_table_number(base + delta, prefer_int), true)
                }
                TablePatchOp::Mul => {
                    let Some(factor) = parse_numeric_operand(patch) else {
                        return;
                    };
                    let base: f64 = current.trim().parse().unwrap_or(0.0);
                    let prefer_int = !current.contains('.');
                    (format_table_number(base * factor, prefer_int), true)
                }
                TablePatchOp::RemoveRow | TablePatchOp::InsertRow => unreachable!(),
            };

            if table.set_cell(row_idx, col, new_val.clone()) {
                let target = format!(
                    "{table_name}[{}={}].{}",
                    patch.key_column.to_ascii_lowercase(),
                    patch.row_key.to_ascii_lowercase(),
                    col.to_ascii_lowercase()
                );
                if let Some(conflict) =
                    patch_log.record_write(target, plugin_id, &new_val, composing)
                {
                    log_conflict(logger, &conflict);
                }
            }
        }
    }
}

fn apply_json_patch(
    root: &mut Value,
    norm_path: &str,
    patch: &JsonPatch,
    plugin_id: &PluginId,
    patch_log: &PatchLog,
    logger: &dyn crate::plugin::ModLogger,
) {
    // Path 1: D2R string-array keyed entry match (`[{ "Key": "hax", "enUS": "..." }, ...]`).
    if let Some(match_key) = patch.match_key.as_deref() {
        let match_field = patch.match_field.as_deref().unwrap_or("Key");
        let Some(arr) = root.as_array_mut() else {
            return;
        };
        let Some(entry) = arr.iter_mut().find(|item| {
            item.get(match_field)
                .and_then(Value::as_str)
                .is_some_and(|k| k == match_key)
        }) else {
            return;
        };
        let Some(obj) = entry.as_object_mut() else {
            return;
        };
        if let Some(field) = patch.field.as_deref() {
            let target = format!("{norm_path}[{match_field}={match_key}].{field}");
            match patch.op {
                JsonPatchOp::Set => {
                    if let Some(val) = patch.value.clone() {
                        let rendered = val.to_string();
                        obj.insert(field.to_owned(), val);
                        if let Some(c) = patch_log.record_write(target, plugin_id, &rendered, false)
                        {
                            log_conflict(logger, &c);
                        }
                    }
                }
                JsonPatchOp::Remove => {
                    obj.remove(field);
                    if let Some(c) = patch_log.record_write(target, plugin_id, "removed", false) {
                        log_conflict(logger, &c);
                    }
                }
                JsonPatchOp::Append => {
                    if let (Some(Value::String(cur)), Some(Value::String(sfx))) =
                        (obj.get_mut(field), patch.value.as_ref())
                    {
                        cur.push_str(sfx);
                        let rendered = cur.clone();
                        if let Some(c) = patch_log.record_write(target, plugin_id, &rendered, true)
                        {
                            log_conflict(logger, &c);
                        }
                    }
                }
                JsonPatchOp::Merge => {
                    if let (Some(cur), Some(val)) = (obj.get_mut(field), patch.value.as_ref()) {
                        json_deep_merge(cur, val);
                        let rendered = cur.to_string();
                        if let Some(c) = patch_log.record_write(target, plugin_id, &rendered, true)
                        {
                            log_conflict(logger, &c);
                        }
                    }
                }
            }
        }
        return;
    }

    // Path 2: RFC 6901 JSON Pointer.
    let pointer = patch.pointer.as_deref().unwrap_or("");
    let target = format!("{norm_path}#{pointer}");
    match patch.op {
        JsonPatchOp::Set => {
            if let Some(val) = patch.value.clone() {
                let rendered = val.to_string();
                if set_json_pointer(root, pointer, val) {
                    if let Some(c) = patch_log.record_write(target, plugin_id, &rendered, false) {
                        log_conflict(logger, &c);
                    }
                }
            }
        }
        JsonPatchOp::Merge => {
            if let Some(val) = patch.value.as_ref() {
                let slot = if pointer.is_empty() {
                    Some(root)
                } else {
                    root.pointer_mut(pointer)
                };
                if let Some(slot) = slot {
                    json_deep_merge(slot, val);
                    let rendered = slot.to_string();
                    if let Some(c) = patch_log.record_write(target, plugin_id, &rendered, true) {
                        log_conflict(logger, &c);
                    }
                }
            }
        }
        JsonPatchOp::Append => {
            if let Some(val) = patch.value.clone() {
                let slot = if pointer.is_empty() {
                    Some(root)
                } else {
                    root.pointer_mut(pointer)
                };
                if let Some(slot) = slot {
                    match (slot, val) {
                        (Value::Array(arr), v) => {
                            arr.push(v);
                            if let Some(c) =
                                patch_log.record_write(target, plugin_id, "appended", true)
                            {
                                log_conflict(logger, &c);
                            }
                        }
                        (Value::String(s), Value::String(sfx)) => {
                            s.push_str(&sfx);
                            let rendered = s.clone();
                            if let Some(c) =
                                patch_log.record_write(target, plugin_id, &rendered, true)
                            {
                                log_conflict(logger, &c);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        JsonPatchOp::Remove => {
            if remove_json_pointer(root, pointer) {
                if let Some(c) = patch_log.record_write(target, plugin_id, "removed", false) {
                    log_conflict(logger, &c);
                }
            }
        }
    }
}

fn unescape_pointer_token(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

fn split_pointer(pointer: &str) -> Option<Vec<String>> {
    if pointer.is_empty() {
        return Some(Vec::new());
    }
    let rest = pointer.strip_prefix('/')?;
    Some(rest.split('/').map(unescape_pointer_token).collect())
}

fn set_json_pointer(root: &mut Value, pointer: &str, value: Value) -> bool {
    let Some(tokens) = split_pointer(pointer) else {
        return false;
    };
    if tokens.is_empty() {
        *root = value;
        return true;
    }
    let mut cur = root;
    for token in &tokens[..tokens.len() - 1] {
        match cur {
            Value::Object(map) => {
                cur = map
                    .entry(token.clone())
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
            }
            Value::Array(arr) => {
                let Ok(idx) = token.parse::<usize>() else {
                    return false;
                };
                let Some(next) = arr.get_mut(idx) else {
                    return false;
                };
                cur = next;
            }
            _ => return false,
        }
    }
    let last = &tokens[tokens.len() - 1];
    match cur {
        Value::Object(map) => {
            map.insert(last.clone(), value);
            true
        }
        Value::Array(arr) => {
            if last == "-" {
                arr.push(value);
                true
            } else if let Ok(idx) = last.parse::<usize>() {
                if idx < arr.len() {
                    arr[idx] = value;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        }
        _ => false,
    }
}

fn remove_json_pointer(root: &mut Value, pointer: &str) -> bool {
    let Some(tokens) = split_pointer(pointer) else {
        return false;
    };
    if tokens.is_empty() {
        return false;
    }
    let mut cur = root;
    for token in &tokens[..tokens.len() - 1] {
        match cur {
            Value::Object(map) => {
                let Some(next) = map.get_mut(token) else {
                    return false;
                };
                cur = next;
            }
            Value::Array(arr) => {
                let Ok(idx) = token.parse::<usize>() else {
                    return false;
                };
                let Some(next) = arr.get_mut(idx) else {
                    return false;
                };
                cur = next;
            }
            _ => return false,
        }
    }
    let last = &tokens[tokens.len() - 1];
    match cur {
        Value::Object(map) => map.remove(last).is_some(),
        Value::Array(arr) => {
            if let Ok(idx) = last.parse::<usize>() {
                if idx < arr.len() {
                    arr.remove(idx);
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn json_deep_merge(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(t_map), Value::Object(p_map)) => {
            for (k, v) in p_map {
                match t_map.get_mut(k) {
                    Some(existing) => json_deep_merge(existing, v),
                    None => {
                        t_map.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (t, p) => *t = p.clone(),
    }
}

fn log_conflict(logger: &dyn crate::plugin::ModLogger, conflict: &PatchConflict) {
    let verb = match conflict.kind {
        PatchConflictKind::Override => "overwrote",
        PatchConflictKind::Composed => "composed onto",
    };
    logger.log(
        conflict.current_mod.as_str(),
        LogLevel::Info,
        &format!(
            "patch {verb} '{}' previously modified by '{}' ('{}' -> '{}')",
            conflict.target, conflict.previous_mod, conflict.previous_value, conflict.new_value
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(extra: &str) -> ModResult<ModManifest> {
        ModManifest::parse_toml(&format!("id = 'example'\nname = 'Example'\n{extra}"))
    }

    #[test]
    fn legacy_manifest_needs_no_overlay_metadata() {
        let m = parse("").unwrap();
        assert_eq!(m.data_profile, None);
        assert_eq!(m.game_rules, None);
        assert!(m.asset_overlays.is_empty());
        assert!(!m.has_data_layer());
        assert!(!m.has_server_content());
    }

    #[test]
    fn profile_and_rules_are_validated_and_round_trip() {
        let m = parse("data_profile = 'd2r34-extended'\ngame_rules = 'classic-113c'").unwrap();
        assert_eq!(m.data_profile, Some(DataProfile::D2r34Extended));
        assert_eq!(m.game_rules.as_deref(), Some("classic-113c"));
        assert!(m.has_server_content());
        let encoded = toml::to_string(&m).unwrap();
        assert!(encoded.contains("d2r34-extended"));
        assert_eq!(ModManifest::parse_toml(&encoded).unwrap(), m);
        for invalid in [
            "data_profile = 'unknown'",
            "game_rules = ''",
            "game_rules = 'a/b'",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
        assert!(parse("game_rules = 'custom-1.0'").is_ok());
    }

    #[test]
    fn overlay_order_breaks_ties_by_mod_then_declaration() {
        let a = parse(
            r#"
            [[asset_overlays]]
            dir = 'Files\First'
            virtual_prefix = '/DATA//Global/'
            [[asset_overlays]]
            dir = 'Second'
        "#,
        )
        .unwrap();
        let b = parse(
            r#"
            [[asset_overlays]]
            dir = 'Third'
            [[asset_overlays]]
            dir = 'Base'
            priority = -1
        "#,
        )
        .unwrap();
        assert!(a.has_data_layer() && a.has_server_content());
        let roots = resolve_asset_overlays([(Path::new("a"), &a), (Path::new("b"), &b)]).unwrap();
        assert_eq!(
            roots.iter().map(|r| r.dir.as_path()).collect::<Vec<_>>(),
            ["b/Base", "a/Files/First", "a/Second", "b/Third"].map(Path::new)
        );
        assert_eq!(roots[0].virtual_prefix, "");
        assert_eq!(roots[1].virtual_prefix, "data/global");
        assert_eq!(roots[1].priority, 0);
        assert!(
            !parse("client_only = true\n[[asset_overlays]]\ndir = 'ui'")
                .unwrap()
                .has_server_content()
        );
    }

    #[test]
    fn asset_paths_distinguish_virtual_and_disk_roots() {
        assert_eq!(
            normalize_virtual_asset_path(r"/DATA\MiXeD///Ä.TXT/").unwrap(),
            "data/mixed/Ä.txt"
        );
        for absolute in ["/data", r"\data", r"\\host\share"] {
            assert!(validate_relative_mod_dir(absolute).is_err());
        }
        for bad in [
            "", "///", ".", "..", "../file", r"a\..\b", "x/./y", "C:foo", r"C:\data", "/c:/file",
            "a\0b", "a\nb",
        ] {
            assert!(normalize_virtual_asset_path(bad).is_err(), "{bad:?}");
            assert!(validate_relative_mod_dir(bad).is_err(), "{bad:?}");
        }
        assert!(parse("[[asset_overlays]]\ndir = '../escape'").is_err());
        assert!(parse("[[asset_overlays]]\ndir = 'data'\nvirtual_prefix = '../escape'").is_err());
    }

    #[test]
    fn config_section_is_optional_and_nests() {
        let m = parse("").unwrap();
        assert!(m.config.is_empty());
        assert_eq!(m.config.get("stash.pages"), None);

        let m = parse("[config]\nname = 'x'\n[config.stash]\npages = 7\nshared = true").unwrap();
        assert_eq!(m.config.get_str("name"), Some("x"));
        assert_eq!(m.config.get_i64("stash.pages"), Some(7));
        assert_eq!(m.config.get_bool("stash.shared"), Some(true));
        assert_eq!(m.config.get_bool("stash.missing"), None);
        assert_eq!(m.config.get_i64("name.pages"), None);

        let text = toml::to_string(&m).unwrap();
        assert_eq!(ModManifest::parse_toml(&text).unwrap().config, m.config);
        assert!(!toml::to_string(&parse("").unwrap()).unwrap().contains("config"));
    }

    #[test]
    fn extended_metadata_round_trips() {
        let m = parse(
            r#"
            license = 'AGPL-3.0-or-later'
            authors = ['A', 'B']
            source_url = 'https://example.org/src'
            wasm_client_module = 'client.wasm'
            wasm_server_module = 'server.wasm'
            capabilities = ['hud', 'input']
            [[credits]]
            name = 'Someone'
            role = 'art'
            license = 'CC-BY-4.0'
            url = 'https://example.org'
            [[credits]]
            name = 'Other'
            [[keybinds]]
            id = 'toggle'
            label = 'Toggle'
            default = 'F5'
            [[keybinds]]
            id = 'unbound'
            label = 'Unbound'
            [[loot_filters]]
            format = 'advanced'
            path = 'filters/a.filter'
            [[loot_filters]]
            format = 'bh'
            path = 'filters/b.cfg'
            [[reference_panels]]
            id = 'help'
            title = 'Help'
            file = 'docs/help.md'
            key = 'F1'
            [[reference_panels]]
            id = 'notes'
            title = 'Notes'
            file = 'docs/notes.md'
        "#,
        )
        .unwrap();
        assert_eq!(m.license.as_deref(), Some("AGPL-3.0-or-later"));
        assert_eq!(m.authors, ["A", "B"]);
        assert_eq!(m.source_url.as_deref(), Some("https://example.org/src"));
        assert_eq!(m.wasm_client_module.as_deref(), Some("client.wasm"));
        assert_eq!(m.wasm_server_module.as_deref(), Some("server.wasm"));
        assert_eq!(m.credits.len(), 2);
        assert_eq!(m.credits[0].role.as_deref(), Some("art"));
        assert_eq!(m.credits[0].license.as_deref(), Some("CC-BY-4.0"));
        assert_eq!(m.credits[0].url.as_deref(), Some("https://example.org"));
        assert_eq!(m.credits[1].role, None);
        assert_eq!(m.keybinds[0].default.as_deref(), Some("F5"));
        assert_eq!(m.keybinds[0].secondary_default, None);
        assert_eq!(m.keybinds[1].default, None);
        assert_eq!(m.keybinds[1].secondary_default, None);
        assert_eq!(m.loot_filters[0].format, LootFilterFormat::Advanced);
        assert_eq!(m.loot_filters[1].format, LootFilterFormat::Bh);
        assert_eq!(m.reference_panels[0].key.as_deref(), Some("F1"));
        assert_eq!(m.reference_panels[1].key, None);
        let encoded = toml::to_string(&m).unwrap();
        assert_eq!(ModManifest::parse_toml(&encoded).unwrap(), m);
    }

    #[test]
    fn minimal_manifest_has_empty_extended_metadata() {
        let m = parse("").unwrap();
        assert_eq!(m.license, None);
        assert!(m.authors.is_empty());
        assert_eq!(m.source_url, None);
        assert!(m.credits.is_empty());
        assert_eq!(m.wasm_client_module, None);
        assert_eq!(m.wasm_server_module, None);
        assert!(m.keybinds.is_empty());
        assert!(m.loot_filters.is_empty());
        assert!(m.reference_panels.is_empty());
        assert!(m.capabilities.is_empty());
        assert_eq!(m.capabilities_mask(), 0);
        assert_eq!(m.to_metadata().capabilities, 0);
        let encoded = toml::to_string(&m).unwrap();
        assert_eq!(ModManifest::parse_toml(&encoded).unwrap(), m);
    }

    #[test]
    fn capabilities_mask_maps_each_name() {
        for (name, bit) in [
            ("hud", CAP_HUD),
            ("panel", CAP_PANEL),
            ("world_read", CAP_WORLD_READ),
            ("input", CAP_INPUT),
            ("debug", CAP_DEBUG),
            ("telemetry", CAP_TELEMETRY),
        ] {
            let m = parse(&format!("capabilities = ['{name}']")).unwrap();
            assert_eq!(m.capabilities_mask(), bit, "{name}");
            assert_eq!(m.to_metadata().capabilities, bit, "{name}");
        }
        let all = [CAP_HUD, CAP_PANEL, CAP_WORLD_READ, CAP_INPUT, CAP_DEBUG, CAP_TELEMETRY];
        assert_eq!(all.into_iter().fold(0, |a, b| a | b), 0b11_1111);
        let m = parse("capabilities = ['hud', 'hud', 'telemetry']").unwrap();
        assert_eq!(m.capabilities_mask(), CAP_HUD | CAP_TELEMETRY);
        assert_eq!(m.to_metadata().capabilities, CAP_HUD | CAP_TELEMETRY);
    }

    #[test]
    fn unknown_capability_is_rejected_by_parse_and_ignored_by_mask() {
        assert!(parse("capabilities = ['hud', 'teleport']").is_err());
        let mut m = parse("capabilities = ['hud']").unwrap();
        m.capabilities.push("teleport".to_owned());
        assert_eq!(m.capabilities_mask(), CAP_HUD);
    }

    #[test]
    fn keybind_secondary_default_round_trips_and_validates() {
        let m = parse(
            r#"
            [[keybinds]]
            id = 'menu'
            label = 'Open Menu'
            default = 'F8'
            secondary_default = 'Shift+F8'
            [[keybinds]]
            id = 'alt'
            label = 'Alt Action'
            secondary_default = 'Ctrl+K'
            [[keybinds]]
            id = 'plain'
            label = 'Plain Action'
            default = 'F6'
        "#,
        )
        .unwrap();
        assert_eq!(m.keybinds[0].default.as_deref(), Some("F8"));
        assert_eq!(m.keybinds[0].secondary_default.as_deref(), Some("Shift+F8"));
        assert_eq!(m.keybinds[1].default, None);
        assert_eq!(m.keybinds[1].secondary_default.as_deref(), Some("Ctrl+K"));
        assert_eq!(m.keybinds[2].default.as_deref(), Some("F6"));
        assert_eq!(m.keybinds[2].secondary_default, None);
        let encoded = toml::to_string(&m).unwrap();
        assert_eq!(ModManifest::parse_toml(&encoded).unwrap(), m);

        let without_secondary = parse(
            r#"
            [[keybinds]]
            id = 'only'
            label = 'Only'
            default = 'F5'
        "#,
        )
        .unwrap();
        assert!(!toml::to_string(&without_secondary).unwrap().contains("secondary_default"));

        for invalid in [
            "[[keybinds]]\nid = 'a'\nlabel = 'A'\ndefault = ''",
            "[[keybinds]]\nid = 'a'\nlabel = 'A'\ndefault = '   '",
            "[[keybinds]]\nid = 'a'\nlabel = 'A'\nsecondary_default = ''",
            "[[keybinds]]\nid = 'a'\nlabel = 'A'\ndefault = 'F5'\nsecondary_default = '  '",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn wasm_module_for_side_prefers_side_specific_module() {
        let m = parse(
            "wasm_module = 'base.wasm'\nwasm_client_module = 'c.wasm'\nwasm_server_module = 's.wasm'",
        )
        .unwrap();
        assert_eq!(m.wasm_module_for_side(false), Some("c.wasm"));
        assert_eq!(m.wasm_module_for_side(true), Some("s.wasm"));
        let m = parse("wasm_module = 'base.wasm'").unwrap();
        assert_eq!(m.wasm_module_for_side(false), Some("base.wasm"));
        assert_eq!(m.wasm_module_for_side(true), Some("base.wasm"));
        let m = parse("wasm_client_module = 'c.wasm'").unwrap();
        assert_eq!(m.wasm_module_for_side(false), Some("c.wasm"));
        assert_eq!(m.wasm_module_for_side(true), None);
        assert!(!m.has_server_content());
        let m = parse("wasm_server_module = 's.wasm'").unwrap();
        assert_eq!(m.wasm_module_for_side(false), None);
        assert!(m.has_server_content());
    }
}
