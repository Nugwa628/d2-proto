//! Mod discovery, dependency & conflict resolution, and lifecycle management.
//!
//! [`ModManager`] discovers `mods/<mod-id>/mod.toml` packages and combines them with compiled-in
//! or workspace Rust [`ModPlugin`] crates into one deterministic topological load order. Disabling
//! any mod automatically deregisters every hook registered by its data, Wasm, and Rust layers.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::data_patch::{DataPatchPlugin, ModManifest, PatchLog};
use crate::hooks::{HookRegistry, PluginId};
use crate::net::{ModNetSender, ModWorldBridge, OpcodeMask, PacketDirection, PacketVerdict};
use crate::plugin::{
    AssetReader, BuiltinPluginRegistry, LogLevel, ModContext, ModLogger, ModPlugin, PluginMetadata,
    StderrLogger, SIDE_CLIENT, SIDE_SERVER,
};
#[cfg(feature = "wasm")]
use crate::wasm_host::{WasmLimits, WasmPlugin};
use crate::{ModError, ModResult};

/// Origin of a discovered or registered mod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModSource {
    /// Loaded from a `mod.toml` directory on disk.
    Directory(PathBuf),
    /// Registered from an in-memory manifest (tests or programmatic setup).
    Manifest,
    /// Registered directly as a native Rust [`ModPlugin`].
    NativePlugin,
}

/// Runtime status summary for a registered mod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModStatus {
    pub id: PluginId,
    pub name: String,
    pub version: String,
    pub load_order: i32,
    pub enabled: bool,
    pub source: ModSource,
}

struct ManagedMod {
    metadata: PluginMetadata,
    /// The built-in its manifest names, also when this side does not run it.
    builtin: Option<String>,
    source: ModSource,
    mod_dir: Option<PathBuf>,
    wanted_enabled: bool,
    active: bool,
    layers: Vec<Box<dyn ModPlugin>>,
}

/// Top-level coordinator for discovering, ordering, enabling, and disabling mods.
pub struct ModManager {
    hooks: Arc<HookRegistry>,
    builtins: BuiltinPluginRegistry,
    patch_log: PatchLog,
    asset_reader: Option<Arc<dyn AssetReader>>,
    net_sender: Option<Arc<dyn ModNetSender>>,
    world_bridge: Option<Arc<dyn ModWorldBridge>>,
    logger: Arc<dyn ModLogger>,
    server_mode: bool,
    frame: u64,
    c2s_mask: OpcodeMask,
    s2c_mask: OpcodeMask,
    #[cfg(feature = "wasm")]
    wasm_limits: WasmLimits,
    mods: BTreeMap<PluginId, ManagedMod>,
    active_order: Vec<PluginId>,
    disabled_transitions: Vec<PluginId>,
    on_plugin_disabled: Option<Arc<dyn Fn(&str) + Send + Sync>>,
}

impl ModManager {
    /// Creates a new [`ModManager`] backed by `hooks` (pass [`crate::global_hooks`] for the
    /// process-wide hook registry, or a dedicated [`HookRegistry`] for isolated tests).
    pub fn new(hooks: Arc<HookRegistry>) -> Self {
        Self {
            hooks,
            builtins: BuiltinPluginRegistry::new(),
            patch_log: PatchLog::new(),
            asset_reader: None,
            net_sender: None,
            world_bridge: None,
            logger: Arc::new(StderrLogger),
            server_mode: false,
            frame: 0,
            c2s_mask: OpcodeMask::EMPTY,
            s2c_mask: OpcodeMask::EMPTY,
            #[cfg(feature = "wasm")]
            wasm_limits: WasmLimits::default(),
            mods: BTreeMap::new(),
            active_order: Vec::new(),
            disabled_transitions: Vec::new(),
            on_plugin_disabled: None,
        }
    }

    pub fn hooks(&self) -> &Arc<HookRegistry> {
        &self.hooks
    }

    pub fn patch_log(&self) -> &PatchLog {
        &self.patch_log
    }

    pub fn builtins_mut(&mut self) -> &mut BuiltinPluginRegistry {
        &mut self.builtins
    }

    pub fn set_asset_reader(&mut self, reader: Arc<dyn AssetReader>) {
        self.asset_reader = Some(reader);
    }

    /// Configures a network sender exposed to mods via [`ModContext`] and Wasm `send_mod_message` / `send_packet`.
    pub fn set_net_sender(&mut self, sender: Arc<dyn ModNetSender>) {
        self.net_sender = Some(sender);
    }

    /// Configures a world query and corpse transport bridge exposed to mods via [`ModContext`] and Wasm hostcalls.
    pub fn set_world_bridge(&mut self, bridge: Arc<dyn ModWorldBridge>) {
        self.world_bridge = Some(bridge);
    }

    /// Combined 256-bit mask of all C2S D2GS opcodes subscribed by currently active mods.
    pub fn c2s_opcode_mask(&self) -> OpcodeMask {
        self.c2s_mask
    }

    /// Combined 256-bit mask of all S2C D2GS opcodes subscribed by currently active mods.
    pub fn s2c_opcode_mask(&self) -> OpcodeMask {
        self.s2c_mask
    }

    /// Enables server-side filtering during discovery/registration: client-only mods (explicit
    /// `client_only = true` / `side = "client"`, pure UI/shader/localization mods, or mods whose
    /// only active component is an unregistered client built-in plugin such as `ragdoll-physics`)
    /// are cleanly skipped instead of failing startup.
    pub fn set_server_mode(&mut self, server_mode: bool) {
        self.server_mode = server_mode;
    }

    /// Sets the host frame (client) or tick (server) counter reported by [`ModContext::frame`].
    pub fn set_frame(&mut self, frame: u64) {
        self.frame = frame;
    }

    pub fn frame(&self) -> u64 {
        self.frame
    }

    fn context_for(&self, id: &PluginId) -> ModContext {
        let mod_dir = self.mods.get(id).and_then(|m| m.mod_dir.clone());
        ModContext::new(
            id.clone(),
            Arc::clone(&self.hooks),
            self.asset_reader.clone(),
            Arc::clone(&self.logger),
            mod_dir,
        )
        .with_net_sender(self.net_sender.clone())
        .with_world_bridge(self.world_bridge.clone())
        .with_side(if self.server_mode { SIDE_SERVER } else { SIDE_CLIENT })
        .with_frame(self.frame)
    }

    /// Registers a host teardown callback invoked synchronously inside [`Self::disable_mod`]
    /// right after the plugin's hooks are deregistered and before any subsequent re-enable runs.
    pub fn set_on_plugin_disabled(&mut self, callback: Arc<dyn Fn(&str) + Send + Sync>) {
        self.on_plugin_disabled = Some(callback);
    }

    pub fn set_logger(&mut self, logger: Arc<dyn ModLogger>) {
        self.logger = logger;
    }

    #[cfg(feature = "wasm")]
    pub fn set_wasm_limits(&mut self, limits: WasmLimits) {
        self.wasm_limits = limits;
    }

    /// Scans `mods_root` for `<mod-dir>/mod.toml` packages in deterministic sorted directory order.
    /// Non-existent directories are ignored cleanly and return an empty list.
    pub fn discover_dir(&mut self, mods_root: &Path) -> ModResult<Vec<PluginId>> {
        if !mods_root.is_dir() {
            return Ok(Vec::new());
        }
        let mut subdirs: Vec<PathBuf> = std::fs::read_dir(mods_root)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        subdirs.sort();

        let mut discovered = Vec::new();
        for dir in subdirs {
            let manifest_path = dir.join("mod.toml");
            if !manifest_path.is_file() {
                continue;
            }
            let manifest = ModManifest::load_from_file(&manifest_path)?;
            if self.should_skip_client_only(&manifest) {
                self.logger.log(
                    &manifest.id,
                    LogLevel::Info,
                    "skipping client-only mod on server",
                );
                continue;
            }
            let id = self.register_manifest(manifest, Some(dir))?;
            discovered.push(id);
        }
        Ok(discovered)
    }

    fn should_skip_client_only(&self, manifest: &ModManifest) -> bool {
        if !self.server_mode {
            return false;
        }
        if !manifest.has_server_content() {
            return true;
        }
        // If a manifest only declares an unregistered built-in plugin (for example a client-side
        // visual/physics plugin in a shared `mods/` directory) with no server table patches,
        // server raw overrides, or Wasm module, tolerate it cleanly without failing server start.
        if let Some(builtin_name) = &manifest.builtin_plugin
            && !self.builtins.contains(builtin_name)
            && manifest.side != crate::data_patch::ModSide::Server
            && manifest.data_patches.tables.is_empty()
            && manifest.wasm_module_for_side(true).is_none()
        {
            let has_server_raw = manifest.raw_overrides.iter().any(|r| {
                let lower = r.virtual_path.replace('\\', "/").to_ascii_lowercase();
                lower.contains("data/global/excel/")
                    || lower.ends_with(".txt")
                    || lower.ends_with(".bin")
                    || lower.ends_with(".ds1")
                    || lower.ends_with(".dt1")
            });
            if !has_server_raw {
                return true;
            }
        }
        false
    }

    /// Registers a parsed [`ModManifest`] (which may combine data patches, a `.wasm` module,
    /// and/or a compiled-in Rust [`ModPlugin`]).
    pub fn register_manifest(
        &mut self,
        manifest: ModManifest,
        mod_dir: Option<PathBuf>,
    ) -> ModResult<PluginId> {
        validate_manifest_paths(&manifest)?;
        let metadata = manifest.to_metadata();
        let id = metadata.id.clone();
        if self.mods.contains_key(&id) {
            return Err(ModError::DuplicateMod(id.as_str().to_owned()));
        }

        let mut layers: Vec<Box<dyn ModPlugin>> = Vec::new();

        if manifest.has_data_layer() {
            layers.push(Box::new(DataPatchPlugin::new(
                manifest.clone(),
                mod_dir.clone(),
                self.patch_log.clone(),
            )));
        }

        if let Some(wasm_rel) = manifest.wasm_module_for_side(self.server_mode) {
            #[cfg(feature = "wasm")]
            {
                let wasm_path = resolve_rel_path(mod_dir.as_deref(), wasm_rel, "wasm module")?;
                let mut plugin =
                    WasmPlugin::from_file(metadata.clone(), &wasm_path, self.wasm_limits)?;
                plugin.allow_command = manifest.permissions.iter().any(|p| p == "world.command");
                layers.push(Box::new(plugin));
            }
            #[cfg(not(feature = "wasm"))]
            {
                let _ = wasm_rel;
                return Err(ModError::Wasm(
                    "this build does not include the 'wasm' feature".to_owned(),
                ));
            }
        }

        if let Some(builtin_name) = &manifest.builtin_plugin {
            if self.server_mode && !self.builtins.contains(builtin_name) {
                self.logger.log(
                    id.as_str(),
                    LogLevel::Info,
                    &format!("ignoring client-side builtin_plugin '{builtin_name}' on server"),
                );
            } else if !self.server_mode
                && !self.builtins.contains(builtin_name)
                && !manifest.is_client_only()
            {
                self.logger.log(
                    id.as_str(),
                    LogLevel::Info,
                    &format!("server builtin {builtin_name}"),
                );
            } else {
                let plugin = self.builtins.create(builtin_name)?;
                layers.push(plugin);
            }
        }

        let source = match &mod_dir {
            Some(dir) => ModSource::Directory(dir.clone()),
            None => ModSource::Manifest,
        };

        self.mods.insert(
            id.clone(),
            ManagedMod {
                metadata,
                builtin: manifest.builtin_plugin.clone(),
                source,
                mod_dir,
                wanted_enabled: manifest.enabled,
                active: false,
                layers,
            },
        );
        Ok(id)
    }

    /// Registers a native Rust (or pre-constructed Wasm) [`ModPlugin`] directly.
    pub fn register_plugin(&mut self, plugin: Box<dyn ModPlugin>) -> ModResult<PluginId> {
        let metadata = plugin.metadata();
        PluginId::new(metadata.id.as_str())?;
        let id = metadata.id.clone();
        if self.mods.contains_key(&id) {
            return Err(ModError::DuplicateMod(id.as_str().to_owned()));
        }
        self.mods.insert(
            id.clone(),
            ManagedMod {
                metadata,
                builtin: None,
                source: ModSource::NativePlugin,
                mod_dir: None,
                wanted_enabled: true,
                active: false,
                layers: vec![plugin],
            },
        );
        Ok(id)
    }

    /// Resolves dependencies, detects conflicts and cycles, and enables all wanted mods in
    /// deterministic topological order (`(load_order, id)` tie-breaking).
    pub fn enable_all(&mut self) -> ModResult<Vec<PluginId>> {
        let wanted: Vec<PluginId> = self
            .mods
            .iter()
            .filter(|(_, m)| m.wanted_enabled)
            .map(|(id, _)| id.clone())
            .collect();
        let order = self.resolve_order(&wanted)?;

        let mut enabled_now: Vec<PluginId> = Vec::new();
        for id in &order {
            if !self.is_enabled(id.as_str()) {
                if let Err(err) = self.activate_single(id) {
                    // Roll back mods enabled during this batch so partial failure stays clean.
                    for done in enabled_now.iter().rev() {
                        let _ = self.disable_mod(done.as_str());
                    }
                    return Err(err);
                }
                enabled_now.push(id.clone());
            }
        }
        Ok(order)
    }

    /// Enables a single registered mod (checking that its dependencies are active and no active
    /// mod conflicts with it).
    pub fn enable_mod(&mut self, id: &str) -> ModResult<()> {
        let key = PluginId::from(id);
        let (deps, conflicts) = {
            let entry = self
                .mods
                .get(&key)
                .ok_or_else(|| ModError::UnknownMod(id.to_owned()))?;
            if entry.active {
                return Ok(());
            }
            (entry.metadata.dependencies.clone(), entry.metadata.conflicts.clone())
        };

        for dep in &deps {
            if !self.is_enabled(dep.as_str()) {
                return Err(ModError::MissingDependency {
                    mod_id: id.to_owned(),
                    dependency: dep.as_str().to_owned(),
                });
            }
        }
        for c in &conflicts {
            if self.is_enabled(c.as_str()) {
                return Err(ModError::Conflict {
                    mod_id: id.to_owned(),
                    conflicts_with: c.as_str().to_owned(),
                });
            }
        }
        for (other_id, other) in &self.mods {
            if other.active && other.metadata.conflicts.contains(&key) {
                return Err(ModError::Conflict {
                    mod_id: other_id.as_str().to_owned(),
                    conflicts_with: id.to_owned(),
                });
            }
        }

        if let Some(entry) = self.mods.get_mut(&key) {
            entry.wanted_enabled = true;
        }
        self.activate_single(&key)
    }

    /// Disables an active mod, invokes `on_disable` on every layer, and guarantees all hooks
    /// registered by `id` are removed from [`HookRegistry`]. Returns the count of removed hooks.
    pub fn disable_mod(&mut self, id: &str) -> ModResult<usize> {
        let key = PluginId::from(id);
        let mut ctx = self.context_for(&key);
        let Some(entry) = self.mods.get_mut(&key) else {
            return Err(ModError::UnknownMod(id.to_owned()));
        };
        entry.wanted_enabled = false;
        if !entry.active {
            return Ok(0);
        }

        let before = self.hooks.plugin_hook_count(id);
        for layer in entry.layers.iter_mut().rev() {
            if let Err(err) = layer.on_disable(&mut ctx) {
                self.logger.log(
                    id,
                    LogLevel::Warn,
                    &format!("on_disable reported error: {err}"),
                );
            }
        }
        entry.active = false;
        self.active_order.retain(|x| x != &key);
        self.disabled_transitions.push(key);
        let _ = self.hooks.deregister_plugin(id);
        self.recompute_packet_masks();
        if let Some(cb) = &self.on_plugin_disabled {
            cb(id);
        }
        let after = self.hooks.plugin_hook_count(id);
        Ok(before.saturating_sub(after))
    }

    /// Disables all active mods in reverse load order.
    pub fn disable_all(&mut self) {
        let order: Vec<PluginId> = self.active_order.iter().rev().cloned().collect();
        for id in order {
            let _ = self.disable_mod(id.as_str());
        }
    }

    pub fn is_enabled(&self, id: &str) -> bool {
        self.mods.get(&PluginId::from(id)).is_some_and(|m| m.active)
    }

    /// Currently active mods in resolved load order.
    pub fn enabled_mods(&self) -> &[PluginId] {
        &self.active_order
    }

    /// Drains plugin IDs that transitioned from enabled to disabled since the last call
    /// (including plugins disabled and re-enabled within a single mutable borrow).
    pub fn take_disabled_transitions(&mut self) -> Vec<PluginId> {
        std::mem::take(&mut self.disabled_transitions)
    }

    /// Returns metadata for a registered mod by ID.
    pub fn metadata_for(&self, id: &str) -> Option<&PluginMetadata> {
        self.mods.get(&PluginId::from(id)).map(|m| &m.metadata)
    }

    /// The built-in that the package `id` names in its manifest, whether or not this side runs it.
    pub fn builtin_plugin(&self, id: &str) -> Option<&str> {
        self.mods.get(&PluginId::from(id))?.builtin.as_deref()
    }

    /// Returns metadata for every currently enabled mod in deterministic load order.
    pub fn enabled_metadata(&self) -> Vec<PluginMetadata> {
        self.active_order
            .iter()
            .filter_map(|id| self.mods.get(id).map(|m| m.metadata.clone()))
            .collect()
    }

    /// Routes an inbound `0xEC` mod-channel message to every layer of the active mod `mod_id`.
    /// Returns `Ok(true)` if the mod was active and handled the message, or `Ok(false)` if not.
    pub fn dispatch_net_message(
        &mut self,
        mod_id: &str,
        sender_id: u32,
        channel_id: u16,
        payload: &[u8],
    ) -> ModResult<bool> {
        self.dispatch_with_commands(mod_id, sender_id, channel_id, payload, false)
            .map(|(handled, _)| handled)
    }

    /// Only the open game's current host may submit a command. Return it to the caller
    /// after every layer succeeds, so no game code runs under the mod manager lock.
    pub fn dispatch_with_commands(
        &mut self,
        mod_id: &str,
        sender_id: u32,
        channel_id: u16,
        payload: &[u8],
        allow: bool,
    ) -> ModResult<(bool, Option<(u32, Vec<u8>)>)> {
        let key = PluginId::from(mod_id);
        let mut ctx = self.context_for(&key);
        let Some(entry) = self.mods.get_mut(&key) else {
            return Ok((false, None));
        };
        if !entry.active {
            return Ok((false, None));
        }
        ctx.allow_command = allow;
        for layer in &mut entry.layers {
            layer.on_net_message(&mut ctx, sender_id, channel_id, payload)?;
        }
        Ok((true, ctx.command))
    }

    /// Deliver a command result to its originating package only.
    pub fn dispatch_world_reply(
        &mut self,
        mod_id: &str,
        sender: u32,
        request: u32,
        payload: &[u8],
    ) -> ModResult<()> {
        if let Some(entry) = self
            .mods
            .get_mut(&PluginId::from(mod_id))
            .filter(|m| m.active)
        {
            for layer in &mut entry.layers {
                layer.on_world_reply(sender, request, payload)?;
            }
        }
        Ok(())
    }

    /// Dispatches a decoded D2GS packet to all active mods subscribed to `(dir, opcode)` in
    /// deterministic load order.
    ///
    /// Unsubscribed opcodes short-circuit immediately with `PacketVerdict::Allow`. Any error or
    /// fuel exhaustion in a mod is logged and treated as `Allow` so a buggy mod never crashes the
    /// network loop.
    pub fn dispatch_packet(
        &mut self,
        dir: PacketDirection,
        peer_id: u32,
        opcode: u8,
        packet_bin: &mut Vec<u8>,
    ) -> PacketVerdict {
        let global_mask = match dir {
            PacketDirection::C2S => self.c2s_mask,
            PacketDirection::S2C => self.s2c_mask,
        };
        if !global_mask.contains(opcode) {
            return PacketVerdict::Allow;
        }
        let mut modified = false;
        let order = self.active_order.clone();
        for id in order {
            let mut ctx = self.context_for(&id);
            let Some(entry) = self.mods.get_mut(&id) else {
                continue;
            };
            if !entry.active {
                continue;
            }
            let manifest_mask = match dir {
                PacketDirection::C2S => entry.metadata.c2s_opcodes,
                PacketDirection::S2C => entry.metadata.s2c_opcodes,
            };
            for layer in &mut entry.layers {
                let layer_mask = match dir {
                    PacketDirection::C2S => layer.subscribed_c2s_opcodes(),
                    PacketDirection::S2C => layer.subscribed_s2c_opcodes(),
                };
                if !manifest_mask.union(layer_mask).contains(opcode) {
                    continue;
                }
                match layer.on_packet(&mut ctx, dir, peer_id, opcode, packet_bin) {
                    Ok(PacketVerdict::Allow) => {}
                    Ok(PacketVerdict::Block) => return PacketVerdict::Block,
                    Ok(PacketVerdict::Modify) => modified = true,
                    Err(err) => {
                        self.logger.log(
                            id.as_str(),
                            LogLevel::Error,
                            &format!("on_packet(0x{opcode:02X}) failed: {err}"),
                        );
                    }
                }
            }
        }
        if modified {
            PacketVerdict::Modify
        } else {
            PacketVerdict::Allow
        }
    }

    fn recompute_packet_masks(&mut self) {
        let mut c2s = OpcodeMask::EMPTY;
        let mut s2c = OpcodeMask::EMPTY;
        for id in &self.active_order {
            if let Some(entry) = self.mods.get(id)
                && entry.active
            {
                c2s = c2s.union(entry.metadata.c2s_opcodes);
                s2c = s2c.union(entry.metadata.s2c_opcodes);
                for layer in &entry.layers {
                    c2s = c2s.union(layer.subscribed_c2s_opcodes());
                    s2c = s2c.union(layer.subscribed_s2c_opcodes());
                }
            }
        }
        self.c2s_mask = c2s;
        self.s2c_mask = s2c;
    }

    /// Status snapshot of every discovered/registered mod.
    pub fn statuses(&self) -> Vec<ModStatus> {
        self.mods
            .values()
            .map(|m| ModStatus {
                id: m.metadata.id.clone(),
                name: m.metadata.name.clone(),
                version: m.metadata.version.clone(),
                load_order: m.metadata.load_order,
                enabled: m.active,
                source: m.source.clone(),
            })
            .collect()
    }

    fn activate_single(&mut self, key: &PluginId) -> ModResult<()> {
        let mut ctx = self.context_for(key);
        let entry = self
            .mods
            .get_mut(key)
            .ok_or_else(|| ModError::UnknownMod(key.as_str().to_owned()))?;
        for layer in &mut entry.layers {
            if let Err(err) = layer.on_enable(&mut ctx) {
                self.hooks.deregister_plugin(key.as_str());
                return Err(err);
            }
        }
        entry.active = true;
        if !self.active_order.contains(key) {
            self.active_order.push(key.clone());
        }
        self.recompute_packet_masks();
        Ok(())
    }

    fn resolve_order(&self, candidates: &[PluginId]) -> ModResult<Vec<PluginId>> {
        let wanted: HashSet<&PluginId> = candidates.iter().collect();

        // 1. Validate dependencies & conflicts within the enabled set.
        for id in candidates {
            let meta = &self.mods[id].metadata;
            for dep in &meta.dependencies {
                if !wanted.contains(dep) {
                    return Err(ModError::MissingDependency {
                        mod_id: id.as_str().to_owned(),
                        dependency: dep.as_str().to_owned(),
                    });
                }
            }
            for conflict in &meta.conflicts {
                if wanted.contains(conflict) {
                    return Err(ModError::Conflict {
                        mod_id: id.as_str().to_owned(),
                        conflicts_with: conflict.as_str().to_owned(),
                    });
                }
            }
        }

        // 2. Kahn's topological sort with deterministic `(load_order, id)` priority queue.
        let mut indegree: HashMap<PluginId, usize> = HashMap::new();
        let mut dependents: HashMap<PluginId, Vec<PluginId>> = HashMap::new();
        for id in candidates {
            let deps = &self.mods[id].metadata.dependencies;
            indegree.insert(id.clone(), deps.len());
            for dep in deps {
                dependents.entry(dep.clone()).or_default().push(id.clone());
            }
        }

        let mut ready: BTreeSet<(i32, PluginId)> = BTreeSet::new();
        for id in candidates {
            if indegree[id] == 0 {
                ready.insert((self.mods[id].metadata.load_order, id.clone()));
            }
        }

        let mut ordered = Vec::with_capacity(candidates.len());
        while let Some((_, current)) = ready.pop_first() {
            ordered.push(current.clone());
            if let Some(children) = dependents.get(&current) {
                for child in children {
                    if let Some(deg) = indegree.get_mut(child) {
                        *deg -= 1;
                        if *deg == 0 {
                            ready.insert((self.mods[child].metadata.load_order, child.clone()));
                        }
                    }
                }
            }
        }

        if ordered.len() != candidates.len() {
            let mut stuck: Vec<String> = indegree
                .into_iter()
                .filter(|(_, deg)| *deg > 0)
                .map(|(id, _)| id.as_str().to_owned())
                .collect();
            stuck.sort();
            return Err(ModError::DependencyCycle(stuck));
        }

        Ok(ordered)
    }
}

fn validate_manifest_paths(manifest: &ModManifest) -> ModResult<()> {
    let mod_paths = [
        ("wasm_module", manifest.wasm_module.as_deref()),
        ("wasm_client_module", manifest.wasm_client_module.as_deref()),
        ("wasm_server_module", manifest.wasm_server_module.as_deref()),
    ]
    .into_iter()
    .filter_map(|(field, path)| path.map(|p| (field, p)));
    let filters = manifest
        .loot_filters
        .iter()
        .map(|f| ("loot_filters path", f.path.as_str()));
    let panels = manifest
        .reference_panels
        .iter()
        .map(|p| ("reference_panels file", p.file.as_str()));
    for (field, rel) in mod_paths.chain(filters).chain(panels) {
        resolve_rel_path(None, rel, field)?;
    }
    Ok(())
}

fn resolve_rel_path(mod_dir: Option<&Path>, rel: &str, field: &str) -> ModResult<PathBuf> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ModError::Manifest(format!(
            "{field} path '{rel}' must be relative and stay inside the mod directory"
        )));
    }
    Ok(match mod_dir {
        Some(dir) => dir.join(rel_path),
        None => rel_path.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::plugin::{CAP_HUD, CAP_PANEL};

    type Seen = Arc<Mutex<Vec<(&'static str, u8, u64)>>>;

    #[derive(Default)]
    struct Probe {
        seen: Seen,
    }

    impl ModPlugin for Probe {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata::new("probe", "Probe", "1.0.0")
        }

        fn on_enable(&mut self, ctx: &mut ModContext) -> ModResult<()> {
            self.seen.lock().unwrap().push(("enable", ctx.side(), ctx.frame()));
            Ok(())
        }

        fn on_disable(&mut self, ctx: &mut ModContext) -> ModResult<()> {
            self.seen.lock().unwrap().push(("disable", ctx.side(), ctx.frame()));
            Ok(())
        }

        fn on_net_message(
            &mut self,
            ctx: &mut ModContext,
            _sender_id: u32,
            _channel_id: u16,
            _payload: &[u8],
        ) -> ModResult<()> {
            self.seen.lock().unwrap().push(("net", ctx.side(), ctx.frame()));
            Ok(())
        }
    }

    fn manager(server: bool) -> ModManager {
        let mut m = ModManager::new(Arc::new(HookRegistry::new()));
        m.set_server_mode(server);
        m
    }

    fn manifest(extra: &str) -> ModManifest {
        ModManifest::parse_toml(&format!("id = 'example'\nname = 'Example'\n{extra}")).unwrap()
    }

    #[test]
    fn context_side_and_frame_follow_manager() {
        for (server, side) in [(false, SIDE_CLIENT), (true, SIDE_SERVER)] {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let mut m = manager(server);
            m.register_plugin(Box::new(Probe { seen: Arc::clone(&seen) })).unwrap();
            assert_eq!(m.frame(), 0);
            m.enable_all().unwrap();
            m.set_frame(99);
            assert_eq!(m.frame(), 99);
            assert!(m.dispatch_net_message("probe", 1, 1, &[]).unwrap());
            m.disable_mod("probe").unwrap();
            assert_eq!(
                *seen.lock().unwrap(),
                [("enable", side, 0), ("net", side, 99), ("disable", side, 99)]
            );
        }
    }

    #[test]
    fn manifest_capabilities_reach_registered_metadata() {
        let mut m = manager(false);
        m.register_manifest(manifest("capabilities = ['hud', 'panel']"), None).unwrap();
        assert_eq!(m.metadata_for("example").unwrap().capabilities, CAP_HUD | CAP_PANEL);
    }

    #[cfg(feature = "wasm")]
    #[test]
    fn side_specific_wasm_module_selection() {
        const BOTH: &str = "wasm_module = 'base.wasm'\nwasm_client_module = 'client.wasm'\nwasm_server_module = 'server.wasm'";
        let dir = std::env::temp_dir().join(format!("d2-mod-manager-wasm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let present = |files: &[&str]| {
            for f in ["base.wasm", "client.wasm", "server.wasm"] {
                let path = dir.join(f);
                let _ = std::fs::remove_file(&path);
                if files.contains(&f) {
                    std::fs::write(path, b"stub").unwrap();
                }
            }
        };
        let register = |server: bool, extra: &str| {
            manager(server).register_manifest(manifest(extra), Some(dir.clone()))
        };

        // Only the loading side's own module exists, so reading any other module would fail.
        present(&["server.wasm"]);
        assert!(register(true, BOTH).is_ok());
        assert!(register(false, BOTH).is_err());
        present(&["client.wasm"]);
        assert!(register(false, BOTH).is_ok());
        assert!(register(true, BOTH).is_err());

        // Falls back to `wasm_module` when the side-specific module is unset.
        present(&["base.wasm"]);
        assert!(register(true, "wasm_module = 'base.wasm'\nwasm_client_module = 'client.wasm'").is_ok());
        assert!(register(false, "wasm_module = 'base.wasm'\nwasm_server_module = 'server.wasm'").is_ok());

        // A side with no applicable module loads nothing and never touches the other side's file.
        present(&[]);
        assert!(register(true, "wasm_client_module = 'client.wasm'").is_ok());
        assert!(register(false, "wasm_server_module = 'server.wasm'").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_tolerates_unknown_server_builtin() {
        for side in ["server", "both"] {
            let mut m = manager(false);
            let id = m
                .register_manifest(
                    manifest(&format!("side = '{side}'\nbuiltin_plugin = 'srv-only'")),
                    None,
                )
                .unwrap();
            m.enable_all().unwrap();
            assert!(m.is_enabled(id.as_str()), "{side}");
            assert_eq!(m.statuses().len(), 1);
        }
    }

    #[test]
    fn client_still_rejects_unknown_client_builtin() {
        let mut m = manager(false);
        let err = m
            .register_manifest(manifest("side = 'client'\nbuiltin_plugin = 'missing'"), None)
            .unwrap_err();
        assert!(matches!(err, ModError::UnknownBuiltinPlugin(_)));
    }

    #[test]
    fn client_logs_unknown_server_builtin_at_info() {
        struct Capture(Mutex<Vec<(LogLevel, String)>>);
        impl ModLogger for Capture {
            fn log(&self, _plugin_id: &str, level: LogLevel, message: &str) {
                self.0.lock().unwrap().push((level, message.to_owned()));
            }
        }
        let log = Arc::new(Capture(Mutex::new(Vec::new())));
        let mut m = manager(false);
        m.set_logger(log.clone());
        m.register_manifest(manifest("side = 'server'\nbuiltin_plugin = 'srv-only'"), None)
            .unwrap();
        assert_eq!(
            *log.0.lock().unwrap(),
            [(LogLevel::Info, "server builtin srv-only".to_owned())]
        );
    }

    #[test]
    fn registered_builtin_still_loads_on_client() {
        let mut m = manager(false);
        m.builtins_mut().register("probe", || Box::new(Probe::default()));
        let id = m
            .register_manifest(manifest("side = 'both'\nbuiltin_plugin = 'probe'"), None)
            .unwrap();
        m.enable_all().unwrap();
        assert!(m.is_enabled(id.as_str()));
    }

    #[test]
    fn bad_relative_paths_are_rejected() {
        for bad in ["../escape.wasm", "/abs/path.wasm"] {
            for extra in [
                format!("wasm_module = '{bad}'"),
                format!("wasm_client_module = '{bad}'"),
                format!("wasm_server_module = '{bad}'"),
                format!("[[loot_filters]]\nformat = 'bh'\npath = '{bad}'"),
                format!("[[reference_panels]]\nid = 'p'\ntitle = 'P'\nfile = '{bad}'"),
            ] {
                for server in [false, true] {
                    let err = manager(server).register_manifest(manifest(&extra), None).unwrap_err();
                    assert!(matches!(err, ModError::Manifest(_)), "{extra}: {err}");
                }
            }
        }
        let ok = "[[loot_filters]]\nformat = 'advanced'\npath = 'filters/a.filter'\n\
                  [[reference_panels]]\nid = 'p'\ntitle = 'P'\nfile = 'docs/p.md'";
        assert!(manager(false).register_manifest(manifest(ok), None).is_ok());
    }
}
