//! Sandboxed WebAssembly plugin runtime powered by `wasmi`.
//!
//! Uses a portable Core Wasm ABI that requires no JIT, enforces strict fuel budgets per call so
//! runaway guest loops can never hang the game, and bounds guest linear memory via
//! [`wasmi::StoreLimits`].
//!
//! ## Core Wasm ABI
//!
//! ### Host imports (module `"d2r_host"`)
//! - `register_hook(hook_name_ptr: i32, hook_name_len: i32, phase: i32, priority: i32, callback_id: u32) -> i64`
//!   Returns a positive [`HookHandle`] ID on success, or a negative error code (`-1` invalid memory/UTF-8,
//!   `-2` invalid phase, `-3` runtime unavailable).
//! - `deregister_hook(handle_id: i64) -> i32`
//!   Returns `1` if removed, `0` if not found or not owned by this plugin.
//! - `log(level: i32, ptr: i32, len: i32)`
//!   Logs a UTF-8 message (`0=Error, 1=Warn, 2=Info, 3=Debug`).
//! - `read_asset(path_ptr: i32, path_len: i32, out_ptr: i32, out_cap: i32) -> i32`
//!   If `out_cap == 0`, returns the asset byte length without copying. Otherwise copies up to
//!   `out_cap` bytes into `out_ptr` and returns bytes written (or negative error code).
//!   Negative codes: `-1` asset not found/unreadable, `-2` output buffer too small (or asset length
//!   exceeds `i32::MAX`), `-3` invalid memory/UTF-8.
//! - `host_info(out_ptr: i32, out_cap: i32) -> i32`
//!   Writes the fixed 14-byte host descriptor `[abi=1: u8][side: u8 (0 client, 1 server)]
//!   [caps: u32 LE (the mod's `CAP_*` bitmask)][frame: u64 LE]` and returns `14`. If `out_cap == 0`,
//!   returns `14` without copying. Negative codes: `-2` `out_ptr < 0` or `out_cap` in `1..14`,
//!   `-3` memory write failed. `side` and `frame` are refreshed from the host context on every
//!   inbound call (`d2r_mod_init`, `d2r_mod_on_net_message`, `d2r_mod_on_packet`); hook callbacks see
//!   the value from the most recent refresh.
//! - `read_mod_file(path_ptr: i32, path_len: i32, out_ptr: i32, out_cap: i32) -> i32`
//!   Reads a file relative to this mod's directory using the `read_asset` length protocol: if
//!   `out_cap == 0`, returns the file byte length without copying; otherwise copies the whole file
//!   into `out_ptr` and returns the byte count. The path is UTF-8 (at most 1024 bytes), `/`
//!   separated, and must consist only of plain components: absolute paths, `.`/`..`, backslashes,
//!   `:`, NUL, and empty paths are rejected, as is any path that passes through a symlink
//!   (components are opened without following links; special files never block). Files larger than `16 MiB` are rejected. Negative codes: `-1` no mod
//!   directory, file missing, not a regular file, or unreadable; `-2` output buffer too small;
//!   `-3` invalid memory/UTF-8; `-4` rejected path (absolute, traversal, bad character, or escapes
//!   the mod directory); `-5` file exceeds the `16 MiB` cap.
//! - `dispatch_hook(name_ptr: i32, name_len: i32, payload_ptr: i32, payload_len: i32, out_ptr: i32, out_cap: i32) -> i32`
//!   Emits a custom inter-mod hook (`"mod:<namespace>.<event>"`) with a UTF-8 JSON payload.
//!   If `out_cap == 0`, returns the mutated payload length without copying. Otherwise writes the
//!   mutated JSON bytes into `out_ptr` and returns the byte count (or negative error code:
//!   `-1` invalid memory/UTF-8, `-2` output buffer too small, `-3` memory write failed,
//!   `-4` hook name is not a valid custom `"mod:<namespace>.<event>"` ID, `-5` recursion depth exceeded).
//! - `send_mod_message(target_kind: i32, target_id: u32, channel_id: u32, payload_ptr: i32, payload_len: i32) -> i32`
//!   Sends an outbound `0xEC` mod-channel message. `target_kind`: `0` = single player (`target_id`),
//!   `1` = broadcast, `2` = server. Passing `channel_id == 0` uses this mod's dynamically assigned
//!   channel ID. Returns `0` on success or negative error code (`-1` invalid memory/length,
//!   `-2` invalid target/channel, `-3` no network sender configured, `-4` send failed).
//! - `get_mod_channel_id() -> i32`
//!   Returns this mod's dynamically assigned session channel ID (`1..=65535`), or `0` if unassigned.
//! - `subscribe_packet(dir: i32, opcode: u32) -> i32`
//!   Dynamically subscribes this Wasm mod to decoded D2GS packets for `(dir [0=C2S, 1=S2C], opcode)`
//!   during `d2r_mod_init`. Returns `0` on success or `-1` on invalid arguments.
//! - `set_packet_output(ptr: i32, len: i32) -> i32`
//!   Provides mutated canonical binary packet bytes (`[abi_ver=1][dir][opcode][payload...]`)
//!   during `d2r_mod_on_packet` before returning `2` (`Modify`).
//! - `send_packet(target_kind: i32, target_id: u32, opcode: u32, bin_ptr: i32, bin_len: i32) -> i32`
//!   Injects a canonical binary D2GS packet encoded back to wire bytes via `d2-gs`. Returns `0` on
//!   success or negative error.
//! - `query_monsters_and_corpses(out_ptr: i32, out_cap: i32) -> i32`
//!   Returns the byte length (when `out_cap == 0`) or writes the canonical binary world-unit list
//!   (`[abi_ver=1][count: u16 LE]` + `count` × 24-byte LE [`crate::WorldUnitSnapshot`] records)
//!   into `out_ptr`.
//! - `set_corpse_airborne(unit_id: u32, airborne: i32) -> i32`
//!   Sets (`!= 0`) or clears (`0`) the authoritative airborne state on a dead monster corpse.
//! - `land_corpse(unit_id: u32, target_x: i32, target_y: i32) -> i64`
//!   Snaps `(target_x, target_y)` to the nearest walkable tile, updates the corpse's authoritative
//!   position, clears `airborne`, and returns `((x as u32 as i64) << 32) | (y as u32 as i64)` (or `< 0` on error).
//!
//! ### Guest exports
//! - `memory` (linear memory)
//! - `d2r_mod_alloc(len: i32) -> i32` (allocates `len` bytes in guest linear memory)
//! - `d2r_mod_dealloc(ptr: i32, len: i32)` (optional; called to release host-allocated buffers)
//! - `d2r_mod_init()` (called once when the mod is enabled; typically calls `register_hook`)
//! - `d2r_mod_shutdown()` (optional; called before hooks are deregistered on disable)
//! - `d2r_mod_invoke(callback_id: u32, payload_ptr: i32, payload_len: i32) -> i64`
//!   Return value encoding:
//!   - `0`: payload unchanged, `HookFlow::Continue`
//!   - `-1`: payload unchanged, `HookFlow::Cancel`
//!   - `< -1`: guest error code
//!   - `> 0`: packed `((out_ptr as u64) << 32) | ((cancel_bit << 31) | (out_len & 0x7FFF_FFFF))`
//! - `d2r_mod_on_net_message(sender_id: u32, channel_id: u32, payload_ptr: i32, payload_len: i32) -> i32`
//!   (optional; called when a `0xEC` mod-channel message arrives for this mod; return `>= 0` on
//!   success or negative error code on failure)
//! - `d2r_mod_on_packet(dir: i32, opcode: u32, peer_id: u32, bin_ptr: i32, bin_len: i32) -> i32`
//!   (optional; called on-demand for subscribed opcodes with canonical binary packet bytes;
//!   returns `0` Allow, `1` Block, `2` Modify)

use std::cell::Cell;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use wasmi::{
    Caller, Config, Engine, Extern, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
    TrapCode, TypedFunc,
};

use crate::binary;
use crate::hooks::{
    is_custom_hook_id, HookFlow, HookHandle, HookRegistry, Phase, PluginId, SerializedHookOutcome,
};
use crate::net::{
    ModNetSender, ModNetTarget, ModWorldBridge, OpcodeMask, PacketDirection, PacketVerdict,
    MAX_MOD_MESSAGE_PAYLOAD, MAX_MOD_PACKET_BIN,
};
use crate::plugin::{AssetReader, LogLevel, ModContext, ModLogger, ModPlugin, PluginMetadata};
use crate::{ModError, ModResult};

const MAX_CUSTOM_DISPATCH_DEPTH: u32 = 8;

/// Hard cap on a single `read_mod_file` result.
const MAX_MOD_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MOD_PATH_BYTES: usize = 1024;
const HOST_INFO_ABI: u8 = 1;
const HOST_INFO_LEN: usize = 14;

thread_local! {
    static CUSTOM_DISPATCH_DEPTH: Cell<u32> = const { Cell::new(0) };
}

struct DispatchDepthGuard;

impl DispatchDepthGuard {
    fn enter() -> Option<Self> {
        CUSTOM_DISPATCH_DEPTH.with(|depth| {
            let cur = depth.get();
            if cur >= MAX_CUSTOM_DISPATCH_DEPTH {
                None
            } else {
                depth.set(cur + 1);
                Some(Self)
            }
        })
    }
}

impl Drop for DispatchDepthGuard {
    fn drop(&mut self) {
        CUSTOM_DISPATCH_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

/// Execution limits enforced on every `wasmi` guest mod instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WasmLimits {
    /// Fuel budget granted to `d2r_mod_init()`.
    pub init_fuel: u64,
    /// Fuel budget granted to each `d2r_mod_invoke(...)` callback execution.
    pub fuel_per_call: u64,
    /// Fuel budget granted to `d2r_mod_shutdown()` and `d2r_mod_dealloc(...)` cleanup.
    pub cleanup_fuel: u64,
    /// Maximum linear memory bytes a guest instance may grow to.
    pub max_memory_bytes: usize,
    /// Maximum elements in a Wasm function table.
    pub max_table_elements: usize,
}

impl Default for WasmLimits {
    fn default() -> Self {
        Self {
            init_fuel: 10_000_000,
            fuel_per_call: 5_000_000,
            cleanup_fuel: 250_000,
            max_memory_bytes: 16 * 1024 * 1024,
            max_table_elements: 10_000,
        }
    }
}

impl WasmLimits {
    pub const fn with_init_fuel(mut self, init_fuel: u64) -> Self {
        self.init_fuel = init_fuel;
        self
    }

    pub const fn with_fuel_per_call(mut self, fuel_per_call: u64) -> Self {
        self.fuel_per_call = fuel_per_call;
        self
    }

    pub const fn with_cleanup_fuel(mut self, cleanup_fuel: u64) -> Self {
        self.cleanup_fuel = cleanup_fuel;
        self
    }

    pub const fn with_max_memory_bytes(mut self, max_memory_bytes: usize) -> Self {
        self.max_memory_bytes = max_memory_bytes;
        self
    }
}

struct WasmHostState {
    plugin_id: PluginId,
    hooks: Arc<HookRegistry>,
    asset_reader: Option<Arc<dyn AssetReader>>,
    net_sender: Option<Arc<dyn ModNetSender>>,
    world_bridge: Option<Arc<dyn ModWorldBridge>>,
    c2s_mask: OpcodeMask,
    s2c_mask: OpcodeMask,
    packet_output: Option<Vec<u8>>,
    logger: Arc<dyn ModLogger>,
    mod_dir: Option<PathBuf>,
    side: u8,
    frame: u64,
    capabilities: u32,
    limits: StoreLimits,
    runtime_weak: Weak<Mutex<WasmRuntime>>,
}

struct WasmRuntime {
    plugin_id: PluginId,
    limits: WasmLimits,
    store: Store<WasmHostState>,
    memory: Memory,
    alloc: TypedFunc<i32, i32>,
    dealloc: Option<TypedFunc<(i32, i32), ()>>,
    shutdown: Option<TypedFunc<(), ()>>,
    invoke: Option<TypedFunc<(u32, i32, i32), i64>>,
    on_net_message: Option<TypedFunc<(u32, u32, i32, i32), i32>>,
    on_packet: Option<TypedFunc<(i32, u32, u32, i32, i32), i32>>,
}

impl WasmRuntime {
    fn sync_context(&mut self, ctx: &ModContext) {
        let data = self.store.data_mut();
        if let Some(sender) = ctx.net_sender() {
            data.net_sender = Some(Arc::clone(sender));
        }
        if let Some(bridge) = ctx.world_bridge() {
            data.world_bridge = Some(Arc::clone(bridge));
        }
        data.side = ctx.side();
        data.frame = ctx.frame();
    }

    fn invoke_callback(
        &mut self,
        callback_id: u32,
        payload_json: &[u8],
    ) -> Result<SerializedHookOutcome, String> {
        let Some(invoke) = self.invoke else {
            return Err(format!(
                "wasm mod '{}' registered a hook but does not export 'd2r_mod_invoke'",
                self.plugin_id
            ));
        };
        let payload_len = i32::try_from(payload_json.len())
            .map_err(|_| "hook payload exceeds i32::MAX bytes".to_owned())?;
        if payload_json.len() > self.limits.max_memory_bytes {
            return Err(format!(
                "hook payload ({} bytes) exceeds wasm mod '{}' memory limit ({} bytes)",
                payload_json.len(),
                self.plugin_id,
                self.limits.max_memory_bytes
            ));
        }

        self.store
            .set_fuel(self.limits.fuel_per_call)
            .map_err(|e| format!("failed to set wasm fuel: {e}"))?;

        let in_ptr = self
            .alloc
            .call(&mut self.store, payload_len)
            .map_err(|e| self.format_wasm_error("d2r_mod_alloc", e))?;
        if in_ptr < 0 {
            return Err(format!(
                "wasm mod '{}' d2r_mod_alloc returned negative pointer {in_ptr}",
                self.plugin_id
            ));
        }
        if payload_len > 0 {
            self.memory
                .write(&mut self.store, in_ptr as usize, payload_json)
                .map_err(|e| format!("failed to write payload into wasm memory: {e}"))?;
        }

        let call_res = invoke.call(&mut self.store, (callback_id, in_ptr, payload_len));

        if let Some(dealloc) = self.dealloc {
            let _ = self.store.set_fuel(self.limits.cleanup_fuel);
            let _ = dealloc.call(&mut self.store, (in_ptr, payload_len));
        }

        let ret = call_res.map_err(|e| self.format_wasm_error("d2r_mod_invoke", e))?;

        if ret == 0 {
            return Ok(SerializedHookOutcome::Unchanged(HookFlow::Continue));
        }
        if ret == -1 {
            return Ok(SerializedHookOutcome::Unchanged(HookFlow::Cancel));
        }
        if ret < -1 {
            return Err(format!(
                "wasm mod '{}' callback {callback_id} returned error code {ret}",
                self.plugin_id
            ));
        }

        let raw = ret as u64;
        let out_ptr = (raw >> 32) as usize;
        let len_and_flag = (raw & 0xFFFF_FFFF) as u32;
        let cancel = (len_and_flag & 0x8000_0000) != 0;
        let out_len = (len_and_flag & 0x7FFF_FFFF) as usize;
        if out_len > self.limits.max_memory_bytes {
            return Err(format!(
                "wasm mod '{}' returned oversized payload ({out_len} bytes)",
                self.plugin_id
            ));
        }

        let mut out_buf = vec![0u8; out_len];
        if out_len > 0 {
            self.memory
                .read(&self.store, out_ptr, &mut out_buf)
                .map_err(|e| format!("failed to read return payload from wasm memory: {e}"))?;
        }

        if let Some(dealloc) = self.dealloc {
            let _ = self.store.set_fuel(self.limits.cleanup_fuel);
            let _ = dealloc.call(&mut self.store, (out_ptr as i32, out_len as i32));
        }

        let flow = if cancel {
            HookFlow::Cancel
        } else {
            HookFlow::Continue
        };
        Ok(SerializedHookOutcome::Mutated {
            payload_json: out_buf,
            flow,
        })
    }

    fn invoke_net_message(
        &mut self,
        sender_id: u32,
        channel_id: u16,
        payload: &[u8],
    ) -> ModResult<()> {
        let Some(on_net_message) = self.on_net_message else {
            return Ok(());
        };
        if payload.len() > MAX_MOD_MESSAGE_PAYLOAD || payload.len() > self.limits.max_memory_bytes {
            return Err(ModError::Wasm(format!(
                "net message payload ({} bytes) exceeds limit for wasm mod '{}'",
                payload.len(),
                self.plugin_id
            )));
        }
        let payload_len = i32::try_from(payload.len())
            .map_err(|_| ModError::Wasm("net message payload exceeds i32::MAX".to_owned()))?;
        self.store
            .set_fuel(self.limits.fuel_per_call)
            .map_err(|e| ModError::Wasm(format!("failed to set wasm fuel: {e}")))?;

        let in_ptr = if payload_len > 0 {
            let ptr = self
                .alloc
                .call(&mut self.store, payload_len)
                .map_err(|e| ModError::Wasm(self.format_wasm_error("d2r_mod_alloc", e)))?;
            if ptr < 0 {
                return Err(ModError::Wasm(format!(
                    "wasm mod '{}' d2r_mod_alloc returned negative pointer {ptr}",
                    self.plugin_id
                )));
            }
            self.memory
                .write(&mut self.store, ptr as usize, payload)
                .map_err(|e| ModError::Wasm(format!("failed to write net payload into wasm memory: {e}")))?;
            ptr
        } else {
            0
        };

        let call_res =
            on_net_message.call(&mut self.store, (sender_id, u32::from(channel_id), in_ptr, payload_len));

        if payload_len > 0
            && let Some(dealloc) = self.dealloc
        {
            let _ = self.store.set_fuel(self.limits.cleanup_fuel);
            let _ = dealloc.call(&mut self.store, (in_ptr, payload_len));
        }

        let ret = call_res.map_err(|e| {
            if is_out_of_fuel(&e) {
                ModError::FuelExhausted {
                    mod_id: self.plugin_id.as_str().to_owned(),
                    budget: self.limits.fuel_per_call,
                }
            } else {
                ModError::Wasm(self.format_wasm_error("d2r_mod_on_net_message", e))
            }
        })?;
        if ret < 0 {
            return Err(ModError::Wasm(format!(
                "wasm mod '{}' d2r_mod_on_net_message returned error code {ret}",
                self.plugin_id
            )));
        }
        Ok(())
    }

    fn invoke_on_packet(
        &mut self,
        dir: PacketDirection,
        peer_id: u32,
        opcode: u8,
        packet_bin: &mut Vec<u8>,
    ) -> ModResult<PacketVerdict> {
        let Some(on_packet) = self.on_packet else {
            return Ok(PacketVerdict::Allow);
        };
        if packet_bin.len() > MAX_MOD_PACKET_BIN || packet_bin.len() > self.limits.max_memory_bytes
        {
            return Err(ModError::Wasm(format!(
                "packet binary ({} bytes) exceeds limit for wasm mod '{}'",
                packet_bin.len(),
                self.plugin_id
            )));
        }
        let bin_len = i32::try_from(packet_bin.len())
            .map_err(|_| ModError::Wasm("packet binary exceeds i32::MAX".to_owned()))?;
        self.store.data_mut().packet_output = None;
        self.store
            .set_fuel(self.limits.fuel_per_call)
            .map_err(|e| ModError::Wasm(format!("failed to set wasm fuel: {e}")))?;

        let in_ptr = if bin_len > 0 {
            let ptr = self
                .alloc
                .call(&mut self.store, bin_len)
                .map_err(|e| ModError::Wasm(self.format_wasm_error("d2r_mod_alloc", e)))?;
            if ptr < 0 {
                return Err(ModError::Wasm(format!(
                    "wasm mod '{}' d2r_mod_alloc returned negative pointer {ptr}",
                    self.plugin_id
                )));
            }
            self.memory
                .write(&mut self.store, ptr as usize, packet_bin)
                .map_err(|e| ModError::Wasm(format!("failed to write packet binary into wasm memory: {e}")))?;
            ptr
        } else {
            0
        };

        let call_res = on_packet.call(
            &mut self.store,
            (dir as i32, u32::from(opcode), peer_id, in_ptr, bin_len),
        );

        if bin_len > 0
            && let Some(dealloc) = self.dealloc
        {
            let _ = self.store.set_fuel(self.limits.cleanup_fuel);
            let _ = dealloc.call(&mut self.store, (in_ptr, bin_len));
        }

        let ret = call_res.map_err(|e| {
            if is_out_of_fuel(&e) {
                ModError::FuelExhausted {
                    mod_id: self.plugin_id.as_str().to_owned(),
                    budget: self.limits.fuel_per_call,
                }
            } else {
                ModError::Wasm(self.format_wasm_error("d2r_mod_on_packet", e))
            }
        })?;
        match PacketVerdict::from_abi(ret) {
            Some(PacketVerdict::Allow) => Ok(PacketVerdict::Allow),
            Some(PacketVerdict::Block) => Ok(PacketVerdict::Block),
            Some(PacketVerdict::Modify) => {
                let Some(mutated_bytes) = self.store.data_mut().packet_output.take() else {
                    return Err(ModError::Wasm(format!(
                        "wasm mod '{}' returned Modify without calling set_packet_output",
                        self.plugin_id
                    )));
                };
                *packet_bin = mutated_bytes;
                Ok(PacketVerdict::Modify)
            }
            None => Err(ModError::Wasm(format!(
                "wasm mod '{}' d2r_mod_on_packet returned invalid verdict {ret}",
                self.plugin_id
            ))),
        }
    }

    fn format_wasm_error(&self, fn_name: &str, err: wasmi::Error) -> String {
        if is_out_of_fuel(&err) {
            ModError::FuelExhausted {
                mod_id: self.plugin_id.as_str().to_owned(),
                budget: self.limits.fuel_per_call,
            }
            .to_string()
        } else {
            format!("wasm mod '{}' {fn_name} trapped: {err}", self.plugin_id)
        }
    }
}

fn is_out_of_fuel(err: &wasmi::Error) -> bool {
    if matches!(err.as_trap_code(), Some(TrapCode::OutOfFuel)) {
        return true;
    }
    err.to_string().to_ascii_lowercase().contains("fuel")
}

fn read_guest_bytes(
    caller: &Caller<'_, WasmHostState>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Option<Vec<u8>> {
    if ptr < 0 || len < 0 || (len as usize) > max_len {
        return None;
    }
    let memory = caller.get_export("memory").and_then(Extern::into_memory)?;
    let mut buf = vec![0u8; len as usize];
    if len > 0 {
        memory.read(caller, ptr as usize, &mut buf).ok()?;
    }
    Some(buf)
}

/// Shared `read_asset`-style output protocol: `out_cap == 0` probes the length, otherwise the
/// whole buffer is copied (`-2` if it does not fit, `-3` if the guest write fails).
fn write_out(caller: &mut Caller<'_, WasmHostState>, out_ptr: i32, out_cap: i32, bytes: &[u8]) -> i32 {
    let Ok(len_i32) = i32::try_from(bytes.len()) else {
        return -2;
    };
    if out_cap == 0 {
        return len_i32;
    }
    if out_ptr < 0 || out_cap < len_i32 {
        return -2;
    }
    let Some(memory) = caller.get_export("memory").and_then(Extern::into_memory) else {
        return -3;
    };
    if memory.write(&mut *caller, out_ptr as usize, bytes).is_err() {
        return -3;
    }
    len_i32
}

/// Validates `rel` as a plain forward-slash relative path and opens it under `mod_dir` without
/// following any symlink, returning the file and its length.
fn open_mod_file(mod_dir: Option<&Path>, rel: &str) -> Result<(std::fs::File, u64), i32> {
    let plain = !rel.is_empty()
        && !rel.contains(['\\', '\0', ':'])
        && Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)));
    if !plain {
        return Err(-4);
    }
    let root = mod_dir.ok_or(-1)?;
    let file = open_confined(root, rel)?;
    let meta = file.metadata().map_err(|_| -1)?;
    if !meta.is_file() {
        return Err(-1);
    }
    if meta.len() > MAX_MOD_FILE_BYTES {
        return Err(-5);
    }
    Ok((file, meta.len()))
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
compile_error!("wasm_host confined file opening needs per-OS open(2) flag values for this target");

#[cfg(unix)]
mod confined {
    use std::ffi::{CString, c_char, c_int};
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Component, Path};

    unsafe extern "C" {
        fn openat(dirfd: RawFd, path: *const c_char, flags: c_int, ...) -> c_int;
    }

    const O_RDONLY: c_int = 0;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_NONBLOCK: c_int = 0o4000;
    #[cfg(target_os = "macos")]
    const O_NONBLOCK: c_int = 0x4;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    const O_DIRECTORY: c_int = 0o40000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    const O_DIRECTORY: c_int = 0o200000;
    #[cfg(target_os = "macos")]
    const O_DIRECTORY: c_int = 0x10_0000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    const O_NOFOLLOW: c_int = 0o100000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    const O_NOFOLLOW: c_int = 0o400000;
    #[cfg(target_os = "macos")]
    const O_NOFOLLOW: c_int = 0x100;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_CLOEXEC: c_int = 0o2000000;
    #[cfg(target_os = "macos")]
    const O_CLOEXEC: c_int = 0x100_0000;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const ELOOP: i32 = 40;
    #[cfg(target_os = "macos")]
    const ELOOP: i32 = 62;
    const ENOTDIR: i32 = 20;

    fn openat_nofollow(dir: &OwnedFd, name: &[u8], flags: c_int) -> std::io::Result<OwnedFd> {
        let name = CString::new(name)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        // SAFETY: `dir` is a live descriptor and `name` is a NUL-terminated string that outlives the call.
        let fd = unsafe { openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `openat` returned a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Opens `rel` (validated plain components) under `root` one `openat` step at a time, never
    /// following a symlink; the leaf is opened nonblocking so special files cannot hang the host.
    pub(super) fn open_confined(root: &Path, rel: &str) -> Result<File, i32> {
        let root_fd: OwnedFd = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY | O_NONBLOCK)
            .open(root)
            .map_err(|_| -1)?
            .into();
        let names: Vec<_> = Path::new(rel)
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.as_bytes()),
                _ => None,
            })
            .collect();
        let mut dir = root_fd;
        for (i, name) in names.iter().enumerate() {
            let leaf = i + 1 == names.len();
            let flags = if leaf {
                O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
            } else {
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
            };
            match openat_nofollow(&dir, name, flags) {
                Ok(fd) if leaf => return Ok(File::from(fd)),
                Ok(fd) => dir = fd,
                Err(e) => return Err(classify(root, &names[..=i], leaf, e.raw_os_error())),
            }
        }
        Err(-4)
    }

    // O_DIRECTORY|O_NOFOLLOW reports a symlink as ENOTDIR on Linux, so only the error path re-checks the name.
    fn classify(root: &Path, prefix: &[&[u8]], leaf: bool, errno: Option<i32>) -> i32 {
        match errno {
            Some(ELOOP) => -4,
            Some(ENOTDIR) if !leaf => {
                let mut path = root.to_path_buf();
                path.extend(prefix.iter().map(|n| std::ffi::OsStr::from_bytes(n)));
                match std::fs::symlink_metadata(&path) {
                    Ok(m) if m.file_type().is_symlink() => -4,
                    _ => -1,
                }
            }
            _ => -1,
        }
    }
}

#[cfg(unix)]
use confined::open_confined;

#[cfg(windows)]
fn open_confined(root: &Path, rel: &str) -> Result<std::fs::File, i32> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    let mut path = root.to_path_buf();
    for component in Path::new(rel).components() {
        path.push(component);
        let meta = std::fs::symlink_metadata(&path).map_err(|_| -1)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(-4);
        }
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
        .map_err(|_| -1)?;
    let meta = file.metadata().map_err(|_| -1)?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(-4);
    }
    Ok(file)
}

fn build_engine() -> Engine {
    let mut cfg = Config::default();
    cfg.consume_fuel(true);
    Engine::new(&cfg)
}

/// A sandboxed Core WebAssembly mod executed via `wasmi` and implementing [`ModPlugin`].
pub struct WasmPlugin {
    metadata: PluginMetadata,
    wasm_bytes: Vec<u8>,
    limits: WasmLimits,
    runtime: Option<Arc<Mutex<WasmRuntime>>>,
}

impl WasmPlugin {
    /// Creates a Wasm plugin from raw `.wasm` module bytes.
    pub fn from_bytes(metadata: PluginMetadata, wasm_bytes: Vec<u8>, limits: WasmLimits) -> Self {
        Self {
            metadata,
            wasm_bytes,
            limits,
            runtime: None,
        }
    }

    /// Loads a Wasm plugin from a `.wasm` file on disk.
    pub fn from_file(
        metadata: PluginMetadata,
        wasm_path: &Path,
        limits: WasmLimits,
    ) -> ModResult<Self> {
        let bytes = std::fs::read(wasm_path)?;
        Ok(Self::from_bytes(metadata, bytes, limits))
    }

    /// Returns the configured fuel and memory limits.
    pub fn limits(&self) -> WasmLimits {
        self.limits
    }
}

impl ModPlugin for WasmPlugin {
    fn metadata(&self) -> PluginMetadata {
        self.metadata.clone()
    }

    fn on_enable(&mut self, ctx: &mut ModContext) -> ModResult<()> {
        let engine = build_engine();
        let module = Module::new(&engine, &self.wasm_bytes)
            .map_err(|e| ModError::Wasm(format!("module validation/compile failed: {e}")))?;

        let store_limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.max_memory_bytes)
            .table_elements(self.limits.max_table_elements)
            .instances(1)
            .memories(1)
            .tables(4)
            .build();

        let state = WasmHostState {
            plugin_id: ctx.plugin_id().clone(),
            hooks: Arc::clone(ctx.hooks()),
            asset_reader: ctx.asset_reader().cloned(),
            net_sender: ctx.net_sender().cloned(),
            world_bridge: ctx.world_bridge().cloned(),
            c2s_mask: self.metadata.c2s_opcodes,
            s2c_mask: self.metadata.s2c_opcodes,
            packet_output: None,
            logger: Arc::clone(ctx.logger()),
            mod_dir: ctx.mod_dir().map(Path::to_path_buf),
            side: ctx.side(),
            frame: ctx.frame(),
            capabilities: self.metadata.capabilities,
            limits: store_limits,
            runtime_weak: Weak::new(),
        };

        let mut store = Store::new(&engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(self.limits.init_fuel)
            .map_err(|e| ModError::Wasm(format!("failed to set init fuel: {e}")))?;

        let mut linker = <Linker<WasmHostState>>::new(&engine);

        // Hostcall: register_hook(hook_name_ptr, hook_name_len, phase, priority, callback_id) -> i64
        linker
            .func_wrap(
                "d2r_host",
                "register_hook",
                |caller: Caller<'_, WasmHostState>,
                 name_ptr: i32,
                 name_len: i32,
                 phase_raw: i32,
                 priority: i32,
                 callback_id: u32|
                 -> i64 {
                    let Some(name_bytes) = read_guest_bytes(&caller, name_ptr, name_len, 256)
                    else {
                        return -1;
                    };
                    let Ok(hook_name) = String::from_utf8(name_bytes) else {
                        return -1;
                    };
                    let Some(phase) = Phase::from_abi(phase_raw) else {
                        return -2;
                    };
                    let data = caller.data();
                    let weak = data.runtime_weak.clone();
                    let plugin_id = data.plugin_id.clone();
                    let hooks = Arc::clone(&data.hooks);

                    let handle = hooks.register_serialized(
                        hook_name,
                        plugin_id,
                        phase,
                        priority,
                        move |payload_json| {
                            let Some(rt_arc) = weak.upgrade() else {
                                return Ok(SerializedHookOutcome::Unchanged(HookFlow::Continue));
                            };
                            let mut rt = match rt_arc.try_lock() {
                                Ok(guard) => guard,
                                Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
                                Err(std::sync::TryLockError::WouldBlock) => {
                                    return Err("re-entrant wasm callback invocation rejected".to_owned());
                                }
                            };
                            rt.invoke_callback(callback_id, payload_json)
                        },
                    );
                    handle.raw() as i64
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (register_hook): {e}")))?;

        // Hostcall: deregister_hook(handle_id) -> i32
        linker
            .func_wrap(
                "d2r_host",
                "deregister_hook",
                |caller: Caller<'_, WasmHostState>, handle_raw: i64| -> i32 {
                    if handle_raw <= 0 {
                        return 0;
                    }
                    let Some(handle) = HookHandle::from_raw(handle_raw as u64) else {
                        return 0;
                    };
                    let data = caller.data();
                    if data
                        .hooks
                        .deregister_for_plugin(data.plugin_id.as_str(), handle)
                    {
                        1
                    } else {
                        0
                    }
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (deregister_hook): {e}")))?;

        // Hostcall: log(level, ptr, len)
        linker
            .func_wrap(
                "d2r_host",
                "log",
                |caller: Caller<'_, WasmHostState>, level: i32, ptr: i32, len: i32| {
                    if let Some(bytes) = read_guest_bytes(&caller, ptr, len, 8192) {
                        if let Ok(msg) = String::from_utf8(bytes) {
                            let data = caller.data();
                            data.logger
                                .log(data.plugin_id.as_str(), LogLevel::from_abi(level), &msg);
                        }
                    }
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (log): {e}")))?;

        // Hostcall: read_asset(path_ptr, path_len, out_ptr, out_cap) -> i32
        linker
            .func_wrap(
                "d2r_host",
                "read_asset",
                |mut caller: Caller<'_, WasmHostState>,
                 path_ptr: i32,
                 path_len: i32,
                 out_ptr: i32,
                 out_cap: i32|
                 -> i32 {
                    let Some(path_bytes) = read_guest_bytes(&caller, path_ptr, path_len, 1024)
                    else {
                        return -3;
                    };
                    let Ok(virtual_path) = String::from_utf8(path_bytes) else {
                        return -3;
                    };
                    let Some(reader) = caller.data().asset_reader.clone() else {
                        return -1;
                    };
                    let Ok(asset_bytes) = reader.read_asset(&virtual_path) else {
                        return -1;
                    };
                    write_out(&mut caller, out_ptr, out_cap, &asset_bytes)
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (read_asset): {e}")))?;

        // Hostcall: host_info(out_ptr, out_cap) -> i32
        linker
            .func_wrap(
                "d2r_host",
                "host_info",
                |mut caller: Caller<'_, WasmHostState>, out_ptr: i32, out_cap: i32| -> i32 {
                    let data = caller.data();
                    let mut info = [0u8; HOST_INFO_LEN];
                    info[0] = HOST_INFO_ABI;
                    info[1] = data.side;
                    info[2..6].copy_from_slice(&data.capabilities.to_le_bytes());
                    info[6..14].copy_from_slice(&data.frame.to_le_bytes());
                    write_out(&mut caller, out_ptr, out_cap, &info)
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (host_info): {e}")))?;

        // Hostcall: read_mod_file(path_ptr, path_len, out_ptr, out_cap) -> i32
        linker
            .func_wrap(
                "d2r_host",
                "read_mod_file",
                |mut caller: Caller<'_, WasmHostState>,
                 path_ptr: i32,
                 path_len: i32,
                 out_ptr: i32,
                 out_cap: i32|
                 -> i32 {
                    let Some(path_bytes) =
                        read_guest_bytes(&caller, path_ptr, path_len, MAX_MOD_PATH_BYTES)
                    else {
                        return -3;
                    };
                    let Ok(rel) = String::from_utf8(path_bytes) else {
                        return -3;
                    };
                    let (file, len) = match open_mod_file(caller.data().mod_dir.as_deref(), &rel) {
                        Ok(opened) => opened,
                        Err(code) => return code,
                    };
                    if out_cap == 0 {
                        return len as i32;
                    }
                    if out_ptr < 0 || i64::from(out_cap) < len as i64 {
                        return -2;
                    }
                    let mut bytes = Vec::with_capacity(len as usize);
                    if file
                        .take(MAX_MOD_FILE_BYTES + 1)
                        .read_to_end(&mut bytes)
                        .is_err()
                    {
                        return -1;
                    }
                    if bytes.len() as u64 > MAX_MOD_FILE_BYTES {
                        return -5;
                    }
                    write_out(&mut caller, out_ptr, out_cap, &bytes)
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (read_mod_file): {e}")))?;

        // Hostcall: dispatch_hook(name_ptr, name_len, payload_ptr, payload_len, out_ptr, out_cap) -> i32
        let max_payload_bytes = self.limits.max_memory_bytes;
        linker
            .func_wrap(
                "d2r_host",
                "dispatch_hook",
                move |mut caller: Caller<'_, WasmHostState>,
                      name_ptr: i32,
                      name_len: i32,
                      payload_ptr: i32,
                      payload_len: i32,
                      out_ptr: i32,
                      out_cap: i32|
                      -> i32 {
                    let Some(name_bytes) = read_guest_bytes(&caller, name_ptr, name_len, 256)
                    else {
                        return -1;
                    };
                    let Ok(hook_name) = String::from_utf8(name_bytes) else {
                        return -1;
                    };
                    if !is_custom_hook_id(&hook_name) {
                        return -4;
                    }
                    let Some(mut payload_bytes) =
                        read_guest_bytes(&caller, payload_ptr, payload_len, max_payload_bytes)
                    else {
                        return -1;
                    };
                    let Some(_depth_guard) = DispatchDepthGuard::enter() else {
                        return -5;
                    };
                    let _caller_guard =
                        crate::hooks::enter_dispatch_caller(caller.data().plugin_id.clone());
                    let hooks = Arc::clone(&caller.data().hooks);
                    hooks.dispatch_serialized(&hook_name, &mut payload_bytes);
                    let Ok(len_i32) = i32::try_from(payload_bytes.len()) else {
                        return -2;
                    };
                    if out_cap == 0 {
                        return len_i32;
                    }
                    if out_ptr < 0 || out_cap < len_i32 {
                        return -2;
                    }
                    let Some(memory) = caller.get_export("memory").and_then(Extern::into_memory)
                    else {
                        return -3;
                    };
                    if !payload_bytes.is_empty()
                        && memory
                            .write(&mut caller, out_ptr as usize, &payload_bytes)
                            .is_err()
                    {
                        return -3;
                    }
                    len_i32
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (dispatch_hook): {e}")))?;

        // Hostcall: send_mod_message(target_kind, target_id, channel_id, payload_ptr, payload_len) -> i32
        linker
            .func_wrap(
                "d2r_host",
                "send_mod_message",
                |caller: Caller<'_, WasmHostState>,
                 target_kind: i32,
                 target_id: u32,
                 channel_id: u32,
                 payload_ptr: i32,
                 payload_len: i32|
                 -> i32 {
                    let Some(target) = ModNetTarget::from_wasm_abi(target_kind, target_id) else {
                        return -2;
                    };
                    let Some(payload) =
                        read_guest_bytes(&caller, payload_ptr, payload_len, MAX_MOD_MESSAGE_PAYLOAD)
                    else {
                        return -1;
                    };
                    let data = caller.data();
                    let Some(sender) = data.net_sender.as_ref() else {
                        return -3;
                    };
                    let resolved_channel = if channel_id == 0 {
                        let Some(ch) = sender.channel_for_mod(data.plugin_id.as_str()) else {
                            return -2;
                        };
                        ch
                    } else if let Ok(ch) = u16::try_from(channel_id) {
                        ch
                    } else {
                        return -2;
                    };
                    match sender.send_mod_message(target, resolved_channel, &payload) {
                        Ok(()) => 0,
                        Err(_) => -4,
                    }
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (send_mod_message): {e}")))?;

        // Hostcall: get_mod_channel_id() -> i32
        linker
            .func_wrap(
                "d2r_host",
                "get_mod_channel_id",
                |caller: Caller<'_, WasmHostState>| -> i32 {
                    let data = caller.data();
                    data.net_sender
                        .as_ref()
                        .and_then(|sender| sender.channel_for_mod(data.plugin_id.as_str()))
                        .map_or(0, i32::from)
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (get_mod_channel_id): {e}")))?;

        // Hostcall: subscribe_packet(dir, opcode) -> i32
        linker
            .func_wrap(
                "d2r_host",
                "subscribe_packet",
                |mut caller: Caller<'_, WasmHostState>, dir_raw: i32, opcode: u32| -> i32 {
                    let Some(dir) = PacketDirection::from_abi(dir_raw) else {
                        return -1;
                    };
                    let Ok(op) = u8::try_from(opcode) else {
                        return -1;
                    };
                    match dir {
                        PacketDirection::C2S => caller.data_mut().c2s_mask.set(op),
                        PacketDirection::S2C => caller.data_mut().s2c_mask.set(op),
                    }
                    0
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (subscribe_packet): {e}")))?;

        // Hostcall: set_packet_output(ptr, len) -> i32
        linker
            .func_wrap(
                "d2r_host",
                "set_packet_output",
                |mut caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> i32 {
                    let Some(bytes) = read_guest_bytes(&caller, ptr, len, MAX_MOD_PACKET_BIN)
                    else {
                        return -1;
                    };
                    caller.data_mut().packet_output = Some(bytes);
                    0
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (set_packet_output): {e}")))?;

        // Hostcall: send_packet(target_kind, target_id, opcode, bin_ptr, bin_len) -> i32
        linker
            .func_wrap(
                "d2r_host",
                "send_packet",
                |caller: Caller<'_, WasmHostState>,
                 target_kind: i32,
                 target_id: u32,
                 opcode: u32,
                 bin_ptr: i32,
                 bin_len: i32|
                 -> i32 {
                    let Some(target) = ModNetTarget::from_wasm_abi(target_kind, target_id) else {
                        return -2;
                    };
                    let Ok(op) = u8::try_from(opcode) else {
                        return -2;
                    };
                    let Some(bin_bytes) =
                        read_guest_bytes(&caller, bin_ptr, bin_len, MAX_MOD_PACKET_BIN)
                    else {
                        return -1;
                    };
                    let Some(sender) = caller.data().net_sender.as_ref() else {
                        return -3;
                    };
                    match sender.send_packet(target, op, &bin_bytes) {
                        Ok(()) => 0,
                        Err(_) => -4,
                    }
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (send_packet): {e}")))?;

        // Hostcall: query_monsters_and_corpses(out_ptr, out_cap) -> i32
        linker
            .func_wrap(
                "d2r_host",
                "query_monsters_and_corpses",
                |mut caller: Caller<'_, WasmHostState>, out_ptr: i32, out_cap: i32| -> i32 {
                    let Some(bridge) = caller.data().world_bridge.clone() else {
                        return -1;
                    };
                    let Ok(units) = bridge.query_monsters_and_corpses() else {
                        return -1;
                    };
                    let Ok(bin_bytes) = binary::encode_world_units(&units) else {
                        return -3;
                    };
                    let Ok(len_i32) = i32::try_from(bin_bytes.len()) else {
                        return -2;
                    };
                    if out_cap == 0 {
                        return len_i32;
                    }
                    if out_ptr < 0 || out_cap < len_i32 {
                        return -2;
                    }
                    let Some(memory) = caller.get_export("memory").and_then(Extern::into_memory)
                    else {
                        return -3;
                    };
                    if !bin_bytes.is_empty()
                        && memory
                            .write(&mut caller, out_ptr as usize, &bin_bytes)
                            .is_err()
                    {
                        return -3;
                    }
                    len_i32
                },
            )
            .map_err(|e| {
                ModError::Wasm(format!("linker error (query_monsters_and_corpses): {e}"))
            })?;

        // Hostcall: set_corpse_airborne(unit_id, airborne) -> i32
        linker
            .func_wrap(
                "d2r_host",
                "set_corpse_airborne",
                |caller: Caller<'_, WasmHostState>, unit_id: u32, airborne: i32| -> i32 {
                    let Some(bridge) = caller.data().world_bridge.as_ref() else {
                        return -2;
                    };
                    match bridge.set_corpse_airborne(unit_id, airborne != 0) {
                        Ok(true) => 1,
                        Ok(false) => 0,
                        Err(_) => -3,
                    }
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (set_corpse_airborne): {e}")))?;

        // Hostcall: land_corpse(unit_id, target_x, target_y) -> i64
        linker
            .func_wrap(
                "d2r_host",
                "land_corpse",
                |caller: Caller<'_, WasmHostState>,
                 unit_id: u32,
                 target_x: i32,
                 target_y: i32|
                 -> i64 {
                    let Some(bridge) = caller.data().world_bridge.as_ref() else {
                        return -2;
                    };
                    match bridge.land_corpse(unit_id, target_x, target_y) {
                        Ok(Some((lx, ly))) => {
                            ((i64::from(lx as u32) & 0x7FFF_FFFF) << 32) | i64::from(ly as u32)
                        }
                        Ok(None) => -1,
                        Err(_) => -3,
                    }
                },
            )
            .map_err(|e| ModError::Wasm(format!("linker error (land_corpse): {e}")))?;

        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|e| {
                if is_out_of_fuel(&e) {
                    ModError::FuelExhausted {
                        mod_id: ctx.plugin_id().as_str().to_owned(),
                        budget: self.limits.init_fuel,
                    }
                } else {
                    ModError::Wasm(format!("instantiation failed: {e}"))
                }
            })?;

        let memory = instance
            .get_memory(&store, "memory")
            .ok_or_else(|| ModError::Wasm("guest module must export linear 'memory'".to_owned()))?;
        let alloc = instance
            .get_typed_func::<i32, i32>(&store, "d2r_mod_alloc")
            .map_err(|e| ModError::Wasm(format!("missing/invalid export 'd2r_mod_alloc': {e}")))?;
        let dealloc = instance
            .get_typed_func::<(i32, i32), ()>(&store, "d2r_mod_dealloc")
            .ok();
        let init = instance
            .get_typed_func::<(), ()>(&store, "d2r_mod_init")
            .map_err(|e| ModError::Wasm(format!("missing/invalid export 'd2r_mod_init': {e}")))?;
        let shutdown = instance
            .get_typed_func::<(), ()>(&store, "d2r_mod_shutdown")
            .ok();
        let invoke = instance
            .get_typed_func::<(u32, i32, i32), i64>(&store, "d2r_mod_invoke")
            .ok();
        let on_net_message = instance
            .get_typed_func::<(u32, u32, i32, i32), i32>(&store, "d2r_mod_on_net_message")
            .ok();
        let on_packet = instance
            .get_typed_func::<(i32, u32, u32, i32, i32), i32>(&store, "d2r_mod_on_packet")
            .ok();

        let runtime = Arc::new(Mutex::new(WasmRuntime {
            plugin_id: ctx.plugin_id().clone(),
            limits: self.limits,
            store,
            memory,
            alloc,
            dealloc,
            shutdown,
            invoke,
            on_net_message,
            on_packet,
        }));

        {
            let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.store.data_mut().runtime_weak = Arc::downgrade(&runtime);
            rt.store
                .set_fuel(self.limits.init_fuel)
                .map_err(|e| ModError::Wasm(format!("failed to set init fuel: {e}")))?;
            if let Err(err) = init.call(&mut rt.store, ()) {
                drop(rt);
                // Clean up any partial hook registrations made before the trap.
                ctx.hooks().deregister_plugin(ctx.plugin_id().as_str());
                return Err(if is_out_of_fuel(&err) {
                    ModError::FuelExhausted {
                        mod_id: ctx.plugin_id().as_str().to_owned(),
                        budget: self.limits.init_fuel,
                    }
                } else {
                    ModError::Wasm(format!("d2r_mod_init trapped: {err}"))
                });
            }
        }

        self.runtime = Some(runtime);
        Ok(())
    }

    fn on_disable(&mut self, ctx: &mut ModContext) -> ModResult<()> {
        if let Some(rt_arc) = self.runtime.take() {
            let mut rt = rt_arc.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(shutdown) = rt.shutdown {
                let cleanup_fuel = rt.limits.cleanup_fuel;
                let _ = rt.store.set_fuel(cleanup_fuel);
                let _ = shutdown.call(&mut rt.store, ());
            }
        }
        ctx.hooks().deregister_plugin(ctx.plugin_id().as_str());
        Ok(())
    }

    fn on_net_message(
        &mut self,
        ctx: &mut ModContext,
        sender_id: u32,
        channel_id: u16,
        payload: &[u8],
    ) -> ModResult<()> {
        let Some(rt_arc) = self.runtime.as_ref() else {
            return Ok(());
        };
        let mut rt = rt_arc.lock().unwrap_or_else(|e| e.into_inner());
        rt.sync_context(ctx);
        rt.invoke_net_message(sender_id, channel_id, payload)
    }

    fn subscribed_c2s_opcodes(&self) -> OpcodeMask {
        let mut mask = self.metadata.c2s_opcodes;
        if let Some(rt_arc) = self.runtime.as_ref() {
            let rt = rt_arc.lock().unwrap_or_else(|e| e.into_inner());
            mask = mask.union(rt.store.data().c2s_mask);
        }
        mask
    }

    fn subscribed_s2c_opcodes(&self) -> OpcodeMask {
        let mut mask = self.metadata.s2c_opcodes;
        if let Some(rt_arc) = self.runtime.as_ref() {
            let rt = rt_arc.lock().unwrap_or_else(|e| e.into_inner());
            mask = mask.union(rt.store.data().s2c_mask);
        }
        mask
    }

    fn on_packet(
        &mut self,
        ctx: &mut ModContext,
        dir: PacketDirection,
        peer_id: u32,
        opcode: u8,
        packet_bin: &mut Vec<u8>,
    ) -> ModResult<PacketVerdict> {
        let Some(rt_arc) = self.runtime.as_ref() else {
            return Ok(PacketVerdict::Allow);
        };
        let mut rt = rt_arc.lock().unwrap_or_else(|e| e.into_inner());
        rt.sync_context(ctx);
        rt.invoke_on_packet(dir, peer_id, opcode, packet_bin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::{StderrLogger, CAP_HUD, CAP_TELEMETRY, SIDE_CLIENT, SIDE_SERVER};
    use std::sync::atomic::{AtomicU32, Ordering};

    const RESULT_ADDR: i32 = 0;
    const OUT_ADDR: i32 = 1024;
    const PATH_ADDR: i32 = 4096;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "d2-mod-wasm-host-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn uleb(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let byte = (v & 0x7F) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    fn sleb(out: &mut Vec<u8>, mut v: i32) {
        loop {
            let byte = (v & 0x7F) as u8;
            v >>= 7;
            let done = (v == 0 && byte & 0x40 == 0) || (v == -1 && byte & 0x40 != 0);
            if done {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    fn name(out: &mut Vec<u8>, s: &str) {
        uleb(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    }

    fn section(out: &mut Vec<u8>, id: u8, body: &[u8]) {
        out.push(id);
        uleb(out, body.len() as u32);
        out.extend_from_slice(body);
    }

    /// Body that calls hostcall `func` with `args` and stores its i32 result at `RESULT_ADDR`.
    fn call_and_store(func: u32, args: &[i32]) -> Vec<u8> {
        let mut code = vec![0x41];
        sleb(&mut code, RESULT_ADDR);
        for arg in args {
            code.push(0x41);
            sleb(&mut code, *arg);
        }
        code.push(0x10);
        uleb(&mut code, func);
        code.extend_from_slice(&[0x36, 0x02, 0x00]);
        code
    }

    fn func_body(instrs: &[u8]) -> Vec<u8> {
        let mut body = vec![0x00];
        body.extend_from_slice(instrs);
        body.push(0x0B);
        let mut out = Vec::new();
        uleb(&mut out, body.len() as u32);
        out.extend_from_slice(&body);
        out
    }

    /// Builds a guest whose `d2r_mod_init` calls hostcall `func` (0 = `host_info`,
    /// 1 = `read_mod_file`) with `args`; when `net_host_info` is set, `d2r_mod_on_net_message`
    /// calls `host_info` into `OUT_ADDR` and stores the result at `RESULT_ADDR`.
    fn build_guest(data: &[u8], func: u32, args: &[i32], net_host_info: bool) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();

        // Types: 0 = (i32,i32)->i32, 1 = (i32 x4)->i32, 2 = (i32)->i32, 3 = ()->().
        section(
            &mut wasm,
            1,
            &[
                4, 0x60, 2, 0x7F, 0x7F, 1, 0x7F, 0x60, 4, 0x7F, 0x7F, 0x7F, 0x7F, 1, 0x7F, 0x60,
                1, 0x7F, 1, 0x7F, 0x60, 0, 0,
            ],
        );

        let mut imports = vec![2];
        name(&mut imports, "d2r_host");
        name(&mut imports, "host_info");
        imports.extend_from_slice(&[0x00, 0]);
        name(&mut imports, "d2r_host");
        name(&mut imports, "read_mod_file");
        imports.extend_from_slice(&[0x00, 1]);
        section(&mut wasm, 2, &imports);

        // Funcs: 2 = alloc, 3 = init, 4 = on_net_message.
        section(&mut wasm, 3, &[3, 2, 3, 1]);
        section(&mut wasm, 5, &[1, 0x00, 2]);

        let mut exports = vec![4];
        name(&mut exports, "memory");
        exports.extend_from_slice(&[0x02, 0]);
        name(&mut exports, "d2r_mod_alloc");
        exports.extend_from_slice(&[0x00, 2]);
        name(&mut exports, "d2r_mod_init");
        exports.extend_from_slice(&[0x00, 3]);
        name(&mut exports, "d2r_mod_on_net_message");
        exports.extend_from_slice(&[0x00, 4]);
        section(&mut wasm, 7, &exports);

        let mut alloc = vec![0x41];
        sleb(&mut alloc, 8192);
        let net = if net_host_info {
            let mut code = call_and_store(0, &[OUT_ADDR, HOST_INFO_LEN as i32]);
            code.push(0x41);
            sleb(&mut code, 0);
            code
        } else {
            vec![0x41, 0x00]
        };
        let mut code = vec![3];
        code.extend(func_body(&alloc));
        code.extend(func_body(&call_and_store(func, args)));
        code.extend(func_body(&net));
        section(&mut wasm, 10, &code);

        let mut seg = vec![1, 0x00, 0x41];
        sleb(&mut seg, PATH_ADDR);
        seg.push(0x0B);
        uleb(&mut seg, data.len() as u32);
        seg.extend_from_slice(data);
        section(&mut wasm, 11, &seg);
        wasm
    }

    fn context(mod_dir: Option<&Path>) -> ModContext {
        ModContext::new(
            PluginId::from("probe"),
            Arc::new(HookRegistry::new()),
            None,
            Arc::new(StderrLogger),
            mod_dir.map(Path::to_path_buf),
        )
    }

    fn enable(wasm: Vec<u8>, caps: u32, ctx: &mut ModContext) -> WasmPlugin {
        let mut metadata = PluginMetadata::new("probe", "Probe", "1.0.0");
        metadata.capabilities = caps;
        let mut plugin = WasmPlugin::from_bytes(metadata, wasm, WasmLimits::default());
        plugin.on_enable(ctx).expect("guest enables");
        plugin
    }

    fn memory(plugin: &WasmPlugin, addr: i32, len: usize) -> Vec<u8> {
        let rt = plugin.runtime.as_ref().unwrap().lock().unwrap();
        let mut buf = vec![0u8; len];
        rt.memory.read(&rt.store, addr as usize, &mut buf).unwrap();
        buf
    }

    fn result(plugin: &WasmPlugin) -> i32 {
        i32::from_le_bytes(memory(plugin, RESULT_ADDR, 4).try_into().unwrap())
    }

    fn host_info(out_ptr: i32, out_cap: i32, ctx: &mut ModContext, caps: u32) -> (i32, Vec<u8>) {
        let plugin = enable(build_guest(&[], 0, &[out_ptr, out_cap], false), caps, ctx);
        let out = memory(&plugin, OUT_ADDR, 16);
        (result(&plugin), out)
    }

    fn read_mod_file(mod_dir: Option<&Path>, path: &[u8], out_ptr: i32, out_cap: i32) -> (i32, Vec<u8>) {
        let args = [PATH_ADDR, path.len() as i32, out_ptr, out_cap];
        let mut ctx = context(mod_dir);
        let plugin = enable(build_guest(path, 1, &args, false), 0, &mut ctx);
        let out = memory(&plugin, OUT_ADDR, 64);
        (result(&plugin), out)
    }

    fn mod_tree() -> TempDir {
        let dir = TempDir::new();
        std::fs::create_dir_all(dir.0.join("sub")).unwrap();
        std::fs::write(dir.0.join("sub/data.bin"), b"hello mod file").unwrap();
        dir
    }

    #[test]
    fn host_info_writes_exact_client_descriptor() {
        let mut ctx = context(None).with_side(SIDE_CLIENT).with_frame(0x0102_0304_0506_0708);
        let (ret, out) = host_info(OUT_ADDR, 14, &mut ctx, CAP_HUD | CAP_TELEMETRY);
        assert_eq!(ret, 14);
        let mut expected = vec![1, SIDE_CLIENT];
        expected.extend_from_slice(&(CAP_HUD | CAP_TELEMETRY).to_le_bytes());
        expected.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&out[..14], expected.as_slice());
        assert_eq!(&out[14..], &[0, 0], "no bytes written past 14");
    }

    #[test]
    fn host_info_reports_server_side() {
        let mut ctx = context(None).with_side(SIDE_SERVER).with_frame(77);
        let (ret, out) = host_info(OUT_ADDR, 32, &mut ctx, 0);
        assert_eq!(ret, 14);
        assert_eq!(&out[..2], &[1, SIDE_SERVER]);
        assert_eq!(&out[2..6], &0u32.to_le_bytes());
        assert_eq!(&out[6..14], &77u64.to_le_bytes());
    }

    #[test]
    fn host_info_probe_and_error_codes() {
        let mut ctx = context(None).with_frame(5);
        let (ret, out) = host_info(OUT_ADDR, 0, &mut ctx, CAP_HUD);
        assert_eq!((ret, out.iter().all(|b| *b == 0)), (14, true), "probe copies nothing");
        assert_eq!(host_info(OUT_ADDR, 13, &mut ctx, 0).0, -2, "buffer too small");
        assert_eq!(host_info(-1, 14, &mut ctx, 0).0, -2, "negative pointer");
        assert_eq!(host_info(0x7FFF_0000, 14, &mut ctx, 0).0, -3, "out of bounds write");
    }

    #[test]
    fn host_info_refreshes_side_and_frame_on_inbound_calls() {
        let mut ctx = context(None).with_frame(1);
        let mut plugin = enable(build_guest(&[], 0, &[OUT_ADDR, 14], true), CAP_HUD, &mut ctx);
        ctx.set_side(SIDE_SERVER);
        ctx.set_frame(99);
        plugin.on_net_message(&mut ctx, 1, 1, b"x").unwrap();
        assert_eq!(result(&plugin), 14);
        let out = memory(&plugin, OUT_ADDR, 14);
        assert_eq!(&out[..2], &[1, SIDE_SERVER]);
        assert_eq!(&out[2..6], &CAP_HUD.to_le_bytes());
        assert_eq!(&out[6..14], &99u64.to_le_bytes());
    }

    #[test]
    fn read_mod_file_probes_and_reads_relative_file() {
        let dir = mod_tree();
        let (probe, out) = read_mod_file(Some(&dir.0), b"sub/data.bin", OUT_ADDR, 0);
        assert_eq!(probe, 14);
        assert!(out.iter().all(|b| *b == 0), "probe copies nothing");

        let (read, out) = read_mod_file(Some(&dir.0), b"sub/data.bin", OUT_ADDR, 64);
        assert_eq!(read, 14);
        assert_eq!(&out[..14], b"hello mod file");

        assert_eq!(read_mod_file(Some(&dir.0), b"sub/data.bin", OUT_ADDR, 13).0, -2);
        assert_eq!(read_mod_file(Some(&dir.0), b"sub/data.bin", -1, 64).0, -2);
        assert_eq!(read_mod_file(Some(&dir.0), b"sub/data.bin", 0x7FFF_0000, 64).0, -3);
    }

    #[test]
    fn read_mod_file_rejects_unsafe_paths() {
        let dir = mod_tree();
        let outside = TempDir::new();
        std::fs::write(outside.0.join("secret.txt"), b"secret").unwrap();
        let absolute = outside.0.join("secret.txt").to_string_lossy().into_owned();
        let sibling = format!("../{}/secret.txt", outside.0.file_name().unwrap().to_string_lossy());

        let rejected: [&[u8]; 9] = [
            absolute.as_bytes(),
            sibling.as_bytes(),
            b"../sub/data.bin",
            b"sub/../sub/data.bin",
            b"sub\\data.bin",
            b"./sub/data.bin",
            b"C:data.bin",
            b"sub/data.bin\0",
            b"",
        ];
        for path in rejected {
            assert_eq!(
                read_mod_file(Some(&dir.0), path, OUT_ADDR, 64).0,
                -4,
                "{:?}",
                String::from_utf8_lossy(path)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_mod_file_rejects_symlink_escape() {
        let dir = mod_tree();
        let outside = TempDir::new();
        std::fs::write(outside.0.join("secret.txt"), b"secret").unwrap();
        std::os::unix::fs::symlink(outside.0.join("secret.txt"), dir.0.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(&outside.0, dir.0.join("linkdir")).unwrap();
        assert_eq!(read_mod_file(Some(&dir.0), b"link.txt", OUT_ADDR, 64).0, -4);
        assert_eq!(read_mod_file(Some(&dir.0), b"linkdir/secret.txt", OUT_ADDR, 64).0, -4);
    }

    #[cfg(unix)]
    #[test]
    fn read_mod_file_rejects_internal_symlinks() {
        let dir = mod_tree();
        std::os::unix::fs::symlink("data.bin", dir.0.join("sub/leaf_link")).unwrap();
        std::os::unix::fs::symlink("sub", dir.0.join("dir_link")).unwrap();
        assert_eq!(read_mod_file(Some(&dir.0), b"sub/leaf_link", OUT_ADDR, 64).0, -4);
        assert_eq!(read_mod_file(Some(&dir.0), b"dir_link/data.bin", OUT_ADDR, 64).0, -4);
        assert_eq!(read_mod_file(Some(&dir.0), b"sub/data.bin/x", OUT_ADDR, 64).0, -1, "file as directory");
    }

    #[cfg(unix)]
    #[test]
    fn read_mod_file_does_not_block_on_fifo() {
        use std::ffi::CString;
        unsafe extern "C" {
            fn mkfifo(path: *const std::ffi::c_char, mode: u32) -> i32;
        }
        let dir = mod_tree();
        let fifo = CString::new(dir.0.join("pipe").to_str().unwrap()).unwrap();
        // SAFETY: `fifo` is a valid NUL-terminated path.
        assert_eq!(unsafe { mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let path = dir.0.clone();
        let handle = std::thread::spawn(move || read_mod_file(Some(&path), b"pipe", OUT_ADDR, 64).0);
        let start = std::time::Instant::now();
        while !handle.is_finished() {
            assert!(start.elapsed() < std::time::Duration::from_secs(10), "read_mod_file blocked on FIFO");
            std::thread::yield_now();
        }
        assert_eq!(handle.join().unwrap(), -1);
    }

    #[test]
    fn read_mod_file_reports_missing_and_unusable_inputs() {
        let dir = mod_tree();
        assert_eq!(read_mod_file(Some(&dir.0), b"sub/missing.bin", OUT_ADDR, 64).0, -1);
        assert_eq!(read_mod_file(Some(&dir.0), b"sub", OUT_ADDR, 64).0, -1, "directory");
        assert_eq!(read_mod_file(None, b"sub/data.bin", OUT_ADDR, 64).0, -1, "no mod dir");
        assert_eq!(read_mod_file(Some(&dir.0), &[0xFF, 0xFE], OUT_ADDR, 64).0, -3, "bad UTF-8");
        let long = vec![b'a'; MAX_MOD_PATH_BYTES + 1];
        assert_eq!(read_mod_file(Some(&dir.0), &long, OUT_ADDR, 64).0, -3, "path too long");
    }

    #[test]
    fn read_mod_file_enforces_16_mib_cap() {
        let dir = TempDir::new();
        let at_cap = std::fs::File::create(dir.0.join("at_cap.bin")).unwrap();
        at_cap.set_len(MAX_MOD_FILE_BYTES).unwrap();
        let over = std::fs::File::create(dir.0.join("over.bin")).unwrap();
        over.set_len(MAX_MOD_FILE_BYTES + 1).unwrap();

        assert_eq!(read_mod_file(Some(&dir.0), b"at_cap.bin", OUT_ADDR, 0).0, 16 * 1024 * 1024);
        assert_eq!(read_mod_file(Some(&dir.0), b"over.bin", OUT_ADDR, 0).0, -5);
        assert_eq!(read_mod_file(Some(&dir.0), b"over.bin", OUT_ADDR, 64).0, -5);
    }
}
