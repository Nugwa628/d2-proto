//! Pure `0xEC` mod-channel wire codecs of the stock builtin plugins, shared by the server and the client.
//!
//! Every submodule holds only opcodes, enums, encoders, decoders and golden-byte tests of one builtin; none of them
//! depends on a plugin context, a host or a game world.

pub mod belt_refill;
pub mod combat_telemetry;
pub mod dev_menu;
pub mod pages;
pub mod stash_send;
pub mod stash_tabs;
pub mod vendor_refresh;
