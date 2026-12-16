//! Standalone CLI importer converting offline `05 'RD'` (+ `.d2rl` sidecar) or vanilla D2R v105
//! character saves (`.d2s`) and shared stashes (`.d2i`) into the distinct `DataProfile::D2r34Extended`
//! format. Inputs are strictly read-only and outputs are written atomically.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use d2_save::d2r::{EXTENDED_VERSION, OFFLINE_EXTENDED_VERSION};
use d2_save::offline_import::{
    import_offline_character, import_offline_stash, import_vanilla_character, import_vanilla_stash,
    verify_d2rl_sidecar,
};
use d2_save::save_header::MAGIC;
use d2_save::stash::sections as vanilla_stash_sections;
use d2_tables::{DataProfile, TxtSaveTables};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Auto,
    Character,
    Stash,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceFormat {
    Auto,
    OfflineExtended,
    Vanilla,
}

struct Cli {
    tables: PathBuf,
    vanilla_tables: Option<PathBuf>,
    input: PathBuf,
    output: PathBuf,
    kind: FileKind,
    source: SourceFormat,
    sidecar: Option<PathBuf>,
    require_sidecar: bool,
    no_sidecar: bool,
    force: bool,
}

fn usage() -> &'static str {
    "Usage: d2r_extended_save_import --tables <DIR> --input <FILE> --output <FILE> [OPTIONS]\n\
     \n\
     Converts an offline extended (05 'RD' + optional .d2rl sidecar) or vanilla D2R v105\n\
     character (.d2s) or shared stash (.d2i) into the distinct D2r34Extended save format.\n\
     \n\
     Options:\n\
       --tables <DIR>             Directory containing extended excel tables (or data/global/excel)\n\
       --vanilla-tables <DIR>     Optional vanilla excel table directory for --source vanilla\n\
       --input <FILE>             Input .d2s or .d2i file (read-only)\n\
       --output <FILE>            Destination path (written atomically)\n\
       --kind <auto|character|stash>   Input file kind (default: auto)\n\
       --source <auto|offline-extended|vanilla>  Input bitstream dialect (default: auto)\n\
       --sidecar <FILE>           Explicit .d2rl sidecar path to verify for character saves\n\
       --require-sidecar          Fail if no .d2rl sidecar is present next to the input .d2s\n\
       --no-sidecar               Skip .d2rl sidecar verification even if present\n\
       --force                    Overwrite --output if it already exists\n\
       -h, --help                 Print this help message"
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Option<Cli>, String> {
    let mut it = args.into_iter().skip(1);
    let mut tables = None;
    let mut vanilla_tables = None;
    let mut input = None;
    let mut output = None;
    let mut kind = FileKind::Auto;
    let mut source = SourceFormat::Auto;
    let mut sidecar = None;
    let mut require_sidecar = false;
    let mut no_sidecar = false;
    let mut force = false;

    while let Some(arg) = it.next() {
        let next = |it: &mut std::iter::Skip<_>, flag: &str| -> Result<String, String> {
            it.next().ok_or_else(|| format!("{flag} requires a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--tables" => tables = Some(PathBuf::from(next(&mut it, "--tables")?)),
            "--vanilla-tables" => vanilla_tables = Some(PathBuf::from(next(&mut it, "--vanilla-tables")?)),
            "--input" => input = Some(PathBuf::from(next(&mut it, "--input")?)),
            "--output" => output = Some(PathBuf::from(next(&mut it, "--output")?)),
            "--sidecar" => sidecar = Some(PathBuf::from(next(&mut it, "--sidecar")?)),
            "--require-sidecar" => require_sidecar = true,
            "--no-sidecar" => no_sidecar = true,
            "--force" => force = true,
            "--kind" => {
                kind = match next(&mut it, "--kind")?.as_str() {
                    "auto" => FileKind::Auto,
                    "character" | "d2s" => FileKind::Character,
                    "stash" | "d2i" => FileKind::Stash,
                    other => return Err(format!("unknown --kind {other:?} (expected auto, character, or stash)")),
                };
            }
            "--source" => {
                source = match next(&mut it, "--source")?.as_str() {
                    "auto" => SourceFormat::Auto,
                    "offline-extended" | "05rd" => SourceFormat::OfflineExtended,
                    "vanilla" | "v105" => SourceFormat::Vanilla,
                    other => {
                        return Err(format!(
                            "unknown --source {other:?} (expected auto, offline-extended, or vanilla)"
                        ));
                    }
                };
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if require_sidecar && no_sidecar {
        return Err("--require-sidecar and --no-sidecar cannot be combined".into());
    }
    let tables = tables.ok_or_else(|| "--tables <DIR> is required".to_string())?;
    let input = input.ok_or_else(|| "--input <FILE> is required".to_string())?;
    let output = output.ok_or_else(|| "--output <FILE> is required".to_string())?;
    Ok(Some(Cli { tables, vanilla_tables, input, output, kind, source, sidecar, require_sidecar, no_sidecar, force }))
}

fn detect_kind(path: &Path, bytes: &[u8]) -> Result<FileKind, String> {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("d2i") {
            return Ok(FileKind::Stash);
        }
        if ext.eq_ignore_ascii_case("d2s") {
            return Ok(FileKind::Character);
        }
    }
    if bytes.len() >= 12 && bytes[..4] == MAGIC {
        let word = u32::from_le_bytes(bytes[4..8].try_into().expect("4 bytes"));
        if word <= 15 {
            return Ok(FileKind::Stash);
        }
        return Ok(FileKind::Character);
    }
    Err("cannot infer file kind; pass --kind character or --kind stash".into())
}

fn resolve_and_check_output(
    output: &Path,
    protected: &[(PathBuf, &'static str)],
    create_parent: bool,
) -> Result<PathBuf, String> {
    let file_name = output
        .file_name()
        .ok_or_else(|| format!("invalid output path {}", output.display()))?;
    let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    if create_parent {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let resolved = if parent.exists() {
        let canon_parent = fs::canonicalize(parent).map_err(|e| format!("resolve {}: {e}", parent.display()))?;
        canon_parent.join(file_name)
    } else {
        output.to_path_buf()
    };
    let resolved_target = if resolved.exists() {
        Some(fs::canonicalize(&resolved).map_err(|e| format!("resolve {}: {e}", resolved.display()))?)
    } else {
        None
    };
    for (canon, msg) in protected {
        if resolved == *canon || resolved_target.as_deref() == Some(canon.as_path()) {
            return Err((*msg).into());
        }
    }
    Ok(resolved)
}

fn create_unique_temp(parent: &Path, file_name: &str) -> io::Result<(PathBuf, fs::File)> {
    let pid = std::process::id();
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    for attempt in 0..64u64 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = (nanos as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ seq.wrapping_add(attempt);
        let candidate = parent.join(format!(".{file_name}.tmp.{pid}.{nonce:016x}"));
        match OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "failed to allocate unique temporary file"))
}

fn atomic_write(output: &Path, bytes: &[u8], force: bool) -> Result<(), String> {
    if !force && output.symlink_metadata().is_ok() {
        return Err(format!("output {} already exists (pass --force to overwrite)", output.display()));
    }
    let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    let file_name = output.file_name().and_then(|n| n.to_str()).unwrap_or("output");
    let (tmp_path, mut file) =
        create_unique_temp(parent, file_name).map_err(|e| format!("create temp file in {}: {e}", parent.display()))?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write {}: {e}", tmp_path.display()));
    }
    if force {
        if let Err(e) = fs::rename(&tmp_path, output) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("rename {} -> {}: {e}", tmp_path.display(), output.display()));
        }
    } else {
        match fs::hard_link(&tmp_path, output) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("output {} already exists (pass --force to overwrite)", output.display()));
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("publish {} -> {}: {e}", tmp_path.display(), output.display()));
            }
        }
    }
    Ok(())
}

fn load_tables(dir: &Path, profile: DataProfile) -> Result<TxtSaveTables, String> {
    TxtSaveTables::load_d2r_with_profile(dir, profile)
        .or_else(|_| {
            // Fall back to explicit-ID loader when tables include an explicit ID column.
            let excel = dir.join("data/global/excel");
            let excel_dir = if excel.is_dir() { excel } else { dir.to_path_buf() };
            let read = |name: &str| -> Result<d2_tables::table::Table, String> {
                let p = excel_dir.join(name);
                let data = fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
                Ok(d2_tables::table::Table::parse(name, &data))
            };
            Ok::<_, String>(TxtSaveTables::from_tables_with_profile(
                &read("itemstatcost.txt")?,
                &read("itemtypes.txt")?,
                [&read("weapons.txt")?, &read("armor.txt")?, &read("misc.txt")?],
                profile,
            ))
        })
        .map_err(|e| format!("load tables from {}: {e}", dir.display()))
}

fn run(cli: Cli) -> Result<(), String> {
    let input_canon = fs::canonicalize(&cli.input).map_err(|e| format!("read {}: {e}", cli.input.display()))?;
    let mut protected: Vec<(PathBuf, &'static str)> = vec![(
        input_canon,
        "refusing to overwrite --input in place; choose a distinct --output path",
    )];
    let _ = resolve_and_check_output(&cli.output, &protected, false)?;
    let bytes = fs::read(&cli.input).map_err(|e| format!("read {}: {e}", cli.input.display()))?;
    let tables = load_tables(&cli.tables, DataProfile::D2r34Extended)?;
    let vanilla_tables = match &cli.vanilla_tables {
        Some(dir) => Some(load_tables(dir, DataProfile::D2r34Vanilla)?),
        None => None,
    };

    let kind = match cli.kind {
        FileKind::Auto => detect_kind(&cli.input, &bytes)?,
        explicit => explicit,
    };

    let converted = match kind {
        FileKind::Character => {
            if bytes.len() < 8 || bytes[..4] != MAGIC {
                return Err("input is not a valid .d2s character save".into());
            }
            let version = u32::from_le_bytes(bytes[4..8].try_into().expect("4 bytes"));
            if version == EXTENDED_VERSION {
                return Err("input save is already in D2r34Extended format".into());
            }
            let effective_source = match cli.source {
                SourceFormat::Auto => {
                    if version == OFFLINE_EXTENDED_VERSION {
                        SourceFormat::OfflineExtended
                    } else {
                        SourceFormat::Vanilla
                    }
                }
                explicit => explicit,
            };
            let sidecar_path = cli.sidecar.clone().unwrap_or_else(|| cli.input.with_extension("d2rl"));
            if sidecar_path.exists() {
                let sidecar_canon =
                    fs::canonicalize(&sidecar_path).map_err(|e| format!("read {}: {e}", sidecar_path.display()))?;
                protected.push((
                    sidecar_canon,
                    "refusing to overwrite paired .d2rl sidecar; choose a distinct --output path",
                ));
                let _ = resolve_and_check_output(&cli.output, &protected, false)?;
            }
            if effective_source == SourceFormat::OfflineExtended && !cli.no_sidecar {
                if sidecar_path.exists() {
                    let sidecar_bytes =
                        fs::read(&sidecar_path).map_err(|e| format!("read {}: {e}", sidecar_path.display()))?;
                    verify_d2rl_sidecar(&bytes, &sidecar_bytes).map_err(|e| e.to_string())?;
                } else if cli.require_sidecar || cli.sidecar.is_some() {
                    return Err(format!("missing required sidecar {}", sidecar_path.display()));
                }
            }
            match effective_source {
                SourceFormat::OfflineExtended => import_offline_character(&bytes, &tables),
                SourceFormat::Vanilla => {
                    let vt = vanilla_tables.as_ref().ok_or_else(|| {
                        "--source vanilla requires --vanilla-tables <DIR> (extended tables cannot decode vanilla saves)"
                            .to_string()
                    })?;
                    import_vanilla_character(&bytes, vt, &tables)
                }
                SourceFormat::Auto => unreachable!(),
            }
            .map_err(|e| e.to_string())?
        }
        FileKind::Stash => match cli.source {
            SourceFormat::OfflineExtended => import_offline_stash(&bytes, &tables).map_err(|e| e.to_string())?,
            SourceFormat::Vanilla => {
                let vt = vanilla_tables.as_ref().ok_or_else(|| {
                    "--source vanilla requires --vanilla-tables <DIR> (extended tables cannot decode vanilla stashes)"
                        .to_string()
                })?;
                import_vanilla_stash(&bytes, vt, &tables).map_err(|e| e.to_string())?
            }
            SourceFormat::Auto => {
                let offline_res = import_offline_stash(&bytes, &tables);
                let vanilla_struct_ok = vanilla_stash_sections(&bytes).is_ok();
                match (&vanilla_tables, offline_res) {
                    (Some(vt), Ok(off_bytes)) => {
                        if import_vanilla_stash(&bytes, vt, &tables).is_ok() {
                            return Err(
                                "stash dialect is ambiguous (valid as both offline-extended and vanilla); pass --source offline-extended or --source vanilla"
                                    .into(),
                            );
                        }
                        off_bytes
                    }
                    (Some(vt), Err(off_err)) => match import_vanilla_stash(&bytes, vt, &tables) {
                        Ok(van_bytes) => van_bytes,
                        Err(van_err) => {
                            return Err(format!(
                                "stash failed both offline-extended ({off_err}) and vanilla ({van_err}) decoding"
                            ));
                        }
                    },
                    (None, Ok(off_bytes)) => {
                        if vanilla_struct_ok {
                            return Err(
                                "stash matches vanilla v105 layout; pass --source offline-extended or --source vanilla --vanilla-tables <DIR>"
                                    .into(),
                            );
                        }
                        off_bytes
                    }
                    (None, Err(off_err)) => {
                        if vanilla_struct_ok {
                            return Err(
                                "stash matches vanilla v105 layout; pass --source vanilla --vanilla-tables <DIR>".into(),
                            );
                        }
                        return Err(off_err.to_string());
                    }
                }
            }
        },
        FileKind::Auto => unreachable!(),
    };

    let resolved_output = resolve_and_check_output(&cli.output, &protected, true)?;
    atomic_write(&resolved_output, &converted, cli.force)?;
    println!("imported {} -> {} ({} bytes)", cli.input.display(), resolved_output.display(), converted.len());
    Ok(())
}

fn main() -> ExitCode {
    match parse_args(env::args()) {
        Ok(None) => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        Ok(Some(cli)) => match run(cli) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("error: {e}\n\n{}", usage());
            ExitCode::from(2)
        }
    }
}
