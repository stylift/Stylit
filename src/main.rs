//! Stylit: Luau compiler, virtualized emitter and parity oracle.

mod ast;
mod cli;
mod base85;
mod bootflow;
mod antitamper;
mod core2;
mod crypto;
mod constants;
mod codec;
mod cff;
mod base91;
mod cacheplan;
mod comment_structures;
mod config;
mod compact;
mod debugmap;
mod emit;
mod envguard;
mod execution;
mod guestenv;
mod ir;
mod intense;
mod lexer;
mod lower;
mod lz4;
mod lifetime;
mod macros;
mod native;
mod source_native;
mod numeric;
mod numeric_fold;
mod output_syntax;
mod package;
mod parser;
mod pretty;
mod protect;
mod report;
mod reach;
mod rootlayout;
mod style;
mod token;
mod transport;
mod stages;
mod synth;
mod structure_key;
mod string_join;
mod vm_ref;

use std::time::{SystemTime, UNIX_EPOCH};

use std::{env, fs, process};

pub(crate) const PRODUCT_NAME:&str="Stylit";
pub(crate) const PRODUCT_VERSION:&str=env!("CARGO_PKG_VERSION");

fn main() {
    if let Err(message) = native::invoke(|()| run(), ()) {
        eprintln!("error: {message}");
        process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = cli::parse(env::args().collect())?;
    match args.get(1).map(String::as_str) {
        Some("--version" | "-V") => {
            println!("{PRODUCT_NAME} v{PRODUCT_VERSION}");
            Ok(())
        }
        Some("--help" | "-h") => {
            println!("{}",if args.get(2).is_some_and(|s|s=="legacy") {cli::legacy_usage()}else{usage()});
            Ok(())
        }
        Some("--dump-tokens") => {
            let path = args.get(2).ok_or("usage: stylit --dump-tokens <file.luau>")?;
            let source = fs::read_to_string(path).map_err(|e| e.to_string())?;
            let tokens = native::invoke(lexer::lex, source.as_str()).map_err(|e| e.to_string())?;
            for token in &tokens {
                println!("{:>4}: {:?}", token.line, token.tok);
            }
            println!("({} tokens)", tokens.len());
            Ok(())
        }
        Some("--dump-ast") => {
            let path = args.get(2).ok_or("usage: stylit --dump-ast <file.luau>")?;
            let source = fs::read_to_string(path).map_err(|e| e.to_string())?;
            let block = native::invoke(parser::parse, source.as_str())?;
            println!("{block:#?}");
            Ok(())
        }
        Some("--dump-ir") => {
            let path = args.get(2).ok_or("usage: stylit --dump-ir <file.luau>")?;
            let source = fs::read_to_string(path).map_err(|e| e.to_string())?;
            let block = native::invoke(parser::parse, source.as_str())?;
            let proto = native::invoke(lower::lower, &block)?;
            println!("{proto:#?}");
            Ok(())
        }
        Some("--run-ref") => {
            // Execute through the reference interpreter (debugging / parity oracle).
            let path = args.get(2).ok_or("usage: stylit --run-ref <file.luau>")?;
            let source = fs::read_to_string(path).map_err(|e| e.to_string())?;
            let block = native::invoke(parser::parse, source.as_str())?;
            let proto = native::invoke(lower::lower, &block)?;
            for line in native::invoke(vm_ref::run, &proto)? {
                println!("{line}");
            }
            Ok(())
        }
        Some(input) if !input.starts_with("--") => {
            // Positional build command, validated before source loading.
            let output = args.get(2).ok_or(
                "usage: stylit <input.luau> <output.luau> [OPTIONS]",
            )?;
            let raw = fs::read_to_string(input).map_err(|e| e.to_string())?;
            string_join::validate_guest(&raw)?;
            let native_policy=report::NativePolicy::parse(&args)?;
            let legacy = args.iter().any(|a| a == "--legacy");
            let preset=config::Preset::parse(&args)?;
            let intense=args.iter().any(|a|a=="--intense-vm-structure");
            let compact=args.iter().any(|a|a=="--compact");
            let cff=crate::cff::Options::parse(&args)?;
            let modern=output_syntax::enabled(&args)?;
            let comment_structures=args.iter().any(|a|a=="--comment-structures");
            let debug_path=args.iter().position(|a|a=="--debug-map").map(|i|args.get(i+1).filter(|p|!p.starts_with("--")).ok_or("--debug-map requires a path")).transpose()?;
            let antitamper = !args.iter().any(|a| a == "--no-antitamper");
            // Seed is derived from the raw program (stable, independent of the
            // anti-tamper script), so obfuscation remains reproducible.
            let seed = parse_seed(&args, &raw)?;
            let keys = if args.iter().any(|a| a == "--test-deterministic-crypto") {
                if !args.iter().any(|a| a == "--seed") {
                    return Err("--test-deterministic-crypto requires an explicit --seed; never distribute test builds".into());
                }
                eprintln!("WARNING: deterministic test cryptography enabled; DO NOT DISTRIBUTE this build");
                crypto::BuildKeys::deterministic_test(seed)
            } else {
                crypto::BuildKeys::generate()?
            };
            let mut block = if debug_path.is_some() {native::invoke(parser::parse_located,raw.as_str())?} else {native::invoke(parser::parse, raw.as_str())?};
            let mut hooks=macros::extract_build_hooks(&mut block)?;
            let payload_path=args.iter().position(|a|a=="--payload-output").map(|i|args.get(i+1).filter(|p|!p.starts_with("--")).ok_or("--payload-output requires a path")).transpose()?;
            if payload_path.is_some() && hooks.receiver.is_none() {return Err("--payload-output requires LF_PAYLOAD_LOADER(function() ... end)".into());}
            let virtualize_user_exemptions=args.iter().any(|a|a=="--virtualize-user-exemptions");
            let virtualized_user_factories=if virtualize_user_exemptions {macros::virtualize_user_exemptions(&mut block)} else {0};
            for f in hooks.checks.iter_mut().chain(hooks.receiver.iter_mut()) {
                if virtualize_user_exemptions {macros::virtualize_user_exemptions(&mut f.body);}
            }
            macros::protect_native_literals(&mut block)?;
            // Anti-deobf AST passes (behavior-neutral) run before lowering.
            if preset!=config::Preset::Fast {
                protect::invert_branches(&mut block, seed);
                if !compact {protect::opaque_predicates(&mut block, seed);}
            }
            protect::harden_protected_ast(&mut block, seed);
            let mut proto = native::invoke(lower::lower, &block)?;
            native_policy.check(proto.raw_packs.len(),0)?;
            // Remove proven-unreachable source blocks before obfuscation expands
            // them. Repeat after rewriting to prune newly stranded code/slots.
            reach::prune(&mut proto);
            // Convert every boolean literal load to an encrypted per-site constant in VM2.
            protect::encrypt_booleans(&mut proto);
            // Fuse common sequences into custom bytecode super-instructions (Move2, AddK/SubK/MulK/DivK, GetIndexK)
            // BEFORE scalar cleanup so ClearScalars does not split fusible pairs or wipe unused temps.
            for _ in 0..3 {protect::fuse_custom_ops(&mut proto);}
            // Compact compiler-level bytecode obfuscation (cold integer constant splitting + register permutation).
            if preset!=config::Preset::Fast {
                if !compact {protect::split_cold_int_consts(&mut proto, seed);}
                protect::shuffle_registers(&mut proto, seed);
            }
            lifetime::release_dead_scalars(&mut proto);
            // Maximum-obfuscation layered hardening for LF_PROTECT_VIRTUALIZE prototypes.
            protect::harden_protected_protos(&mut proto, seed);
            // Internal bytecode-level encrypt/decrypt for LF_ENCSTR and LF_ENCNUM constants.
            protect::encrypt_macro_consts_in_bytecode(&mut proto, seed);
            // Default application CFF; --no-cff provides an explicit opt-out.
            if cff.enabled {
                protect::flatten_cff(&mut proto, seed,cff.heavy);
            }
            // Post-compile hardcore block shuffle + structurally valid decoy islands.
            // When CFF is already enabled, flatten_cff already shuffles every basic block
            // and routes every branch via BranchData; skip redundant insert_junk block splitting
            // and keep LoadFlow opaque jump trampolines + decoy islands via trampoline_cold_jmps.
            if !compact && preset==config::Preset::Hardened {
                if !cff.enabled {
                    protect::insert_junk(&mut proto, seed);
                }
                protect::trampoline_cold_jmps(&mut proto, seed);
            } else if !compact && preset==config::Preset::Balanced && !cff.enabled {
                protect::insert_junk_window(&mut proto, seed, 14, 11);
            }
            // Zero-overhead post-shuffle bytecode obfuscation (IR branch inversion + constant pool permutation).
            if preset!=config::Preset::Fast {
                protect::invert_ir_branches(&mut proto, seed);
                protect::shuffle_consts(&mut proto, seed);
            }
            reach::prune(&mut proto);
            package::preflight(&proto)?;
            let roblox = args.iter().any(|a| a == "--roblox");
            // Both execution targets use buffer payload readers. Roblox also
            // decrypts application strings directly from payload-buffer slices.
            let core2_roblox = matches!(
                args.iter()
                    .position(|a| a == "--target")
                    .and_then(|p| args.get(p + 1))
                    .map(String::as_str),
                Some("roblox")
            );
            let roblox=core2_roblox || roblox;
            let roblox_const=args.iter().any(|a|a=="--roblox-const");
            let _ = roblox_const;
            let ascii_art = load_ascii_art(&args)?;
            let anti_packs=if antitamper {antitamper::native_factory_count_for(roblox)?} else {0};
            let boot_packs=antitamper::native_factory_count_for_hooks(roblox,antitamper,&hooks)?;
            let custom_boot_packs=boot_packs.saturating_sub(anti_packs);
            native_policy.check(proto.raw_packs.len()+boot_packs,anti_packs)?;
            // Single-boot Format 10 pipeline:
            //   VM1 (marked anti-tamper -> four numeric key words + Vm3Env)
            //   VM2 (key-checked constant service; string results are hex)
            //   VM3 (VM1 key opens payload directly; calls VM2 then decodes hex)
            let (body,server_payload,syntax)=native::invoke(
                |(proto,seed,target,keys,enabled,preset,art,hooks,intense,modern)|core2::emit_build_modern_options(proto,seed,target,keys,enabled,preset,art,hooks,intense,modern),
                (&proto,seed,roblox,&keys,antitamper,preset,ascii_art.as_slice(),&hooks,intense,modern),
            )?;
            // The default emitter keeps runtime literals compact; legacy styling
            // remains available for compatibility with the earlier appearance.
            let multiline = args.iter().any(|a| a == "--multiline");
            let body = if multiline { body } else { emit::minify(&body) };
            let body = if legacy && !multiline {
                emit::style_integer_literals(&body, seed, false)
            } else {
                body
            };
            // Optional output syntax changes no runtime protection statements.
            // Preserve the established scalar-const spelling in both modes.
            // The modern flag controls added while bindings and helper hints.
            let body=parser::const_scalar_declarations(&body)?;
            let body = if multiline { body } else { emit::compact_spaces(&body, seed) };
            // Last source pass: comments must survive minification and never
            // enter the encrypted VM1/VM2/VM3 payload sections.
            let (body,comment_count)=if comment_structures {comment_structures::apply(&body,seed)?} else {(body,0)};
            let mode = if keys.deterministic_test { " TEST ONLY: deterministic cryptography; DO NOT DISTRIBUTE" } else { "" };
            let out = format!("-- this file was protected with {PRODUCT_NAME} v{PRODUCT_VERSION}{mode}\n\n{body}");
            if args.iter().any(|a| a == "--lint-style") {
                let repeated = style::repeated_shapes(&out, 12);
                if repeated.is_empty() {
                    eprintln!("lint-style: ok (no line shape repeats > 12)");
                } else {
                    eprintln!("lint-style: {} over-repeated line shape(s):", repeated.len());
                    for (count, shape) in repeated.iter().take(8) {
                        let shape = if shape.len() > 100 { &shape[..100] } else { shape };
                        eprintln!("  {count:>4}x  {shape}");
                    }
                }
            }
            let report_path=format!("{output}.security.json");
            report::paths(input,output,&report_path)?;
            if let Some(path)=debug_path {report::paths(input,output,path)?;report::paths(&report_path,output,path)?;}
            let payload_file=server_payload.as_ref().map(|_|payload_path.cloned().unwrap_or_else(||format!("{output}.payload")));
            if let Some(path)=&payload_file {
                report::paths(input,output,path)?;report::paths(&report_path,output,path)?;
                if let Some(debug)=debug_path {report::paths(debug,output,path)?;}
            }
            let debug_map=if debug_path.is_some() {Some(debugmap::json(&proto,seed,roblox,antitamper,preset,input)?)} else {None};
            let target=if roblox {"roblox"} else {"sandbox"};
            let inventory=report::json(&proto,&keys,seed,target,antitamper,anti_packs,custom_boot_packs,native_policy,&out,virtualize_user_exemptions,virtualized_user_factories);
            let inventory=inventory.replacen("{\n",&format!("{{\n  \"modern_syntax\":{modern},\n  \"modern_loop_bindings\":{},\n  \"modern_fused_loop_bindings\":{},\n  \"modern_const_loop_bindings\":{},\n  \"modern_native_attributes\":{},\n  \"modern_noinline_attributes\":{},\n  \"modern_attribute_scope\":\"root-helpers; VM1-descendants; boot; boot-helpers; excludes-main-VM-and-payload-functions\",\n",syntax.loop_bindings,syntax.fused_loop_bindings,syntax.const_loop_bindings,syntax.native_attributes,syntax.noinline_attributes),1);
            let inventory=inventory.replacen("{\n",&format!("{{\n  \"comment_structures\":{comment_structures},\n  \"structure_comment_count\":{comment_count},\n"),1);
            let inventory=inventory.replacen("{\n",&format!("{{\n  \"compact\":{compact},\n  \"preset\":\"{}\",\n  \"roblox_const_opt_in\":{roblox_const},\n",preset.name()),1);
            let inventory=inventory.replacen("{\n",&format!("{{\n  \"custom_boot_native_factories\":{custom_boot_packs},\n  \"custom_anti_tamper_count\":{},\n  \"custom_checks_run_when_builtin_checks_disabled\":true,\n  \"external_payload\":{},\n  \"payload_receiver_backend\":\"VM1-boot-interpreter; reachable-opcodes-only\",\n  \"macro_constant_layer\":\"LF_ENCSTR:FIPS-197-AES-128-CTR+XTEA-CTR; LF_ENCNUM:domain-separated-XTEA-CTR; no-macro-value-cache\",\n  \"server_payload_sha256\":{},\n",hooks.checks.len(),server_payload.is_some(),server_payload.as_ref().map(|s|{use sha2::Digest;format!("\"{}\"",sha2::Sha256::digest(s.as_bytes()).iter().map(|b|format!("{b:02x}")).collect::<String>())}).unwrap_or_else(||"null".into())),1);
            let inventory=inventory.replacen("{\n",&format!("{{\n  \"intense_vm_structure\":{intense},\n  \"intense_routing_stages\":{},\n  \"ascii_art_bytes\":{},\n  \"ascii_art_storage\":\"VM1-first-base64-decode-raw-prefix-stripped-before-decrypt; VM3-domain-separated-cipher-prefix-private-frozen-cell\",\n",if intense{3}else{0},ascii_art.len()),1);
            let inventory=inventory.replacen("{\n",&format!("{{\n  \"intense_operand_cache\":{},\n",if intense{"\"frozen-additively-masked-instruction-snapshots; live-opcode-word-checked\""}else{"null"}),1);
            let inventory=if hooks.receiver.is_some() {inventory.replace("VM1-boot-interpreter; reachable-opcodes-only","VM1-with-main-VM3-codec; ordinary-constant-cache-policy; scoped-environment-protection; explicit-LF_PROTECT_VIRTUALIZE-only")}else{inventory};
            let inventory=if server_payload.is_some() {inventory.replace("root-single-string-shuffled","root-VM1-VM2; external-VM3").replace("\"payload_section_count\":3","\"payload_section_count\":2").replace("\"payload_section_count\":4","\"payload_section_count\":3")}else{inventory};
            fs::write(output, out).map_err(|e| e.to_string())?;
            fs::write(&report_path,inventory).map_err(|e|format!("cannot write security build report: {e}"))?;
            if let (Some(path),Some(payload))=(&payload_file,server_payload) {fs::write(path,payload).map_err(|e|format!("cannot write server payload: {e}"))?;println!("server payload: {path}");}
            if let (Some(path),Some(map))=(debug_path,debug_map) {fs::write(path,map).map_err(|e|format!("cannot write authorized debug map: {e}"))?;}
            let build_id=keys.build_id.iter().map(|byte|format!("{byte:02x}")).collect::<String>();
            println!("wrote {output} (seed {seed}, build {build_id})");
            println!("security report: {report_path}; {} native factory exemption(s), including {anti_packs} anti-tamper",proto.raw_packs.len()+boot_packs);
            if virtualized_user_factories>0 {
                println!("virtualized {virtualized_user_factories} user-requested native exemptions; anti-tamper exemptions unchanged");
            }
            Ok(())
        }
        _ => Err(usage()),
    }
}

fn usage()->String {
    cli::usage()
}

fn load_ascii_art(args: &[String]) -> Result<Vec<u8>, String> {
    let raw = if let Some(pos) = args.iter().position(|a| a == "--ascii-art") {
        let path = args.get(pos + 1).ok_or("--ascii-art requires a file path")?;
        fs::read(path).map_err(|e| format!("cannot read --ascii-art file {path}: {e}"))?
    } else if std::path::Path::new("src/assets/art.txt").exists() {
        fs::read("src/assets/art.txt").map_err(|e| format!("cannot read src/assets/art.txt: {e}"))?
    } else if let Some(exe_art) = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("src/assets/art.txt")))
        .filter(|p| p.exists())
    {
        fs::read(&exe_art).map_err(|e| format!("cannot read {}: {e}", exe_art.display()))?
    } else {
        include_bytes!("assets/art.txt").to_vec()
    };
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut art = Vec::with_capacity(raw.len() + 2);
    if !raw.starts_with(b"\n") {
        art.push(b'\n');
    }
    art.extend_from_slice(&raw);
    if !raw.ends_with(b"\n") {
        art.push(b'\n');
    }
    if art.len() > 65536 {
        return Err("ASCII artwork exceeds 64 KiB limit after newline normalization".into());
    }
    Ok(art)
}

fn parse_seed(args: &[String], source: &str) -> Result<u64, String> {
    if let Some(pos) = args.iter().position(|a| a == "--seed") {
        let v = args.get(pos + 1).ok_or("missing value for --seed")?;
        return v.parse::<u64>().map_err(|e| e.to_string());
    }
    let time = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?.as_nanos() as u64;
    Ok(source.bytes().fold(time ^ 0x9e3779b97f4a7c15, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3)))
}
