//! Unsigned build inventory and explicit native-code exemption policy.
use crate::{crypto::BuildKeys,ir::{Insn,Proto}};
use sha2::{Digest,Sha256};
use std::{fmt::Write,path::Path};

#[derive(Clone,Copy,PartialEq)]
pub enum NativePolicy { AllowExplicit, DenyUser }

impl NativePolicy {
    pub fn parse(args: &[String]) -> Result<Self,String> {
        let configured=if let Some(at)=args.iter().position(|a|a=="--native-exemptions") {
            match args.get(at+1).map(String::as_str) {
                Some("allow-explicit")=>Self::AllowExplicit,
                Some("deny-user")=>Self::DenyUser,
                _=>return Err("--native-exemptions requires allow-explicit or deny-user".into()),
            }
        } else { Self::AllowExplicit };
        Ok(if args.iter().any(|a|a=="--sensitive") {Self::DenyUser} else {configured})
    }

    pub fn check(self, total: usize, anti: usize) -> Result<(),String> {
        if anti>total { return Err("anti-tamper exemption inventory is inconsistent".into()); }
        if self==Self::DenyUser && total>anti {
            return Err(format!("sensitive-source policy rejects {} user LF_NO_VIRTUALIZE exemption(s); remove those macros or select an explicit non-sensitive build policy",total-anti));
        }
        Ok(())
    }
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b|format!("{b:02x}")).collect()
}

pub fn paths(input: &str,output: &str,report: &str) -> Result<(),String> {
    fn resolved(path: &Path) -> Result<std::path::PathBuf,String> {
        if path.exists() { return path.canonicalize().map_err(|e|e.to_string()); }
        let parent=path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        Ok(parent.canonicalize().map_err(|e|e.to_string())?.join(path.file_name().ok_or("invalid output filename")?))
    }
    fn same(a:&Path,b:&Path)->bool {
        if cfg!(windows) {a.to_string_lossy().to_lowercase()==b.to_string_lossy().to_lowercase()} else {a==b}
    }
    let r=resolved(Path::new(report))?;
    if same(&r,&resolved(Path::new(input))?) || same(&r,&resolved(Path::new(output))?) {
        return Err("security report path would overwrite the input or protected output".into());
    }
    Ok(())
}

pub fn json(root: &Proto,keys: &BuildKeys,seed: u64,target: &str,anti: bool,anti_packs: usize,custom_boot_packs:usize,policy: NativePolicy,artifact: &str,virtualize_user_exemptions: bool,virtualized_user_factories: usize) -> String {
    // All interpolated strings below are compiler-owned labels, hex digests,
    // or numeric paths; no source strings, credentials or filesystem paths.
    fn sites(p: &Proto,path: &str,pack: usize,out: &mut Vec<String>) {
        for (pc,insn) in p.code.iter().enumerate() {
            if matches!(insn,Insn::RawFunc{pack:index,..} if *index as usize==pack) {
                out.push(format!("{{\"prototype_path\":\"{path}\",\"instruction_index\":{pc}}}"));
            }
        }
        for (i,child) in p.protos.iter().enumerate() {sites(child,&format!("{path}.{i}"),pack,out);}
    }
    let mut flat=Vec::new();crate::emit::flatten(root,&mut flat);
    let mut order=(0..flat.len()).collect::<Vec<_>>();crate::emit::Rng::new(seed^0x3c6e_f35f_7a21_90cd).shuffle(&mut order);
    let ordered=order.iter().map(|&i|crate::emit::FlatProto{proto:flat[i].proto,children:Vec::new()}).collect::<Vec<_>>();
    let cache_metadata=ordered.iter().any(|fp| {
        let slots=crate::codec::lazy_string_slots(fp.proto);
        !slots.is_empty() && crate::codec::string_retirement(fp.proto,&slots).is_some()
    });
    let payload_sections=3+usize::from(cache_metadata);
    let isa=crate::codec::IsaTable::build(seed,0);let live_wire_count=crate::codec::used_wires(&ordered,&isa,seed).len();
    let mut exemptions=Vec::new();
    for (i,pack) in root.raw_packs.iter().enumerate() {
        let owner="user";
        let mut locations=Vec::new();sites(root,"0",i,&mut locations);
        let kind=if pack.source_obfuscated {"LF_NOVM_VIRTUALIZE"} else {"LF_NO_VIRTUALIZE"};
        exemptions.push(format!("    {{\"factory_index\":{},\"owner\":\"{owner}\",\"kind\":\"{kind}\",\"source_hidden_by_vm\":false,\"source_obfuscated\":{},\"native_body_in_bytecode\":{},\"constants_in_bytecode_readers\":{},\"includes_nested_native_functions\":true,\"capture_count\":{},\"sites\":[{}]}}",i+1,pack.source_obfuscated,!pack.source_obfuscated,pack.source_obfuscated,pack.params.len(),locations.join(",")));
    }
    let policy=match policy {NativePolicy::AllowExplicit=>"allow-explicit",NativePolicy::DenyUser=>"deny-user"};
    let mode=if keys.deterministic_test {"deterministic-test-only"} else {"os-csprng+hkdf-sha256"};
    let package_format=crate::package::VM3_FORMAT;
    let product=crate::PRODUCT_NAME;
    let version=crate::PRODUCT_VERSION;
    let mut out=format!("{{\n  \"report_version\":1,\n  \"package_format\":{package_format},\n  \"build_id\":\"{}\",\n  \"artifact_sha256\":\"{}\",\n  \"layout_seed\":\"{seed}\",\n  \"target\":\"{target}\",\n  \"key_generation\":\"{mode}\",\n  \"deterministic_test\":{},\n  \"package_authenticated\":false,\n  \"publisher_signature\":false,\n  \"authorization_enforced\":false,\n  \"anti_tamper_enabled\":{anti},\n  \"anti_tamper_source_sha256\":\"{}\",\n  \"native_exemption_policy\":\"{policy}\",\n  \"prototype_count\":{},\n  \"native_factory_count\":{},\n  \"anti_tamper_native_factories\":{anti_packs},\n  \"user_native_factories\":{},\n",hex(keys.build_id),hex(Sha256::digest(artifact.as_bytes())),keys.deterministic_test,crate::antitamper::digest_for(target.contains("roblox")),flat.len(),root.raw_packs.len()+anti_packs+custom_boot_packs,root.raw_packs.len()+custom_boot_packs);
    let _=writeln!(out,"  \"vm_stage_count\":3,\n  \"vm1_source\":\"src/antitampers/{}\",\n  \"vm1_fallback_sha256\":\"{}\",\n  \"constant_key_scope\":\"per-number-boolean-or-string\",",if target.contains("roblox") {"roblox.luau"}else{"base.luau"},crate::antitamper::fallback_digest());
    let _=writeln!(out,"  \"opcode_pruning\":\"reachable-CFG-and-literal-truth; exact-physical-PC-wire-selection\",\n  \"vm3_live_wire_handlers\":{live_wire_count},\n  \"vm3_omitted_wire_handlers\":{},\n  \"decoy_opcode_handlers\":0,\n  \"boot_routing\":\"root-constructor-phase-functions; encoded-transitions; checked-phase-transcript\",\n  \"boot_phase_storage\":\"direct-root-functions; numeric-only-registries; root-owned-per-invocation-context\",\n  \"boot_route_max_phases\":32,\n  \"boot_router_validation_stages\":8,\n  \"main_vm_handoff\":\"single-use-numeric-witness-derived-slot\",",isa.active.len()-live_wire_count);
    let _=writeln!(out,"  \"vm1_boot_partition\":\"seeded-nonuniform; dependency-order-preserved\",\n  \"boot_phase_handoff\":\"previous-one-use-key-sealed; completion-receipt-checked\",\n  \"boot_key_helper_microstages\":5,");
    let _=writeln!(out,"  \"wire_operand_transform\":\"seeded-triangular-low-seven-bit-taps; opcode-and-prototype-bound; first-block-unlock-only; no-warm-read-overhead; reversible-not-a-cipher\",\n  \"protected_snapshot_identity\":\"private-weak-decoder-registry; exact-record-and-resolved-site-agreement\",\n  \"protected_route_cipher_schedule\":\"lazy-private-immutable-64-root-key-sums; all-32-XTEA-rounds-per-dispatch; no-guest-constant-values\",\n  \"protected_control_flow\":\"seeded-bounded-blocks; preserve-compound-handler-groups-and-live-guards; optional-constant-expansion-outside-repeated-sites\",");
    let _=writeln!(out,"  \"guest_current_environment\":\"call-site-native-identity-check; numeric-key-write-read-grant; closes-and-rotates-before-return; real-thread-environment\",\n  \"guest_environment_shared_trap_disabled\":false,");
    let _=writeln!(out,"  \"live_guest_global_readers\":{},\n  \"global_read_policy\":\"live-environment-reader-closures-for-user-globals-writes-or-getfenv; names-kept-private; builtin-only-fast-path-retained\",",crate::guestenv::live_globals(root));
    let _=writeln!(out,"  \"vm_vector_field_names\":\"private-frozen-three-word-cache; seeded-numeric-slots; root-key-bound-byte-decoding-at-startup\",\n  \"vm_vector_component_reads\":\"startup-indexed-name-resolution; cached-selectors-on-cold-wires; masked-scalar-hot-wires-and-fused-tails; finite-VM-metadata-only; guest-vector-semantics-unchanged\",");
    let _=writeln!(out,"  \"vm1_entry_authority\":\"private-weak-registered-caller-and-upvalue-identity; fixed-environment-prototypes-payload-guard; one-use-entry; RUN-only-child-registration; numeric-ticket-retained\",\n  \"vm1_read_authority\":\"RUN-only-ensure-including-warm-requests; RUN-only-getK; frozen-decoded-PC-opcode-constant-use-plan; existing-one-use-capability-retained\",");
    let _=writeln!(out,"  \"normal_dispatch_mode_capacity\":8,\n  \"application_isa_families\":2,\n  \"dispatch_modes_per_family\":4,\n  \"normal_dispatch_modes\":\"two-independent-ISA-families; four-schedulers-each; CFG-low-three-bit-selection; direct-complement-offset-and-indirect-selector-views; reachable-modes-only; original-PH-permits-retained\",\n  \"runtime_instruction_rewrite\":\"normal-backend-first-reached-row-only; opcode-and-four-column-mask-replacement; four-word-wrapping-key-fold; four-scheduler-specific-cold-mixers; flow-key-wire-and-private-prototype-epoch-bound; frozen-snapshot-published-after-rewrite; fused-tails-included; no-warm-rewrite\",\n  \"shared_capture_layout\":\"seeded-two-dense-slot-role-order; one-shared-descriptor-per-open-local; individual-closed-value-boxes; native-macro-bindings-use-same-layout\",");
    let _=writeln!(out,"  \"cff_enabled\":{},\n  \"cff_implementation\":\"default-Luau-basic-block-CFF; per-site-keyed-labels; source-held-frozen-encoded-route-directories; cold-site-and-target-range-validation; private-per-prototype-site-indexed-target-cache; native-LLVM-not-used\",",root.indirect_branches);
    let _=writeln!(out,"  \"heavy_cff\":{},\n  \"cff_directory_shards\":{},\n  \"cff_default_enabled\":true,\n  \"heavy_cff_default_enabled\":true,",root.heavy_cff,if root.heavy_cff {4}else if root.indirect_branches {1}else{0});
    let _=writeln!(out,"  \"lazy_key_capsules\":\"reference-only-during-CFB-prefix-read; full-existing-capsule-ciphers-at-first-reached-snapshot; private-owner-registry-rejects-replacement\",\n  \"lazy_block_preparation\":\"SMC-and-flow-restoration-on-first-execution; private-weak-prototype-registry; frozen-start-length-flow-key-wrapping-key-receipts; existing-warm-skip-links-retained\",\n  \"lazy_jit_scope\":\"interpreter-preparation-and-specialized-snapshot-caches; not-native-code-generation; CFB-framing-prefix-still-required; no-plaintext-constant-cache-policy-change\",\n  \"heavy_cff_layout\":\"best-of-five-seeded-permutations; penalize-source-adjacency-and-obvious-physical-entry; zero-added-runtime-branches\",");
    let _=writeln!(out,"  \"large_string_policy\":\"ordinary-strings-over-500-bytes: weak-repeating-key-XOR; linear-buffer-decoder; no-hex-expansion; explicit-ENCSTR-and-protected-functions-retain-full-ciphers\",\n  \"large_string_threshold_bytes\":500,");
    let _=writeln!(out,"  \"main_dispatch_decorative_cover\":false,\n  \"helper_size_policy\":\"omit-main-only-u16-identity-covers-and-unused-ledger-work; preserve-live-state-checks-VM1-covers-boot-routing-environment-traps-and-full-ciphers\",");
    let _=writeln!(out,"  \"helper_branch_sharing\":\"identical-fallback-emitted-once; short-circuit-check-order-and-outer-failure-retained; no-guard-or-cipher-removal\",");
    let _=writeln!(out,"  \"virtual_function_keys\":\"HKDF-per-prototype-domains; structure-bound-full-XTEA-combiner; first-authorized-call-only; separate-frozen-four-word-wrapping-and-data-key-caches; scratch-buffer-wiped\",\n  \"virtual_function_key_cache_owner\":\"private-weak-prototype-and-metadata-identity; interpreter-caller-required-for-derivation; reject-prepopulated-copied-or-swapped-keys\",\n  \"vm1_function_keys\":\"per-prototype-key-domain; VM-source-secondary-key-combiner; masked-numeric-inputs; buffer-unwrapping; lazy-frozen-full-XTEA-schedule-cache\",\n  \"protected_constant_values_cached_by_function_keys\":false,");
    let _=writeln!(out,"  \"structure_key_binding\":\"current-three-VM-and-bootstrap; independent-HKDF-domain; eight-source-share-fields-unlinked-after-reconstruction; full-XTEA-primary-secondary-combination; legacy-application-backend-unchanged\",\n  \"structure_key_coverage\":\"payload-MAC-and-cipher; instruction-encoding-and-lazy-code; constant-records-and-macro-layers; environment-names; artwork; VM2-tape\",\n  \"generated_string_joins\":\"Luau-interpolation-for-explicit-known-string-joins; guest-concat-unchanged\",");
    let _=writeln!(out,"  \"inner_key_separation\":\"independent-HKDF-source-domain; separate-from-outer-payload-key; source-shares-unlinked-after-startup; VM1-prototype-constants-and-named-imports; VM3-capsules-macro-data-encrypted-prototypes-and-environment-names\",\n  \"vm1_named_import_records\":\"per-import-full-XTEA-CTR; source-inner-key-domain; slot-captures-unchanged; decode-callback-explicitly-passed-to-loader\",\n  \"checkpoint_constant_protection\":\"VM1-inner-source-key-bound; existing-checks-and-fold-semantics-retained\",");
    let _=writeln!(out,"  \"vm3_snapshot_layout\":\"seed-permuted-four-lanes; independent-forward-or-reverse-additive-masks; one-arithmetic-op-per-warm-read\",\n  \"cold_instruction_reader\":\"RUN-owned-ensure-caller; one-use-state-and-offset-receipts; receipt-unmasks-CFB-state; framing-only-mode-cannot-restore-SMC\",\n  \"cold_instruction_receipts_on_warm_dispatch\":false,");
    let _=writeln!(out,"  \"boot_constructor_layout\":\"seeded-root-and-metatable-split; direct-native-captures; cached-explicit-metatable-access; numeric-dispatch-stays-direct\",\n  \"helper_type_words\":\"raw-transport-slices; lazy-shared-cache; per-helper-local-captures; application-constant-ciphers-unchanged\",\n  \"string_concat_decoys\":\"two-bounded-public-metadata-derived-slots-per-decoder; unused-decoder-state-concatenations\",");
    let _=writeln!(out,"  \"boot_factory_control_stages\":6,\n  \"boot_phase_control_stages\":4,\n  \"boot_argument_control_stages\":9,\n  \"boot_helper_state_id_range\":[10,100],\n  \"boot_helper_dispatch\":\"one-exact-equality-per-arm; shuffled-live-and-trap-states; unknown-state-failure-retained\",\n  \"boot_helper_control_flow\":\"cold-only-while-true; decoded-IDs-10-to-100; rolling-u32-xor-rotate-pad; phase-and-ABI-keyed-by-one-use-XTEA-proof\",");
    let _=writeln!(out,"  \"main_vm_table_guard\":\"first-call-per-closure-only; weak-upvalue-identity-ledger; VM-owned-prototypes-metadata-operands-caches-arguments-upvalues-registers\",\n  \"main_vm_table_probe\":false,\n  \"main_vm_table_reset\":\"pcall-setmetatable-nil; mutable-records-unconditional; verify-normal-metatable; frozen-records-metatable-check-only\",\n  \"main_vm_table_failure\":\"locked-or-failed-reset-latches-before-payload; successful-reset-continues\",");
    let _=writeln!(out,"  \"vm3_transport\":\"base91-13bit-bounded-canonical; shuffled-16KiB-chunks\",\n  \"instruction_storage\":\"CFB-compact-operands; runtime-SMC-restoration\",\n  \"operand_data_dependencies\":\"seeded-four-column-cycle; opcode-and-prototype-bound-low-seven-bit-XOR-add-subtract; first-block-unlock-only; compact-width-preserved; warm-reads-unchanged\",\n  \"constant_key_storage\":\"domain-separated-per-constant-pool; PC-rewrapped-frozen-capsules\",\n  \"string_storage\":\"twelve-route-per-string; packed-bytes-words-rot-perm-cbc-feistel-affine-gray-shorthex; VM2-hex-output; scattered-concat-assembly\",");
    let _=writeln!(out,"  \"obfuscator\":\"{product}\",\n  \"obfuscator_version\":\"{version}\",");
    let markers=if anti {crate::antitamper::source(target.contains("roblox")).matches("LF_ANTI_TAMPER_CHECKPOINT()").count()} else {0};
    let protected_protos = flat.iter().filter(|f| f.proto.hardened_layer).count();
    let _=writeln!(out,"  \"root_boot_count\":1,\n  \"decryption_key_interface\":\"four-u32-number-arguments\",\n  \"vm1_success_marker_count\":{markers},\n  \"vm2_string_result\":\"hex; VM3 decodes characters\",\n  \"preferred_identifier_length\":1,\n  \"maximum_generated_identifier_length\":3,");
    let _=writeln!(out,"  \"vm3_block_mask\":\"xorshift32-per-basic-block\",\n  \"vm3_block_unlock\":\"once-on-entry-vm1-key-bound\",\n  \"vm_environment_scope\":\"vm1-vm2-vm3-entries-and-explicit-native-packs\",\n  \"helper_environment_failure\":\"per-stage-latch; infinite-loop-on-environment-metatable-trap\",\n  \"native_api_capture\":\"flat-root-function-slots\",\n  \"vm1_operand_decode\":\"per-opcode-shuffled-live-operands; dynamic-vm1-op-sbox; 10-decoy-handlers; 6-string-routes; state-morphed-rolling-hash\",\n  \"computed_dispatch_selector\":\"cached-once-before-range-tree\",\n  \"bulk_xtea_decode\":\"buffer-u32-blocks; byte-tail\",\n  \"string_inner_encoding\":\"12-routes-plus-vm1-keyed-sbox-under-32-round-XTEA-CTR; scattered-old-concat-new-no-table-concat; decrypt-then-hex\",\n  \"numeric_obfuscation_layer\":\"vm1-keyed-sbox-plus-3-paths-raw-addsub-wordrot-inside-SPECK64-128; bit-exact-IEEE-754\",\n  \"vm3_opcode_sbox\":\"vm1-keyed-256-byte-xtea-sbox-on-cold-decode\",\n  \"vm3_polymorphic_state\":\"load-bearing-collector-table-state-morphing-across-table-number-boolean-string\",\n  \"protected_virtualize_protos\":{protected_protos},\n  \"macro_encstr_cipher\":\"fips197-aes128-ctr-10-rounds+xtea-ctr-32-rounds+vm1-sbox+12-routes; dynamic-gf256-sbox\",");
    let _=writeln!(out,"  \"protected_constant_value_cache\":false,\n  \"protected_constant_cache_exclusions\":[\"number\",\"boolean\",\"string\",\"pad-readers\",\"access-keys\",\"cipher-masks\"],\n  \"protected_constant_lifetime\":\"fresh-decrypt-per-read; one-use-delivery; drop-decoder-temporaries; clear-dead-scalars-at-instruction-checkpoints; retain-live-and-captured-values\",\n  \"protected_routing_stages\":7,\n  \"protected_routing_decoys\":5,\n  \"protected_routing_state\":\"rolling-xor-rotate-pad; transition-seal; XTEA32; reject-constant-cache-tables\",");
    let _=writeln!(out,"  \"vm23_scope\":\"private-after-vm1\",\n  \"constant_value_cache\":true,\n  \"constant_value_cache_types\":[\"number\",\"boolean\",\"ordinary-string\"],\n  \"constant_string_cache\":true,\n  \"cipher_schedule_cache\":false,\n  \"constant_decoder_access\":\"single-use-on-cold-decrypt; frozen-scalar-on-warm-read\",");
    let _=writeln!(out,"  \"access_key_cache\":\"numeric-masked-bytes-only; frozen-PC-opcode-capsule-descriptor-root-binding; ephemeral-char-reconstruction\",\n  \"access_key_cache_limit\":4096,\n  \"access_key_cache_max_bytes\":32,\n  \"access_key_cache_exclusions\":[\"guest-string-values\",\"LF_ENCSTR\",\"LF_PROTECT_VIRTUALIZE\"],\n  \"vm3_warm_operand_snapshots\":\"frozen-seed-permuted-sign-masked-four-lanes; three-source-columns\",");
    let _=writeln!(out,"  \"string_cipher_mask_cache\":\"masked-numeric-XTEA-CTR-words; frozen-PC-capsule-ciphertext-key-binding; no-decoded-values\",\n  \"string_cipher_mask_cache_limit\":4096,\n  \"string_cipher_mask_cache_slots_per_prototype\":64,\n  \"string_cipher_mask_cache_max_ciphertext_bytes\":128,\n  \"string_cipher_mask_cache_protected_strings\":false,\n  \"vm2_byte_route_selection\":\"once-per-string-read; single-byte-adapter; streaming-states-retained\",\n  \"string_state_dispatch\":\"frequency-weighted; exact-state-checks; seeded-selectors-and-comparisons\",");
    let _=writeln!(out,"  \"ordinary_string_decode_batch_bytes\":4,\n  \"protected_string_decode_batch_bytes\":1,\n  \"string_decode_assembly\":\"VM2-hex-buckets; VM3-private-per-read-buffer; three-guarded-write-states; buffer-wiped-before-return\",");
    let _=writeln!(out,"  \"constant_string_plan_storage\":{},",if cache_metadata {"\"root-shared-packed-varints; run-length-slots; delta-PCs; interned-frozen-lists-and-last-read-records; boot-only-decode\""}else{"null"});
    let _=writeln!(out,"  \"interpreter_environment\":\"explicit-resolved-numeric-global-slots; trapped-VM1-VM3-bodies; VM2-inherits-body-trap\",\n  \"cached_constant_representation\":\"per-value-reader-closures; no-plaintext-value-fields-in-cache-tables\",");
    let _=writeln!(out,"  \"constant_string_cache_policy\":\"lazy-per-invocation; repeated-static-uses-or-local-loop; populate-only-after-successful-reached-decode; four-shifted-buckets; per-value-reader-closures; retire-at-final-read-or-no-future-use-CFG-edge; numeric-only-site-memos-with-frozen-generation-tickets; bounded-analysis-fallback-disables-caching\",\n  \"constant_string_cache_exclusions\":[\"single-use-constants\",\"LF_ENCSTR\",\"LF_PROTECT_VIRTUALIZE\"],\n  \"constant_string_cache_frame_limit\":1024,\n  \"constant_string_cache_frame_byte_limit\":65536,\n  \"constant_string_cache_cross_call_retention\":false,");
    let _=writeln!(out,"  \"payload_backend\":\"buffer\",\n  \"numeric_decode\":\"buffer-u32-to-f64\",\n  \"application_string_decode\":\"VM2-protected-hex; VM3-private-buffer-assembly-and-wipe\",");
    let _=writeln!(out,"  \"runtime_literal_pool\":\"root-table-with-local-aliases; add-sub-masked-exact-integers\",\n  \"scalar_value_cache\":\"prototype-private-shifted-constant-id-frozen-reader-cells\",\n  \"scalar_value_cache_limit_per_prototype\":4160,\n  \"scalar_value_cache_binding\":\"authenticated-cold-decode; prototype-constant-id; immutable-number-boolean-cell\",\n  \"vm3_dispatch_fetch\":\"once-per-loop\",\n  \"environment_trap_fields\":\"runtime-decoded-private-keys\",");
    let _=writeln!(out,"  \"scalar_site_cache_limit\":4096,\n  \"scalar_decoder_cache_limit\":64,\n  \"vm2_initialization\":\"lazy-per-frame-on-cold-decrypt\",\n  \"application_environment_names\":\"numeric-byte-records; XTEA-CTR-32-rounds; VM1-separated-domain; private-buffer-decode; shifted-reader-cache\",\n  \"native_free_global_keys\":\"encrypted; dynamic-environment-read-write\",\n  \"vm3_opcode_cache\":\"immutable-authenticated-decoded-instruction-snapshots; masked-selectors\",\n  \"vm3_operand_cache\":\"exact-additive-row-mask; three-columns\",\n  \"vm3_upvalue_index_fusion\":true,");
    let _=writeln!(out,"  \"boot_helper_key\":\"one-use-u32; full-32-round-XTEA-mixing; frame-owner-mask-wire-binding\",\n  \"boot_helper_stack_check\":\"debug.info-caller-function-identity; seeded-shuffled-six-way-argument-permutation\",\n  \"boot_helper_key_failure\":\"stop-before-guest-execution\",\n  \"standard_import_resolution\":\"encrypted-application-name-pool; numeric-import-cache; runtime-only-native-captures\",\n  \"private_environment_keys\":\"XTEA-CTR-encrypted\",\n  \"vm3_warm_branch_threading\":\"successfully-unlocked-block-headers-and-unconditional-jumps-only; bounded-eight-hop-cold-resolution\",\n  \"vm3_fixed_argument_fast_path\":7,\n  \"vm3_code_reader_cache\":\"per-prototype\",\n  \"vm3_string_cleanup\":\"calls-and-control-flow-checkpoints; at-most-16-straight-line-IR-instructions\",\n  \"vm3_single_string_clear_opcode\":true,");
    let _=writeln!(out,"  \"vm3_register_storage\":\"flat-table\",\n  \"vm3_capture_storage\":\"lazy-shared-open-closed-references\",\n  \"vm3_branch_pc\":\"key-masked-target; direct-sequential-fallthrough\",\n  \"vm3_operand_masks\":\"computed-once-per-cached-row; seeded-per-column-additive-signs\",\n  \"vm3_operand_column_count\":3,\n  \"vm3_fourth_operand\":\"negative-key-sidecar-in-seeded-primary-column\",");
    let _=writeln!(out,"  \"payload_storage\":\"root-single-string-shuffled\",\n  \"payload_section_count\":{payload_sections},\n  \"vm1_backend\":\"shared-root-core2-witness\",\n  \"vm1_failure_latched\":{anti},\n  \"vm2_control_encrypted\":true,\n  \"vm2_unlock\":\"vm1-numeric-key-control-tape\",\n  \"vm3_unlock\":\"vm1-numeric-key-direct\",");
    let _=writeln!(out,"  \"constant_key_envelope\":\"arx8-numeric-key-proto-use-site\",\n  \"boolean_cipher\":\"speck64-128-ctr-27-rounds+vm1-sbox\",\n  \"numeric_cipher\":\"speck64-128-ctr-27-rounds+vm1-sbox\",\n  \"string_cipher\":\"xtea-ctr-32-rounds+vm1-sbox\",\n  \"cipher_schedule_limit\":0,");
    let _=writeln!(out,"  \"virtualize_user_exemptions\":{virtualize_user_exemptions},\n  \"virtualized_user_factories\":{virtualized_user_factories},\n  \"native_runtime_glue\":\"generated VM helpers and stdlib calls run natively; they are not payload-source exemptions\",\n  \"exemptions\":[\n{}\n  ]\n}}",exemptions.join(",\n"));
    out
}
