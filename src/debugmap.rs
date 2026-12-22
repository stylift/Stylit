//! Opt-in build-only maps. No key material or source text enters this sidecar.
use crate::{config::Preset,emit::{self,Rng},ir::Proto};
use std::{collections::HashMap,fmt::Write};

fn quote(value:&str)->String {
    let mut out=String::from("\"");
    for c in value.chars() {match c {'"'=>out.push_str("\\\""),'\\'=>out.push_str("\\\\"),'\n'=>out.push_str("\\n"),'\r'=>out.push_str("\\r"),'\t'=>out.push_str("\\t"),c if c<' '=>{let _=write!(out,"\\u{:04x}",c as u32);},_=>out.push(c)}}
    out.push('"');out
}

pub fn json(root:&Proto,seed:u64,roblox:bool,enabled:bool,preset:Preset,input:&str)->Result<String,String> {
    let mut paths=HashMap::new();
    fn walk(p:&Proto,path:String,paths:&mut HashMap<*const Proto,String>) {
        paths.insert(p as *const Proto,path.clone());
        for (i,child) in p.protos.iter().enumerate() {walk(child,format!("{path}.{i}"),paths);}
    }
    walk(root,"0".into(),&mut paths);
    let mut flat=Vec::new();emit::flatten(root,&mut flat);
    let mut order=(0..flat.len()).collect::<Vec<_>>();Rng::new(seed^0x3c6e_f35f_7a21_90cd).shuffle(&mut order);
    let mut row_rng=Rng::new(seed^0x392e_d164_8c70_f5ab);let row_mask=row_rng.next()%255+1;let row_bias=row_rng.next()%112+16;
    let package_format=crate::package::VM3_FORMAT;
    let target=if roblox {"roblox"}else{"sandbox"};
    let mut out=format!("{{\n  \"schema\":2,\n  \"package_format\":{package_format},\n  \"scope\":\"VM3 application; isolated VM1 is omitted\",\n  \"target\":\"{target}\",\n  \"anti_tamper_enabled\":{enabled},\n  \"granularity\":\"originating-statement; null means compiler-generated\",\n  \"layout_seed\":\"{seed}\",\n  \"preset\":\"{}\",\n  \"contains_keys\":false,\n  \"prototypes\":[\n",preset.name());
    for (physical,&logical) in order.iter().enumerate() {
        if physical>0 {out.push_str(",\n");}
        let p=flat[logical].proto;let path=&paths[&(p as *const Proto)];
        let source=input;
        let role="application";
        let _=writeln!(out,"    {{\"physical_prototype\":{physical},\"prototype_path\":{},\"role\":\"{role}\",\"source_file\":{},\"instructions\":[",quote(path),quote(source));
        for (pc,original) in crate::codec::physical_instructions(p).into_iter().enumerate() {
            if pc>0 {out.push_str(",\n");}
            let (line,origin)=original.and_then(|i|p.source_origins.get(i).copied().flatten()).map(|s|(s.line.to_string(),s.ir_pc.to_string())).unwrap_or(("null".into(),"null".into()));
            let description=original.map(|i|format!("{:?}",p.code[i])).unwrap_or("Unlock".into());let kind=description.split([' ','{']).next().unwrap();
            let vm_pc=pc+1;let cache_row=(vm_pc as u64^row_mask)+row_bias;
            let _=write!(out,"      {{\"vm_pc\":{vm_pc},\"cache_row\":{cache_row},\"source_line\":{line},\"original_ir_pc\":{origin},\"operation\":{}}}",quote(kind));
        }
        out.push_str("\n    ]}");
    }
    out.push_str("\n  ]\n}\n");Ok(out)
}
