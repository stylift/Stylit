//! Command-line contract shared by early validation and generated help.
use std::collections::HashSet;

struct OptionSpec {
    name: &'static str,
    value: Option<&'static str>,
    group: &'static str,
    description: &'static str,
}

macro_rules! option {
    ($name:literal, $group:literal, $description:literal) => {
        OptionSpec{name:$name,value:None,group:$group,description:$description}
    };
    ($name:literal, $value:literal, $group:literal, $description:literal) => {
        OptionSpec{name:$name,value:Some($value),group:$group,description:$description}
    };
}

const OPTIONS:&[OptionSpec]=&[
    option!("--target","sandbox|roblox","Build","Execution target and check template (default: sandbox)."),
    option!("--preset","fast|balanced|hardened","Build","Protection/size tradeoff (default: balanced)."),
    option!("--seed","U64","Build","Unsigned decimal layout seed; production keys stay random."),
    option!("--compact","Build","Omit optional ordinary-code decorations to reduce output size."),
    option!("--no-antitamper","Build","Omit built-in checks; explicit LF_RUNTIME_CHECK callbacks still run."),
    option!("--cff","Control flow and VM","Explicitly enable CFF (already enabled with heavy layout)."),
    option!("--heavy-cff","Control flow and VM","Select heavy CFF (default); conflicts with --light-cff."),
    option!("--light-cff","Control flow and VM","Select basic-block CFF; conflicts with --heavy-cff."),
    option!("--no-cff","Control flow and VM","Disable CFF; conflicts with CFF enable/layout flags."),
    option!("--intense-vm-structure","Control flow and VM","Add VM processing layers; increases size and runtime cost."),
    option!("--virtualize-user-exemptions","Source policy","Virtualize user native macros; preserve built-in check exemptions."),
    option!("--native-exemptions","allow-explicit|deny-user","Source policy","Native exemption policy (default: allow-explicit)."),
    option!("--sensitive","Source policy","Force deny-user, overriding --native-exemptions."),
    option!("--payload-output","PATH","Output","External payload path (default: OUTPUT.payload); requires LF_PAYLOAD_LOADER."),
    option!("--debug-map","PATH","Output","Write an application source map for authorized debugging."),
    option!("--ascii-art","PATH","Output","Read embedded artwork; an empty file disables it (64 KiB limit)."),
    option!("--comment-structures","Output","Add randomized comments to emitted VM structures; increases size."),
    option!("--modern-syntax","Output","Enable additional modern Luau loop syntax/helper attributes."),
    option!("--no-modern-syntax","Output","Disable additional modern syntax (default)."),
    option!("--multiline","Output","Keep multiline output; anti-format checks may reject it."),
    option!("--lint-style","Output","Print repeated-line diagnostics without changing the output."),
    option!("--test-deterministic-crypto","Testing","TEST ONLY: deterministic keys; requires --seed. Never distribute."),
    option!("--hardened","Compatibility","Use hardened preset when --preset is absent."),
    option!("--roblox","Compatibility","Select Roblox, overriding --target sandbox."),
    option!("--flatten","Compatibility","Alias for --cff."),
    option!("--antitamper","Compatibility","Explicit built-in-check default; --no-antitamper takes precedence."),
    option!("--roblox-const","Compatibility","Record compatibility metadata; adds no optimization."),
    option!("--legacy","Compatibility","Decorative integer styling on minified output; current VM/package."),
];

const DEBUG_COMMANDS:&[&str]=&["--dump-tokens","--dump-ast","--dump-ir","--run-ref"];

pub fn usage()->String {
    format!(r#"{} v{}

USAGE
  stylit obfuscate <input.luau> -o <output.luau> [OPTIONS]
  stylit inspect <tokens|ast|ir> <input.luau>
  stylit run <input.luau>
  stylit help | version

EXAMPLE
  stylit obfuscate input.luau -o output.luau -t roblox -p hardened --cff heavy

BUILD
  -i, --input <PATH>          Input path instead of a positional input
  -o, --output <PATH>         Protected output path (required)
  -t, --target <TARGET>       sandbox | roblox                 [sandbox]
  -p, --preset <PRESET>       fast | balanced | hardened       [balanced]
  -s, --seed <U64>            Decimal layout seed; production keys stay random
      --compact              Omit optional ordinary-code decorations

VM AND PROTECTION
      --cff <MODE>            heavy | light | off              [heavy]
      --vm <MODE>             standard | intense               [standard]
      --anti-tamper <MODE>    on | off                         [on]
      --native <POLICY>       allow | deny | virtualize        [allow]

OUTPUT
      --syntax <MODE>         classic | modern                 [classic]
      --format <MODE>         minified | multiline             [minified]
      --comments             Add random VM structure comments
      --art <PATH>            Artwork file; empty file disables it (64 KiB limit)
      --payload <PATH>        Server payload path; requires LF_PAYLOAD_LOADER
      --map <PATH>            Application debug-map path
      --lint-style           Print source-style diagnostics

TESTING
      --test-deterministic-crypto
                             TEST ONLY: requires --seed; never distribute

HELP
  -h, --help                 Show help (also accepted after subcommands)
  -V, --version              Show the compiler version

Options may appear before or after the input. Long values also accept --name=value.
The input/output shortcut 'stylit input.luau -o output.luau' and 'build' alias work.
Builds write the output and <output>.security.json; external loaders also write
<output>.payload unless --payload selects a path.

COMPATIBILITY
  stylit INPUT OUTPUT [legacy flags]
  stylit --dump-tokens|--dump-ast|--dump-ir|--run-ref INPUT
Existing flags remain accepted; use 'stylit help legacy' for the complete list.
"#,crate::PRODUCT_NAME,crate::PRODUCT_VERSION)
}

pub fn legacy_usage()->String {
    use std::fmt::Write;
    let mut text=String::from("Stylit compatibility options\n\nUsage: stylit INPUT OUTPUT [OPTIONS]\n");
    for group in ["Build","Control flow and VM","Source policy","Output","Testing","Compatibility"] {
        let _=writeln!(text,"\n{group}:");
        for option in OPTIONS.iter().filter(|o|o.group==group) {
            let name=if let Some(value)=option.value {format!("{} <{value}>",option.name)} else {option.name.into()};
            let _=writeln!(text,"  {name}\n      {}",option.description);
        }
    }
    text
}

/// Normalize the public command style into the stable compiler arguments.
pub fn parse(mut args:Vec<String>)->Result<Vec<String>,String> {
    if args.len()==1 {args.push("--help".into());}
    let command=args.get(1).map(String::as_str).unwrap_or("--help");
    let help=args.iter().skip(2).any(|s|s=="--help"||s=="-h");
    let normalized=match command {
        "help"=>{
            if args.len()>3 || args.get(2).is_some_and(|c|!matches!(c.as_str(),"obfuscate"|"build"|"inspect"|"run"|"legacy")) {return Err("usage: stylit help [obfuscate|inspect|run|legacy]".into());}
            if args.get(2).is_some_and(|s|s=="legacy") {vec![args[0].clone(),"--help".into(),"legacy".into()]}else{vec![args[0].clone(),"--help".into()]}
        },
        "version"=>{
            if args.len()!=2 {return Err("usage: stylit version".into());}
            vec![args[0].clone(),"--version".into()]
        },
        "obfuscate"|"build" if help=>vec![args[0].clone(),"--help".into()],
        "obfuscate"|"build"=>build_args(&args[0],&args[2..])?,
        "inspect" if help=>vec![args[0].clone(),"--help".into()],
        "inspect"=>{
            if args.len()!=4 {return Err("usage: stylit inspect <tokens|ast|ir> <input.luau>".into());}
            let mode=match args[2].as_str(){"tokens"=>"--dump-tokens","ast"=>"--dump-ast","ir"=>"--dump-ir",_=>return Err("inspect mode must be tokens, ast or ir".into())};
            vec![args[0].clone(),mode.into(),args[3].clone()]
        },
        "run" if help=>vec![args[0].clone(),"--help".into()],
        "run"=>{
            if args.len()!=3 {return Err("usage: stylit run <input.luau>".into());}
            vec![args[0].clone(),"--run-ref".into(),args[2].clone()]
        },
        _ if !command.starts_with('-') && args.iter().skip(2).any(|s|s=="-o"||s=="--output"||s.starts_with("--output="))=>build_args(&args[0],&args[1..])?,
        _=>args,
    };
    validate(&normalized)?;Ok(normalized)
}

fn build_args(exe:&str,args:&[String])->Result<Vec<String>,String> {
    let mut words=Vec::new();
    for word in args {
        if word.starts_with("--") {
            if let Some((key,value))=word.split_once('=') {
                if key=="--comments" || (key!="--cff" && OPTIONS.iter().any(|s|s.name==key&&s.value.is_none())) {return Err(format!("{key} does not take a value"));}
                words.push(key.into());words.push(value.into());continue;
            }
        }
        words.push(word.clone());
    }
    let(mut input,mut output)=(None,None);let mut options=Vec::new();let mut seen=HashSet::new();let mut i=0;
    while i<words.len() {
        let flag=match words[i].as_str(){"-i"=>"--input","-o"=>"--output","-t"=>"--target","-p"=>"--preset","-s"=>"--seed",s=>s};
        let choice=matches!(flag,"--cff"|"--vm"|"--anti-tamper"|"--native"|"--syntax"|"--format");
        let path=matches!(flag,"--input"|"--output"|"--art"|"--payload"|"--map");
        let spec=OPTIONS.iter().find(|s|s.name==flag);
        if choice || path || spec.is_some_and(|s|s.value.is_some()) {
            if !seen.insert(flag.to_string()) {return Err(format!("{flag} may only be specified once"));}
            let value=words.get(i+1).filter(|s|!s.is_empty()&&!s.starts_with("--")&&!matches!(s.as_str(),"-h"|"-V"|"-i"|"-o"|"-t"|"-p"|"-s"))
                .ok_or_else(||format!("{flag} requires a value"))?;
            match flag {
                "--input"=>{if input.replace(value.clone()).is_some(){return Err("specify only one input path".into());}},
                "--output"=>output=Some(value.clone()),
                "--cff"=>options.push(match value.as_str(){"heavy"=>"--heavy-cff","light"=>"--light-cff","off"=>"--no-cff",_=>return Err("--cff requires heavy, light or off".into())}.into()),
                "--vm"=>match value.as_str(){"standard"=>{},"intense"=>options.push("--intense-vm-structure".into()),_=>return Err("--vm requires standard or intense".into())},
                "--anti-tamper"=>options.push(match value.as_str(){"on"=>"--antitamper","off"=>"--no-antitamper",_=>return Err("--anti-tamper requires on or off".into())}.into()),
                "--native"=>match value.as_str(){"allow"|"deny"=>options.extend(["--native-exemptions".into(),if value=="allow"{"allow-explicit".into()}else{"deny-user".into()}]),"virtualize"=>options.push("--virtualize-user-exemptions".into()),_=>return Err("--native requires allow, deny or virtualize".into())},
                "--syntax"=>options.push(match value.as_str(){"classic"=>"--no-modern-syntax","modern"=>"--modern-syntax",_=>return Err("--syntax requires classic or modern".into())}.into()),
                "--format"=>match value.as_str(){"minified"=>{},"multiline"=>options.push("--multiline".into()),_=>return Err("--format requires minified or multiline".into())},
                "--art"|"--payload"|"--map"=>options.extend([match flag{"--art"=>"--ascii-art","--payload"=>"--payload-output",_=>"--debug-map"}.into(),value.clone()]),
                _=>options.extend([flag.to_string(),value.clone()]),
            }
            i+=2;continue;
        }
        if flag=="--comments" {options.push("--comment-structures".into());}
        else if spec.is_some() || flag=="--require-authentication" {options.push(flag.to_string());}
        else if flag.starts_with('-') {return Err(unknown(flag));}
        else if input.replace(words[i].clone()).is_some() {return Err(format!("unexpected argument {:?}; use -o for the output path",words[i]));}
        i+=1;
    }
    let input=input.ok_or("missing input path; usage: stylit obfuscate <input> -o <output>")?;
    let output=output.ok_or("missing output path; use -o <output> or --output <output>")?;
    let mut normalized=vec![exe.into(),input,output];normalized.extend(options);Ok(normalized)
}

fn unknown(name:&str)->String {
    // Bound work for malformed, arbitrarily long command-line arguments.
    fn distance(a:&str,b:&str)->usize {
        let mut row:Vec<usize>=(0..=b.len()).collect();
        for (i,x) in a.bytes().enumerate() {
            let mut previous=row[0];row[0]=i+1;
            for (j,y) in b.bytes().enumerate() {
                let old=row[j+1];
                row[j+1]=(row[j+1]+1).min(row[j]+1).min(previous+usize::from(x!=y));
                previous=old;
            }
        }
        row[b.len()]
    }
    let suggestion=if name.len()<=80 {
        OPTIONS.iter().map(|o|(distance(name,o.name),o.name)).min()
            .filter(|(d,_)|*d<=3).map(|(_,s)|format!("; did you mean {s}?"))
    }else{None};
    format!("unknown option {name:?}{}. Use --help for supported options",suggestion.unwrap_or_default())
}

/// Reject invalid invocations before reading source, generating keys or emitting
/// files. Documented alias precedence is retained for existing build scripts.
pub fn validate(args:&[String])->Result<(),String> {
    let Some(command)=args.get(1).map(String::as_str) else {return Err(usage())};
    if matches!(command,"--help"|"-h"|"--version"|"-V") {
        if command=="--help" && args.len()==3 && args[2]=="legacy" {return Ok(());}
        return if args.len()==2 {Ok(())} else {Err(format!("{command} does not accept additional arguments"))};
    }
    if DEBUG_COMMANDS.contains(&command) {
        if args.len()!=3 || args[2].starts_with("--") {
            return Err(format!("usage: stylit {command} <file.luau> (exactly one input path)"));
        }
        return Ok(());
    }
    if command.starts_with('-') {return Err(unknown(command));}
    if args.get(2).is_none_or(|s|s.starts_with('-')) {
        return Err("missing output path; usage: stylit obfuscate <input.luau> -o <output.luau> [OPTIONS]".into());
    }
    let mut seen=HashSet::new();let mut i=3;
    while i<args.len() {
        let flag=args[i].as_str();
        if flag=="--require-authentication" {return Err("--require-authentication is unavailable: runtime HashLib/HMAC validation was removed".into());}
        let Some(spec)=OPTIONS.iter().find(|spec|spec.name==flag) else {
            return Err(if flag.starts_with('-') {unknown(flag)} else {format!("unexpected argument {flag:?}; options must follow the two input/output paths")});
        };
        if let Some(value_name)=spec.value {
            if !seen.insert(flag) {return Err(format!("{flag} may only be specified once"));}
            let value=args.get(i+1).filter(|v|!v.starts_with("--") && v.as_str()!="-h" && v.as_str()!="-V")
                .ok_or_else(||format!("{flag} requires <{value_name}>"))?;
            if flag=="--target" && !matches!(value.as_str(),"sandbox"|"roblox") {
                return Err(format!("--target requires sandbox or roblox; got {value:?}"));
            }
            if flag=="--seed" && value.parse::<u64>().is_err() {
                return Err("--seed requires an unsigned 64-bit decimal integer (0..18446744073709551615)".into());
            }
            i+=1;
        }
        i+=1;
    }
    crate::config::Preset::parse(args)?;
    crate::cff::Options::parse(args)?;
    crate::output_syntax::enabled(args)?;
    crate::report::NativePolicy::parse(args)?;
    if args.iter().any(|s|s=="--test-deterministic-crypto") && !args.iter().any(|s|s=="--seed") {
        return Err("--test-deterministic-crypto requires an explicit --seed; never distribute test builds".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    fn check(args:&[&str])->Result<(),String> {
        super::validate(&std::iter::once("stylit").chain(args.iter().copied()).map(str::to_owned).collect::<Vec<_>>())
    }
    #[test]
    fn rejects_invalid_invocations_before_compilation() {
        for args in [vec!["in"],vec!["in","--preset","fast"],vec!["--dump-ir"],vec!["--run-ref","in","extra"],vec!["--version","extra"],vec!["--unknown"]] {
            assert!(check(&args).is_err(),"{args:?}");
        }
        for tail in [vec!["--seed"],vec!["--seed","--compact"],vec!["--seed","-1"],vec!["--seed","18446744073709551616"],vec!["--preset","wrong"],vec!["--target","wrong"],vec!["--native-exemptions","wrong"],vec!["--ascii-art"],vec!["--debug-map","--compact"],vec!["--payload-output"],vec!["--seed","1","--seed","2"],vec!["--modern-syntax","--no-modern-syntax"],vec!["--no-cff","--cff"],vec!["--heavy-cff","--light-cff"],vec!["--test-deterministic-crypto"],vec!["extra"]] {
            let mut args=vec!["in","out"];args.extend(tail);
            assert!(check(&args).is_err(),"{args:?}");
        }
        assert!(check(&["in","out","--targte","roblox"]).unwrap_err().contains("did you mean --target"));
    }
    #[test]
    fn preserves_commands_aliases_and_documented_precedence() {
        for command in ["--help","-h","--version","-V"] {check(&[command]).unwrap();}
        for command in super::DEBUG_COMMANDS {check(&[command,"in"]).unwrap();}
        for tail in [vec![],vec!["--seed","9023744658744808297"],vec!["--seed","18446744073709551615"],vec!["--preset","fast","--hardened"],vec!["--target","sandbox","--roblox"],vec!["--antitamper","--no-antitamper"],vec!["--sensitive","--native-exemptions","allow-explicit"],vec!["--cff","--light-cff","--flatten"],vec!["--hardened","--compact","--roblox-const","--legacy","--lint-style","--ascii-art","-art.txt"]] {
            let mut args=vec!["in","out"];args.extend(tail);check(&args).unwrap();
        }
        let help=super::usage();
        for option in ["--output","--target","--preset","--cff","--vm","--syntax","--anti-tamper","--native"] {assert!(help.contains(option));}
        for option in super::OPTIONS {assert!(super::legacy_usage().contains(option.name));}
    }

    #[test]
    fn new_commands_normalize_without_changing_build_semantics() {
        let parse=|words:&[&str]|super::parse(std::iter::once("stylit").chain(words.iter().copied()).map(str::to_string).collect::<Vec<_>>());
        let a=parse(&["obfuscate","in","-o","out","-t","roblox","-p","hardened","--cff=light","--syntax","modern","--anti-tamper","off"]).unwrap();
        assert_eq!(&a[1..],["in","out","--target","roblox","--preset","hardened","--light-cff","--modern-syntax","--no-antitamper"]);
        assert_eq!(parse(&["build","--output=out","--input=in"]).unwrap(),parse(&["in","-o","out"]).unwrap());
        assert_eq!(parse(&["inspect","ir","in"]).unwrap()[1],"--dump-ir");
        assert_eq!(parse(&["run","in"]).unwrap()[1],"--run-ref");
        assert_eq!(parse(&["obfuscate","--help"]).unwrap()[1],"--help");
        for words in [vec!["obfuscate","in"],vec!["obfuscate","in","-o","out","--cff","bad"],vec!["obfuscate","in","-o","out","--syntax","bad"],vec!["obfuscate","in","--input","other","-o","out"],vec!["obfuscate","in","-o","out","-o","other"],vec!["inspect","bad","in"]] {assert!(parse(&words).is_err(),"{words:?}");}
    }
}
