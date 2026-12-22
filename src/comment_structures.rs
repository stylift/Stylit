//! Opt-in source decoration, applied after all code rewriting/minification.
//! Only lexer token boundaries are decorated; encrypted strings stay untouched.
use crate::token::Tok;

/// Edit this Rust catalog to customize `--comment-structures` messages.
/// `{id}` is optional and expands to a random-looking, seed-derived hex marker.
pub const MESSAGES: &[&str] = &[
    "🎯 one step ahead of the game?",
    "⭐ skid reward!",
    "💻 claude pls help!",
    "⚙️ whats apikey?",
    "💳 mr poor",
    "🪤 its just footbox",
    "👀 loadstring=print ez deobf?",
    "🎫 mr rich",
    "🍩 coconut",
    "❗ beep",
    "⚠️ vac has detected your gameplay as irregular gameplay",
    "💢 bad new \"Global Cooldown 180 Days\"",
    "😸 Meow for me",
    "👂 my fav word",
    "☢️ bim bim bam bam",
    "💲 claude plan claude plan",
    "🥩 i cant code on my shi",
    "✨ untrustable",
    "👀 1000$ lua?",
    "🎯 missed due to resolver",
    "🎯 missed due to prediction error",
    "🛹 1 sit nn dog"
];

fn comment(message: &str, id: u32) -> String {
    // Inline comments must preserve line numbers, including custom messages.
    let clean=message.replace("{id}",&format!("{id:08x}"))
        .chars().map(|c|if c.is_control() {' '} else {c}).collect::<String>();
    let mut level=0;
    while clean.contains(&format!("]{}]","=".repeat(level))) {level+=1;}
    let eq="=".repeat(level);
    // Padding prevents a trailing ']' in a custom message overlapping the closer.
    format!(" --[{eq}[ {clean} ]{eq}] ")
}

pub fn apply(source: &str, seed: u64) -> Result<(String,usize),String> {
    with_messages(source,seed,MESSAGES)
}

fn with_messages(source: &str, seed: u64, messages: &[&str]) -> Result<(String,usize),String> {
    if messages.is_empty() || messages.iter().any(|m|m.trim().is_empty()) {
        return Err("comment-structures requires a nonempty Rust message catalog and nonblank messages".into());
    }
    let (tokens,spans)=crate::lexer::lex_spanned(source).map_err(|e|e.to_string())?;
    let mut rng=crate::emit::Rng::new(seed^0x6d94_2f8a_01c7_53be);
    let mut out=String::with_capacity(source.len());
    let mut copied=0;let mut count=0;let mut previous=None;
    for (i,token) in tokens.iter().enumerate() {
        let anchor=matches!(token.tok,Tok::Kw("then"|"do"|"else"|"end"|"repeat")|Tok::Sym(";"|"}"));
        if !anchor {continue;}
        // One comment for `end;` / `};`, rather than two adjacent decorations.
        if matches!(token.tok,Tok::Kw("end")|Tok::Sym("}")) && tokens.get(i+1).is_some_and(|t|t.is_sym(";")) {continue;}
        let mut index=(rng.next()%(messages.len() as u64)) as usize;
        if messages.len()>1 && previous==Some(index) {index=(index+1+(rng.next()%((messages.len()-1) as u64)) as usize)%messages.len();}
        previous=Some(index);
        let end=spans[i].end;
        out.push_str(&source[copied..end]);
        out.push_str(&comment(messages[index],rng.next() as u32));
        copied=end;count+=1;
    }
    out.push_str(&source[copied..]);
    Ok((out,count))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn kinds(source:&str)->Vec<Tok> {crate::lexer::lex(source).unwrap().into_iter().map(|t|t.tok).collect()}

    #[test]
    fn decorates_all_three_roles_without_changing_tokens_or_strings() {
        let source=r#"-- existing comment
local payload=[==[end; then else } 🦊]==];local text="do; end";
local function VM1(x) if x then return 1 else return 2 end end;
local function VM2(x) while x>0 do x-=1 end;return x end;
local function VM3() local t={};for i=1,3 do t[i]=VM2(i) end;return t end;
return VM1(VM3())"#;
        let (out,count)=apply(source,42).unwrap();
        assert!(count>=12);
        assert_eq!(kinds(source),kinds(&out));
        assert_eq!(source.lines().count(),out.lines().count());
        assert!(out.contains("[==[end; then else } 🦊]==]"));
        crate::parser::parse(&out).unwrap();
        for role in ["VM1","VM2","VM3"] {
            let body=out.split(&format!("function {role}")).nth(1).unwrap().split("local function").next().unwrap();
            assert!(body.contains(" --["));
        }
    }

    #[test]
    fn seed_controls_messages_and_custom_delimiters_are_safe() {
        let source="local x={};if true then x[1]=1 else x[2]=2 end;return x";
        let (a,n)=apply(source,7).unwrap();
        assert_eq!((a.clone(),n),apply(source,7).unwrap());
        assert_ne!(a,apply(source,42).unwrap().0);
        for msg in ["👀 My own message {id}","ends with ]", "closes ]] and ]=] and ]==]", "line\nreturn error('bad')\r\0"] {
            let (out,_)=with_messages(source,7,&[msg]).unwrap();
            assert_eq!(kinds(source),kinds(&out));
            assert_eq!(source.lines().count(),out.lines().count());
            crate::parser::parse(&out).unwrap();
        }
        assert!(with_messages(source,7,&[]).is_err());
        assert!(with_messages(source,7,&[" "]).is_err());
    }
}
