//! One root string carries independently encrypted VM1 and VM3 sections.
//! LNX is a transport marker, not authentication. VM3's key gate is unchanged.
use crate::{emit,lexer,token::Tok};
use std::ops::Range;

pub const ROOT_MARKER:&str="[==[LF_ROOT_PAYLOAD]==]";
pub const STAGE_SLICE:&str="[==[LF_VM1_SLICE]==]";
pub const VM2_SLICE:&str="[==[LF_VM2_SLICE]==]";
pub const CACHE_SLICE:&str="[==[LF_CACHE_PLAN_SLICE]==]";
pub const BRANCH_SLICE:&str="[==[LF_BRANCH_DIRECTORY_SLICE]==]";

pub struct Bundle {
    pub text:String,
    pub stage:(usize,usize),
    pub main:(usize,usize),
    pub vm2:(usize,usize),
    pub cache:(usize,usize),
    pub branches:(usize,usize),
    stage_literal:Option<Range<usize>>,
}

impl Bundle {
    pub fn new(stage:&str,main:&str,vm2:&str,seed:u64)->Self {
        Self::with_cache(stage,main,vm2,"",seed)
    }

    pub fn with_cache(stage:&str,main:&str,vm2:&str,cache:&str,seed:u64)->Self {
        Self::with_branches(stage,main,vm2,cache,"",seed)
    }

    pub fn with_branches(stage:&str,main:&str,vm2:&str,cache:&str,branches:&str,seed:u64)->Self {
        let (tokens,spans)=lexer::lex_spanned(stage).expect("VM1 source lexes");
        // The bootstrap's encrypted payload is the long string in its direct
        // local decoder assignment. Raw user strings are quoted by the emitter.
        let mut found=None;
        for (i,t) in tokens.iter().enumerate() {
            if let Tok::LongStr(data)=&t.tok {
                let direct=i>=5 && tokens[i-5].is_kw("local")
                    && matches!(tokens[i-4].tok,Tok::Name(_)) && tokens[i-3].is_sym("=")
                    && matches!(tokens[i-2].tok,Tok::Name(_)) && tokens[i-1].is_sym("(")
                    && tokens[i+1].is_sym(")");
                let method=i>=7 && tokens[i-7].is_kw("local")
                    && matches!(tokens[i-6].tok,Tok::Name(_)) && tokens[i-5].is_sym("=")
                    && matches!(tokens[i-4].tok,Tok::Name(_)) && (tokens[i-3].is_sym(":") || tokens[i-3].is_sym("."))
                    && matches!(tokens[i-2].tok,Tok::Name(_)) && tokens[i-1].is_sym("(") && tokens[i+1].is_sym(")");
                if direct || method {
                    assert!(found.is_none(),"VM1 has more than one payload assignment");
                    found=Some((spans[i].clone(),String::from_utf8(data.clone()).expect("encoded VM1 payload is ASCII")));
                }
            }
        }
        // The application-backend receiver has one transport member instead of the
        // legacy bootstrap's direct decoder argument.
        if found.is_none() {
            for (i,t) in tokens.iter().enumerate() {
                if let Tok::LongStr(data)=&t.tok {
                    if i>=2 && matches!(tokens[i-2].tok,Tok::Name(_)) && tokens[i-1].is_sym("=") {
                        assert!(found.is_none(),"receiver stage has more than one root payload");
                        found=Some((spans[i].clone(),String::from_utf8(data.clone()).expect("encoded receiver payload is ASCII")));
                    }
                }
            }
        }
        let data=found.as_ref().map(|(_,s)|s.as_str()).unwrap_or("");
        // Remove the stable `LNX{...}` magic prefix: frame the combined payload
        // using per-build random symbols drawn from the ciphertext alphabet itself.
        let mut pad_rng=emit::Rng::new(seed^0x91c4_3b7a_2e08_5f1d);
        let alpha=emit::payload_alphabet(seed);
        let head_len=(pad_rng.next()%6+2) as usize;
        let tail_len=(pad_rng.next()%6+2) as usize;
        let mut text=String::with_capacity(main.len()+data.len()+vm2.len()+cache.len()+branches.len()+head_len+tail_len);
        for _ in 0..head_len {text.push(alpha[(pad_rng.next()%64) as usize] as char);}
        let append=|text:&mut String,s:&str| {let start=text.len()+1;text.push_str(s);(start,text.len())};
        let mut order=vec![(0,data),(1,main),(2,vm2)];
        if !cache.is_empty() {order.push((3,cache));}
        if !branches.is_empty() {order.push((4,branches));}
        emit::Rng::new(seed^0x45a8_19d3_f672_b0ce).shuffle(&mut order);
        let mut spans=[(0,0);5];
        for (index,section) in order {spans[index]=append(&mut text,section);}
        for _ in 0..tail_len {text.push(alpha[(pad_rng.next()%64) as usize] as char);}
        Self{text,stage:spans[0],main:spans[1],vm2:spans[2],cache:spans[3],branches:spans[4],stage_literal:found.map(|(span,_)|span)}
    }

    pub fn literal(&self,mut level:usize)->String {
        level=level.max(1);
        while self.text.contains(&format!("]{}]","=".repeat(level))) {level+=1;}
        let eq="=".repeat(level);format!("[{eq}[{}]{eq}]",self.text)
    }

    pub fn slice(&self,receiver:&str,field:&str,stage:bool)->String {
        let (start,end)=if stage {self.stage} else {self.main};
        format!("ssub({receiver}.{field},{start},{end})")
    }

    pub fn vm2_slice(&self,receiver:&str,field:&str)->String {
        format!("ssub({receiver}.{field},{},{})",self.vm2.0,self.vm2.1)
    }

    pub fn cache_slice(&self,receiver:&str,field:&str)->String {
        format!("ssub({receiver}.{field},{},{})",self.cache.0,self.cache.1)
    }

    pub fn branch_slice(&self,receiver:&str,field:&str)->String {
        format!("ssub({receiver}.{field},{},{})",self.branches.0,self.branches.1)
    }

    pub fn stage_code(&self,stage:&str,expression:&str)->String {
        if let Some(span)=&self.stage_literal {
            format!("{}{}{}",&stage[..span.start],expression,&stage[span.end..])
        } else {stage.into()}
    }

    pub fn install_stage(&self,body:&str,stage:&str)->String {
        let (tokens,spans)=lexer::lex_spanned(body).expect("staged main source lexes");
        let at=spans.iter().position(|span|&body[(*span).clone()]==crate::antitamper::STAGE_MARKER).expect("VM1 insertion marker exists");
        let code=if let Some(data)=&self.stage_literal {
            // Find the already-renamed slice binding inside the existing
            // vararg wrapper. No extra argument or stack frame reaches VM1.
            let local=(0..at).rev().find(|&i|tokens[i].is_kw("local")).expect("VM1 slice binding exists");
            assert!(tokens[local+2].is_sym("="));
            let Tok::Name(name)=&tokens[local+1].tok else {panic!("VM1 slice binding is a name")};
            format!("{}{}{}",&stage[..data.start],name,&stage[data.end..])
        } else {stage.to_string()};
        let mark=&spans[at];format!("{}{}{}",&body[..mark.start],code,&body[mark.end..])
    }
}

#[cfg(test)]
mod cache_tests {
    #[test]
    fn shuffled_sections_keep_exact_boundaries_and_one_literal() {
        for seed in [1,7,9023744658744808297] {
            let b=super::Bundle::with_cache("local P=b64dec([==[stage]==])","main","constants","lifetimes",seed);
            for (span,value) in [(b.stage,"stage"),(b.main,"main"),(b.vm2,"constants"),(b.cache,"lifetimes")] {
                assert_eq!(&b.text[span.0-1..span.1],value);
            }
            assert_eq!(crate::lexer::lex(&b.literal(1)).unwrap().iter().filter(|t|matches!(t.tok,crate::token::Tok::LongStr(_))).count(),1);
            assert!(!b.stage_code("local P=b64dec([==[stage]==])","Shared").contains("[==[stage]==]"));
            let old=super::Bundle::new("local P=b64dec([==[stage]==])","main","constants",seed);
            assert_eq!(old.cache,(0,0));
            assert_eq!(old.branches,(0,0));
            let shared=super::Bundle::with_branches("local P=b64dec([==[stage]==])","main","constants","lifetimes","branch-directory",seed);
            for (span,value) in [(shared.stage,"stage"),(shared.main,"main"),(shared.vm2,"constants"),(shared.cache,"lifetimes"),(shared.branches,"branch-directory")] {
                assert_eq!(&shared.text[span.0-1..span.1],value);
            }
            assert_eq!(crate::lexer::lex(&shared.literal(1)).unwrap().iter().filter(|t|matches!(t.tok,crate::token::Tok::LongStr(_))).count(),1);
            assert_eq!(shared.branch_slice("Root","Data"),format!("ssub(Root.Data,{},{})",shared.branches.0,shared.branches.1));
        }
    }
}

pub fn legacy_field(seed:u64,stage:&str,globals:&[String])->String {
    let mut used=emit::LOCAL_NAMES.iter().chain(emit::INTERNAL_NAMES).chain(crate::token::KEYWORDS).map(|n|n.to_string()).collect::<std::collections::HashSet<_>>();
    used.extend(globals.iter().cloned());
    for t in lexer::lex(stage).expect("VM1 source lexes") {if let Tok::Name(n)=t.tok {used.insert(n);}}
    emit::NamePool::new().next(&mut emit::Rng::new(seed^0xe034_79a1_2d86_b5fc),&mut used)
}
