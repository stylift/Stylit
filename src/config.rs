//! Explicit compile-time tradeoffs. No runtime environment configuration.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Preset {Fast,Balanced,Hardened}
impl Preset {
    pub fn parse(args:&[String])->Result<Self,String> {
        if let Some(at)=args.iter().position(|a|a=="--preset") {
            match args.get(at+1).map(String::as_str) {Some("fast")=>Ok(Self::Fast),Some("balanced")=>Ok(Self::Balanced),Some("hardened")=>Ok(Self::Hardened),_=>Err("--preset requires fast, balanced, or hardened".into())}
        } else if args.iter().any(|a|a=="--hardened") {Ok(Self::Hardened)} else {Ok(Self::Balanced)}
    }
    pub fn name(self)->&'static str {match self {Self::Fast=>"fast",Self::Balanced=>"balanced",Self::Hardened=>"hardened"}}
}

#[cfg(test)]
mod tests {
    #[test]
    fn hardened_alias_selects_hardened_preset() {
        let args=["luafur","in.luau","out.luau","--hardened","--target","roblox"].map(String::from);
        assert_eq!(super::Preset::parse(&args).unwrap(),super::Preset::Hardened);
    }
}
