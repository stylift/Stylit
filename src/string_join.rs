//! Compiler-owned, known-string joins. Guest concatenation remains unchanged.
pub const MARKER:&str="__LF_INTERNAL_STRING_JOIN";
pub fn validate_guest(source:&str)->Result<(),String> {
    let tokens=crate::lexer::lex(source).map_err(|e|e.to_string())?;
    if tokens.iter().any(|t|t.is_name(MARKER)) {return Err(format!("{MARKER} is reserved for generated code"));}
    Ok(())
}
pub fn finish(source:&str)->Result<String,String> {
    let(tokens,spans)=crate::lexer::lex_spanned(source).map_err(|e|e.to_string())?;
    let mut edits=Vec::new();let mut i=0;
    while i<tokens.len() {
        if !tokens[i].is_name(MARKER) {i+=1;continue;}
        if i+1>=tokens.len() || !tokens[i+1].is_sym("(") {return Err("invalid internal string join".into());}
        let mut depth=1;let mut j=i+2;let mut begin=j;let mut parts=Vec::new();
        while j<tokens.len() {
            if tokens[j].is_sym("(") || tokens[j].is_sym("[") || tokens[j].is_sym("{") {depth+=1;}
            else if tokens[j].is_sym(")") || tokens[j].is_sym("]") || tokens[j].is_sym("}") {
                depth-=1;if depth==0 {if j==begin{return Err("empty internal join operand".into());}parts.push(&source[spans[begin].start..spans[j-1].end]);break;}
            }
            if depth==1 && tokens[j].is_sym(",") {if j==begin{return Err("empty internal join operand".into());}parts.push(&source[spans[begin].start..spans[j-1].end]);begin=j+1;}
            j+=1;
        }
        if depth!=0 || parts.len()<2 {return Err("invalid internal string join arguments".into());}
        let mut replacement=String::from("`");
        for part in parts {replacement.push_str("{(");replacement.push_str(&finish(part)?);replacement.push_str(")}");}
        replacement.push('`');edits.push((spans[i].start,spans[j].end,replacement));i=j+1;
    }
    let mut result=String::with_capacity(source.len());let mut end=0;
    for(a,b,value)in edits {result.push_str(&source[end..a]);result.push_str(&value);end=b;}
    result.push_str(&source[end..]);Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn joins_only_marked_expressions_after_renaming() {
        assert_eq!(finish("local s=__LF_INTERNAL_STRING_JOIN(a,f(b,c),__LF_INTERNAL_STRING_JOIN(d,e))").unwrap(),"local s=`{(a)}{(f(b,c))}{(`{(d)}{(e)}`)}`");
        let untouched="-- __LF_INTERNAL_STRING_JOIN(x,y)\nreturn '__LF_INTERNAL_STRING_JOIN(x,y)', a..b";
        assert_eq!(finish(untouched).unwrap(),untouched);
        assert!(finish("__LF_INTERNAL_STRING_JOIN(a)").is_err());
        assert!(finish("__LF_INTERNAL_STRING_JOIN(a,)").is_err());
        assert!(validate_guest("local __LF_INTERNAL_STRING_JOIN=1").is_err());
        assert!(validate_guest("return '__LF_INTERNAL_STRING_JOIN'").is_ok());
    }
}
