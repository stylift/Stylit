//! Luau tokenizer.
//!
//! Produces a flat `Vec<Token>` ending in [`Tok::Eof`]. Tracks 1-based line
//! numbers (including newlines inside strings and long comments) so the parser
//! can implement `LF_LINE` and report useful errors. Unsupported bytes are an
//! error rather than silently dropped.

use crate::token::{Tok, Token, KEYWORDS, SYMBOLS};

#[derive(Debug)]
pub struct LexError {
    pub message: String,
    pub line: u32,
}

impl std::fmt::Display for LexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "lex error on line {}: {}", self.line, self.message)
    }
}

struct Lexer<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: u32,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Lexer { bytes: src.as_bytes(), pos: 0, line: 1 }
    }

    fn err<T>(&self, message: impl Into<String>) -> Result<T, LexError> {
        Err(LexError { message: message.into(), line: self.line })
    }

    fn peek(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> u8 {
        let b = self.bytes[self.pos];
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
        }
        b
    }

    /// If a long-bracket opener (`[[`, `[=[`, `[==[`, …) begins at `self.pos`,
    /// return its `=` level and advance past the opener; otherwise `None`.
    fn try_long_open(&mut self) -> Option<usize> {
        if self.peek(0) != Some(b'[') {
            return None;
        }
        let mut n = 1;
        while self.peek(n) == Some(b'=') {
            n += 1;
        }
        if self.peek(n) == Some(b'[') {
            for _ in 0..=n {
                self.bump();
            }
            Some(n - 1)
        } else {
            None
        }
    }

    /// Consume a long-bracket body of the given `=` level, returning the raw
    /// inner bytes. A single leading newline right after the opener is dropped,
    /// matching Lua/Luau long-string semantics.
    fn long_body(&mut self, level: usize) -> Result<Vec<u8>, LexError> {
        // Lua normalizes newline sequences in long strings, including the
        // optional first newline which is omitted from the value.
        if matches!(self.peek(0),Some(b'\r'|b'\n')) {
            self.long_newline();
        }
        let mut out = Vec::new();
        loop {
            match self.peek(0) {
                None => return self.err("unterminated long bracket"),
                Some(b']') => {
                    // Is this the matching closer `]` + level*`=` + `]`?
                    let mut n = 0;
                    while self.peek(1 + n) == Some(b'=') {
                        n += 1;
                    }
                    if n == level && self.peek(1 + n) == Some(b']') {
                        for _ in 0..=(level + 1) {
                            self.bump();
                        }
                        return Ok(out);
                    }
                    out.push(self.bump());
                }
                Some(b'\r'|b'\n')=>{self.long_newline();out.push(b'\n');},
                Some(_) => out.push(self.bump()),
            }
        }
    }

    fn long_newline(&mut self) {
        let first=self.bump();
        if matches!((first,self.peek(0)),(b'\r',Some(b'\n'))|(b'\n',Some(b'\r'))) {self.bump();}
        else if first==b'\r' {self.line+=1;}
    }

    fn skip_trivia(&mut self) -> Result<(), LexError> {
        loop {
            match self.peek(0) {
                Some(b) if b.is_ascii_whitespace() => {
                    self.bump();
                }
                Some(b'-') if self.peek(1) == Some(b'-') => {
                    self.bump();
                    self.bump();
                    if let Some(level) = self.try_long_open() {
                        self.long_body(level)?; // long comment
                    } else {
                        while !matches!(self.peek(0), None | Some(b'\n')) {
                            self.bump();
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn short_string(&mut self, quote: u8) -> Result<Vec<u8>, LexError> {
        self.bump(); // opening quote
        let mut out = Vec::new();
        loop {
            match self.peek(0) {
                None => return self.err("unterminated string"),
                Some(b'\n') => return self.err("unterminated string (newline)"),
                Some(b) if b == quote => {
                    self.bump();
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.bump();
                    self.escape(&mut out)?;
                }
                Some(_) => out.push(self.bump()),
            }
        }
    }

    fn escape(&mut self, out: &mut Vec<u8>) -> Result<(), LexError> {
        let Some(e) = self.peek(0) else {
            return self.err("unterminated escape");
        };
        match e {
            b'n' => { self.bump(); out.push(b'\n'); }
            b'r' => { self.bump(); out.push(b'\r'); }
            b't' => { self.bump(); out.push(b'\t'); }
            b'a' => { self.bump(); out.push(0x07); }
            b'b' => { self.bump(); out.push(0x08); }
            b'f' => { self.bump(); out.push(0x0c); }
            b'v' => { self.bump(); out.push(0x0b); }
            b'\\' => { self.bump(); out.push(b'\\'); }
            b'"' => { self.bump(); out.push(b'"'); }
            b'\'' => { self.bump(); out.push(b'\''); }
            b'`' => { self.bump(); out.push(b'`'); }
            b'\r' => {
                self.bump();
                if self.peek(0) == Some(b'\n') {
                    self.bump();
                }
                out.push(b'\n');
            }
            b'\n' => { self.bump(); out.push(b'\n'); }
            b'x' => {
                self.bump();
                let mut value = 0u8;
                for _ in 0..2 {
                    let Some(h) = self.peek(0).and_then(hex_val) else {
                        return self.err("\\x needs two hex digits");
                    };
                    value = value << 4 | h;
                    self.bump();
                }
                out.push(value);
            }
            b'z' => {
                self.bump();
                while matches!(self.peek(0), Some(b) if b.is_ascii_whitespace()) {
                    self.bump();
                }
            }
            b'u' => {
                self.bump();
                if self.peek(0) != Some(b'{') {
                    return self.err("\\u needs {");
                }
                self.bump();
                let mut cp = 0u32;
                let mut digits = 0;
                while let Some(h) = self.peek(0).and_then(hex_val) {
                    cp = cp << 4 | h as u32;
                    digits += 1;
                    self.bump();
                }
                if digits == 0 || self.peek(0) != Some(b'}') {
                    return self.err("malformed \\u{...}");
                }
                self.bump();
                match char::from_u32(cp) {
                    Some(c) => {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    }
                    None => return self.err("invalid unicode codepoint"),
                }
            }
            b'0'..=b'9' => {
                let mut value = 0u32;
                for _ in 0..3 {
                    match self.peek(0) {
                        Some(d @ b'0'..=b'9') => {
                            value = value * 10 + (d - b'0') as u32;
                            self.bump();
                        }
                        _ => break,
                    }
                }
                if value > 255 {
                    return self.err("decimal escape out of range");
                }
                out.push(value as u8);
            }
            // Luau's unescape fallback retains the escaped byte verbatim.
            // For example, "\s" is "s"; Lua patterns still use '%' escapes.
            // Structured hex/Unicode/decimal escapes are validated above.
            _ => out.push(self.bump()),
        }
        Ok(())
    }

    fn number(&mut self) -> Tok {
        let start = self.pos;
        if self.peek(0) == Some(b'0') && matches!(self.peek(1), Some(b'x' | b'X' | b'b' | b'B')) {
            self.bump();
            self.bump();
            while matches!(self.peek(0), Some(b) if b.is_ascii_alphanumeric() || b == b'_') {
                self.bump();
            }
        } else {
            while matches!(self.peek(0), Some(b) if b.is_ascii_digit() || b == b'_') {
                self.bump();
            }
            if self.peek(0) == Some(b'.') && self.peek(1) != Some(b'.') {
                self.bump();
                while matches!(self.peek(0), Some(b) if b.is_ascii_digit() || b == b'_') {
                    self.bump();
                }
            }
            if matches!(self.peek(0), Some(b'e' | b'E')) {
                self.bump();
                if matches!(self.peek(0), Some(b'+' | b'-')) {
                    self.bump();
                }
                while matches!(self.peek(0), Some(b) if b.is_ascii_digit() || b == b'_') {
                    self.bump();
                }
            }
        }
        // Safe: numeric lexemes are ASCII.
        Tok::Num(std::str::from_utf8(&self.bytes[start..self.pos]).unwrap().to_string())
    }

    fn name(&mut self) -> Tok {
        let start = self.pos;
        self.bump();
        while matches!(self.peek(0), Some(b) if b.is_ascii_alphanumeric() || b == b'_') {
            self.bump();
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        if let Some(&kw) = KEYWORDS.iter().find(|k| **k == text) {
            Tok::Kw(kw)
        } else {
            Tok::Name(text.to_string())
        }
    }

    /// Scan an interpolation expression through its matching closing brace.
    /// Strings, comments and nested interpolations own their delimiters.
    fn interp_expression(&mut self) -> Result<usize, LexError> {
        let mut depth=1;
        loop {
            self.skip_trivia()?;
            match self.peek(0) {
                None=>return self.err("unterminated interpolation expression"),
                Some(b'{')=>{self.bump();depth+=1;},
                Some(b'}')=>{let end=self.pos;self.bump();depth-=1;if depth==0{return Ok(end);}},
                Some(q @ (b'\''|b'"'))=>{self.short_string(q)?;},
                Some(b'`')=>{self.interp()?;},
                Some(b'[')=>{if let Some(level)=self.try_long_open(){self.long_body(level)?;}else{self.bump();}},
                Some(_)=>{self.bump();},
            }
        }
    }

    fn interp_escape(&mut self,out:&mut Vec<u8>)->Result<(),LexError> {
        self.bump(); // backslash
        if matches!(self.peek(0),Some(b'{'|b'}')) {out.push(self.bump());Ok(())}
        else {self.escape(out)}
    }

    /// Preserve the original UTF-8 and escape spelling for the parser.
    fn interp(&mut self) -> Result<Tok, LexError> {
        self.bump(); // opening backtick
        let start=self.pos;
        loop {
            match self.peek(0) {
                None | Some(b'\n'|b'\r') => return self.err("unterminated interpolated string"),
                Some(b'`') => {
                    let end=self.pos;
                    self.bump();
                    return Ok(Tok::Interp(std::str::from_utf8(&self.bytes[start..end]).unwrap().to_string()));
                }
                Some(b'\\') => {self.interp_escape(&mut Vec::new())?;},
                Some(b'{')=>{self.bump();self.interp_expression()?;},
                Some(_) => {self.bump();},
            }
        }
    }

    fn symbol(&mut self) -> Result<Tok, LexError> {
        let rest = &self.bytes[self.pos..];
        for sym in SYMBOLS {
            if rest.starts_with(sym.as_bytes()) {
                for _ in 0..sym.len() {
                    self.bump();
                }
                return Ok(Tok::Sym(sym));
            }
        }
        self.err(format!("unexpected byte 0x{:02x}", self.bytes[self.pos]))
    }
}

pub(crate) enum InterpolationPart { Literal(Vec<u8>), Expression(String) }

/// Split with the same lexical rules used to locate the outer backtick.
pub(crate) fn interpolation_parts(raw:&str)->Result<Vec<InterpolationPart>,LexError> {
    let mut lx=Lexer::new(raw);let mut parts=Vec::new();let mut literal=Vec::new();
    while let Some(b)=lx.peek(0) {match b {
        b'\\'=>lx.interp_escape(&mut literal)?,
        b'{'=>{
            if !literal.is_empty(){parts.push(InterpolationPart::Literal(std::mem::take(&mut literal)));}
            lx.bump();let start=lx.pos;let end=lx.interp_expression()?;
            parts.push(InterpolationPart::Expression(raw[start..end].to_string()));
        },
        _=>literal.push(lx.bump()),
    }}
    if !literal.is_empty(){parts.push(InterpolationPart::Literal(literal));}
    Ok(parts)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn lex(src: &str) -> Result<Vec<Token>, LexError> {
    lex_spanned(src).map(|(tokens, _)| tokens)
}

/// Original byte ranges, including literal spelling, for source-preserving edits.
pub(crate) fn lex_spanned(src: &str) -> Result<(Vec<Token>, Vec<std::ops::Range<usize>>), LexError> {
    let mut lx = Lexer::new(src);
    let mut out = Vec::new();
    let mut spans = Vec::new();
    loop {
        lx.skip_trivia()?;
        let start = lx.pos;
        let line = lx.line;
        let tok = match lx.peek(0) {
            None => {
                out.push(Token { tok: Tok::Eof, line });
                spans.push(start..start);
                return Ok((out, spans));
            }
            Some(b'"') | Some(b'\'') => {
                let quote = lx.peek(0).unwrap();
                Tok::Str(lx.short_string(quote)?)
            }
            Some(b'`') => lx.interp()?,
            Some(b'[') if matches!(lx.peek(1), Some(b'[') | Some(b'=')) => {
                // Only a real long-open; a bare `[` index is handled below.
                if let Some(level) = lx.try_long_open() {
                    Tok::LongStr(lx.long_body(level)?)
                } else {
                    lx.symbol()?
                }
            }
            Some(b) if b.is_ascii_digit() => lx.number(),
            Some(b'.') if matches!(lx.peek(1), Some(d) if d.is_ascii_digit()) => lx.number(),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => lx.name(),
            Some(_) => lx.symbol()?,
        };
        out.push(Token { tok, line });
        spans.push(start..lx.pos);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<Tok> {
        lex(src).unwrap().into_iter().map(|t| t.tok).collect()
    }

    #[test]
    fn keywords_vs_contextual_names() {
        assert_eq!(
            kinds("local continue type export"),
            vec![
                Tok::Kw("local"),
                Tok::Name("continue".into()),
                Tok::Name("type".into()),
                Tok::Name("export".into()),
                Tok::Eof,
            ]
        );
    }

    #[test]
    fn numeric_literal_forms_keep_raw_spelling() {
        assert_eq!(
            kinds("0xABC 0b1010 1_000 3.14 1e-3 .5"),
            vec![
                Tok::Num("0xABC".into()),
                Tok::Num("0b1010".into()),
                Tok::Num("1_000".into()),
                Tok::Num("3.14".into()),
                Tok::Num("1e-3".into()),
                Tok::Num(".5".into()),
                Tok::Eof,
            ]
        );
    }

    #[test]
    fn dotdot_is_not_eaten_by_number() {
        assert_eq!(
            kinds("a..b"),
            vec![Tok::Name("a".into()), Tok::Sym(".."), Tok::Name("b".into()), Tok::Eof]
        );
    }

    #[test]
    fn all_compound_operators() {
        assert_eq!(
            kinds("+= -= *= /= //= %= ^= ..="),
            vec![
                Tok::Sym("+="), Tok::Sym("-="), Tok::Sym("*="), Tok::Sym("/="),
                Tok::Sym("//="), Tok::Sym("%="), Tok::Sym("^="), Tok::Sym("..="),
                Tok::Eof,
            ]
        );
    }

    #[test]
    fn longest_match_for_ellipsis_and_colons() {
        assert_eq!(kinds("..."), vec![Tok::Sym("..."), Tok::Eof]);
        assert_eq!(kinds("::"), vec![Tok::Sym("::"), Tok::Eof]);
        assert_eq!(kinds("->"), vec![Tok::Sym("->"), Tok::Eof]);
    }

    #[test]
    fn string_escapes_decode_to_bytes() {
        assert_eq!(kinds(r#""a\n\t\65\x42\u{48}""#), vec![Tok::Str(b"a\n\tABH".to_vec()), Tok::Eof]);
    }

    #[test]
    fn unrecognized_short_string_escapes_match_luau() {
        assert_eq!(kinds(r#""\s\q\%\/\?\é""#),vec![Tok::Str("sq%/?é".as_bytes().to_vec()),Tok::Eof]);
        assert_eq!(kinds(r"'\s\q'"),vec![Tok::Str(b"sq".to_vec()),Tok::Eof]);
        // sample.original.luau:358: retain the native Lua-pattern value.
        assert_eq!(kinds(r#""^,%\s*(%d+)%s*,%s*(%d+)""#),vec![Tok::Str(b"^,%s*(%d+)%s*,%s*(%d+)".to_vec()),Tok::Eof]);
    }

    #[test]
    fn malformed_structured_escapes_still_fail() {
        for source in [r#""\xG0""#,r#""\x0""#,r#""\u{}""#,r#""\u{110000}""#,r#""\400""#,"\"unfinished\\"] {
            assert!(lex(source).is_err(),"accepted malformed escape: {source}");
        }
    }

    #[test]
    fn backslash_z_skips_whitespace() {
        assert_eq!(kinds("\"a\\z   \n  b\""), vec![Tok::Str(b"ab".to_vec()), Tok::Eof]);
    }

    #[test]
    fn long_string_drops_leading_newline_and_ignores_escapes() {
        assert_eq!(kinds("[[\nraw\\n]]"), vec![Tok::LongStr(b"raw\\n".to_vec()), Tok::Eof]);
        assert_eq!(kinds("[==[a]=]b]==]"), vec![Tok::LongStr(b"a]=]b".to_vec()), Tok::Eof]);
        assert_eq!(kinds("[[\r\na\r\nb\rc\n\rd]]"),vec![Tok::LongStr(b"a\nb\nc\nd".to_vec()),Tok::Eof]);
    }

    #[test]
    fn comments_line_and_long_are_skipped() {
        assert_eq!(kinds("a -- c\nb"), vec![Tok::Name("a".into()), Tok::Name("b".into()), Tok::Eof]);
        assert_eq!(
            kinds("a --[==[ c\nc ]==] b"),
            vec![Tok::Name("a".into()), Tok::Name("b".into()), Tok::Eof]
        );
    }

    #[test]
    fn bracket_index_is_not_a_long_string() {
        assert_eq!(
            kinds("t[1]"),
            vec![
                Tok::Name("t".into()), Tok::Sym("["), Tok::Num("1".into()), Tok::Sym("]"), Tok::Eof
            ]
        );
    }

    #[test]
    fn interpolation_captures_raw_inner() {
        assert_eq!(
            kinds("`total {x + 1}!`"),
            vec![Tok::Interp("total {x + 1}!".into()), Tok::Eof]
        );
    }

    #[test]
    fn interpolation_owns_nested_delimiters_and_expression_newlines() {
        let raw="Ω {\n if true then `inner {({x='}'}).x}` else [==[}`{]==]\n -- } ` comment\n} Σ";
        let tokens=lex(&format!("`{raw}`\nlocal after=1")).unwrap();
        assert_eq!(tokens[0].tok,Tok::Interp(raw.into()));
        assert_eq!(tokens[1].line,5);
        assert!(lex("`bad { `nested` ").is_err());
        assert!(lex("`bad { --[[ comment } ` ").is_err());
        assert!(lex("`raw\nnewline`").is_err());
    }

    #[test]
    fn line_numbers_track_through_strings_and_comments() {
        let toks = lex("a\n--[[\n\n]]\nb\n\"x\\\ny\"\nc").unwrap();
        let line_of = |name: &str| {
            toks.iter()
                .find(|t| t.tok == Tok::Name(name.into()))
                .map(|t| t.line)
                .unwrap()
        };
        assert_eq!(line_of("a"), 1);
        assert_eq!(line_of("b"), 5);
        assert_eq!(line_of("c"), 8);
    }

    #[test]
    fn rejects_unterminated_and_unknown() {
        assert!(lex("\"oops").is_err());
        assert!(lex("[[oops").is_err());
        assert!(lex("\u{00A1}").is_err());
    }
}
