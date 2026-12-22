//! Token kinds produced by the lexer.
//!
//! Luau string literals are byte strings, so decoded string content is kept as
//! `Vec<u8>` rather than `String`. Numeric literals keep their raw lexeme and
//! are parsed to `f64` by the parser, so the lexer never loses precision or
//! the original spelling (`0xFF`, `1_000`, `1e3`).

/// Hard reserved words. These can never be identifiers in Luau.
/// `continue`, `type` and `export` are intentionally absent: they are
/// contextual and remain valid identifiers, so the parser handles them.
pub const KEYWORDS: &[&str] = &[
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function", "if", "in",
    "local", "nil", "not", "or", "repeat", "return", "then", "true", "until", "while",
];

/// Multi-character operators and punctuation, longest first so the lexer's
/// greedy scan never splits `//=` into `//` `=` or `..` into `.` `.`.
pub const SYMBOLS: &[&str] = &[
    "...", "//=", "..=", "==", "~=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "^=", "..", "::",
    "//", "->", "+", "-", "*", "/", "%", "^", "#", "<", ">", "=", "(", ")", "{", "}", "[", "]",
    ";", ":", ",", ".", "&", "|", "?", "@",
];

#[derive(Clone, Debug, PartialEq)]
pub enum Tok {
    /// Identifier (including the contextual words `continue`/`type`/`export`).
    Name(String),
    /// A hard keyword, interned to one of [`KEYWORDS`].
    Kw(&'static str),
    /// Raw numeric lexeme exactly as written (`0x1A`, `1_000.5`, `1e-3`).
    Num(String),
    /// Decoded short-string content (escapes resolved to bytes).
    Str(Vec<u8>),
    /// Decoded long-bracket string content (no escape processing, as in Luau).
    LongStr(Vec<u8>),
    /// Raw inner text of a backtick interpolated string, between the backticks,
    /// with escapes left intact for the parser to re-scan.
    Interp(String),
    /// An operator or punctuation lexeme, interned to one of [`SYMBOLS`].
    Sym(&'static str),
    /// End of input.
    Eof,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub tok: Tok,
    /// 1-based source line where the token starts (for `LF_LINE` and errors).
    pub line: u32,
}

impl Token {
    pub fn is_kw(&self, word: &str) -> bool {
        matches!(&self.tok, Tok::Kw(k) if *k == word)
    }
    pub fn is_sym(&self, sym: &str) -> bool {
        matches!(&self.tok, Tok::Sym(s) if *s == sym)
    }
    /// A contextual keyword is lexed as a `Name`; this matches those by text.
    pub fn is_name(&self, word: &str) -> bool {
        matches!(&self.tok, Tok::Name(n) if n == word)
    }
}
