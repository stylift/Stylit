use std::collections::BTreeMap;

/// Audit executable lines; omit structural delimiters and large encoded-data rows.
pub fn repeated_shapes(source: &str, limit: usize) -> Vec<(usize, String)> {
    let mut counts = BTreeMap::<String, usize>::new();
    for line in source.lines().map(str::trim) {
        if !(20..=2048).contains(&line.len()) {
            continue;
        }
        let bytes = line.as_bytes();
        let mut normalized = String::new();
        let mut cursor = 0;
        while cursor < bytes.len() {
            if bytes[cursor].is_ascii_digit()
                && (cursor == 0
                    || !(bytes[cursor - 1].is_ascii_alphanumeric() || bytes[cursor - 1] == b'_'))
            {
                normalized.push('#');
                cursor += 1;
                while cursor < bytes.len()
                    && (bytes[cursor].is_ascii_alphanumeric()
                        || bytes[cursor] == b'_'
                        || bytes[cursor] == b'.')
                {
                    cursor += 1;
                }
            } else {
                normalized.push(bytes[cursor] as char);
                cursor += 1;
            }
        }
        *counts.entry(normalized).or_default() += 1;
    }
    let mut result = counts
        .into_iter()
        .filter(|(_, count)| *count > limit)
        .map(|(shape, count)| (count, shape))
        .collect::<Vec<_>>();
    result.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn catches_constant_only_template_variation() {
        let source = (0..13)
            .map(|index| format!("return target(a, (b + 0x{index:x}) % 4294967296)\n"))
            .collect::<String>();
        let report = super::repeated_shapes(&source, 12);
        assert_eq!(report.len(), 1);
        assert_eq!(report[0].0, 13);
    }
}
