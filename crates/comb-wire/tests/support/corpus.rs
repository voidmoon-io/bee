//! The named frames in `test/tear/wire-corpus.ts`, shared with the Tear model.

/// `(name, frame)` for each entry of the `corpus` block.
pub fn corpus() -> Vec<(String, Vec<u8>)> {
    let text = include_str!("../../../../test/tear/wire-corpus.ts");
    let block = text
        .split_once("export const corpus")
        .and_then(|(_, rest)| rest.split_once("\n};"))
        .expect("a corpus block")
        .0;
    block
        .lines()
        .filter_map(|line| {
            let (key, rest) = line.trim().split_once(": \"")?;
            let hex = rest.strip_suffix("\",")?;
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            Some((key.to_string(), bytes))
        })
        .collect()
}
