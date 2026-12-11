//! Markdown → chat lines (010), delegating to the front-end-neutral renderer in
//! [`crate::render::markdown`] so the full-screen TUI and the inline REPL render headings,
//! emphasis, lists, links, tables, and code blocks identically.

use ratatui::text::Line;

/// Render `md` as chat rows, each exactly one row tall at `width` columns.
pub fn render(md: &str, width: u16) -> Vec<Line<'static>> {
    crate::render::markdown::render_lines(md, width)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::style::Modifier;

    /// The plain text of a rendered line, styles discarded.
    fn text_of(line: &Line<'_>) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    #[test]
    fn a_recognized_fence_is_highlighted_and_no_color_strips_it() {
        let _no_color = crate::viz::palette::lock_no_color();
        let md = "```rust\nfn main() { let answer = 42; }\n```\n";
        let distinct_fgs = |lines: &[Line<'_>]| {
            lines
                .iter()
                .flat_map(|l| l.spans.iter())
                .filter_map(|s| s.style.fg.map(|c| format!("{c:?}")))
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        };

        std::env::remove_var("NO_COLOR");
        let lit = render(md, 60);
        assert!(
            distinct_fgs(&lit) > 1,
            "expected >1 syntax colors, got {}:\n{lit:?}",
            distinct_fgs(&lit)
        );
        let joined: String = lit.iter().map(text_of).collect::<Vec<_>>().join("\n");
        assert!(
            joined.contains("fn main()"),
            "code text survives:\n{joined}"
        );

        std::env::set_var("NO_COLOR", "1");
        let plain = render(md, 60);
        assert_eq!(
            distinct_fgs(&plain),
            0,
            "no colors under NO_COLOR:\n{plain:?}"
        );
        let joined: String = plain.iter().map(text_of).collect::<Vec<_>>().join("\n");
        assert!(
            joined.contains("fn main()"),
            "…but never the text:\n{joined}"
        );
        std::env::remove_var("NO_COLOR");
    }

    #[test]
    fn emphasis_becomes_style_rather_than_literal_punctuation() {
        let lines = render("plain **bold** tail\n", 40);
        let joined: String = lines.iter().map(text_of).collect();
        assert_eq!(joined, "plain bold tail", "the asterisks were styling");
        let bold: String = lines
            .iter()
            .flat_map(|l| l.spans.iter())
            .filter(|s| s.style.add_modifier.contains(Modifier::BOLD))
            .map(|s| s.content.as_ref())
            .collect();
        assert_eq!(bold, "bold", "…and became weight instead");
    }

    #[test]
    fn headings_render_with_hierarchy_and_without_raw_hash_markers() {
        let lines = render("# Title\n\n## Section\n\n### Subsection\n", 40);
        let texts: Vec<String> = lines.iter().map(text_of).collect();
        assert_eq!(texts[0], "Title");
        assert!(lines[0]
            .style
            .add_modifier
            .contains(Modifier::BOLD | Modifier::UNDERLINED));
        let h2_idx = texts
            .iter()
            .position(|t| t == "Section")
            .expect("H2 text rendered without ##");
        assert!(lines[h2_idx].style.add_modifier.contains(Modifier::BOLD));
        assert!(!lines[h2_idx]
            .style
            .add_modifier
            .contains(Modifier::UNDERLINED));
        let h3_idx = texts
            .iter()
            .position(|t| t == "Subsection")
            .expect("H3 text rendered without ###");
        assert!(lines[h3_idx].style.add_modifier.contains(Modifier::BOLD));
        assert!(
            texts.iter().all(|t| !t.contains('#')),
            "no raw # prefixes leaked: {texts:?}"
        );
    }

    #[test]
    fn a_code_block_keeps_its_content_and_gutter_throughout() {
        let lines = render("```\nlet x = 1;\n```\n", 40);
        let texts: Vec<String> = lines.iter().map(text_of).collect();
        assert!(
            texts.iter().any(|t| t == "│ let x = 1;"),
            "the code survived with its left gutter: {texts:?}"
        );
        let styles: Vec<_> = lines.iter().map(|l| l.style).collect();
        assert!(
            styles.windows(2).all(|w| w[0] == w[1]),
            "one style across the block: {styles:?}"
        );
    }

    #[test]
    fn bold_runs_keep_their_style_when_a_long_line_is_wrapped() {
        let md = format!("start {} **emphatic** end", "filler ".repeat(12));
        let lines = render(&md, 20);
        assert!(lines.len() > 1, "the line overflowed and was broken");
        for line in &lines {
            assert!(
                line.width() <= 20,
                "every row fits the pane: {:?}",
                text_of(line)
            );
        }
        let bold_text: String = lines
            .iter()
            .flat_map(|l| l.spans.iter())
            .filter(|s| s.style.add_modifier.contains(Modifier::BOLD))
            .map(|s| s.content.as_ref())
            .collect();
        assert!(
            bold_text.contains("emphatic"),
            "emphasis survived the wrap: {bold_text:?}"
        );
    }

    #[test]
    fn a_fitting_line_is_passed_through_untouched() {
        let lines = render("text with  a  gap\n", 40);
        assert_eq!(
            lines.iter().map(text_of).collect::<Vec<_>>(),
            vec!["text with  a  gap"],
            "interior spacing is preserved when nothing has to break"
        );
    }

    #[test]
    fn an_unbroken_word_longer_than_the_pane_is_cut_not_dropped() {
        let lines = render(&"x".repeat(50), 10);
        let joined: String = lines.iter().map(text_of).collect();
        assert_eq!(joined.matches('x').count(), 50, "no characters were lost");
        for line in &lines {
            assert!(line.width() <= 10);
        }
    }

    #[test]
    fn plain_prose_survives_untouched() {
        let lines = render("just a sentence.", 40);
        assert_eq!(
            lines.iter().map(text_of).collect::<Vec<_>>(),
            vec!["just a sentence."]
        );
    }
}
