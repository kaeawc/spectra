//! Go's `text/tabwriter` for the one configuration the CLI uses: `NewWriter(out, 0, 0, 2, ' ', 0)`
//! (no minimum width, space padding of two, left-aligned, no flags). Text is cut into lines at
//! `\n` and cells at `\t`; a cell followed by a tab belongs to a column block, the consecutive
//! lines that have a cell in that column, which is as wide as its widest cell plus the padding.
//! The last cell of a line is never padded. Widths count runes, as Go's do.

/// One line: its cells, the last of which (after the final tab) is unaligned.
type Line = Vec<String>;

/// `text` laid out like Go's tabwriter with `padding` spaces of padding.
pub fn format(text: &str, padding: usize) -> String {
    let lines = split(text);
    let mut out = String::with_capacity(text.len() + 64);
    let mut widths = Vec::new();
    write_block(&mut out, &lines, 0, lines.len(), &mut widths, padding);
    out
}

fn split(text: &str) -> Vec<Line> {
    // A trailing newline ends the last line; Go keeps a final empty line that prints nothing.
    text.split('\n').map(|l| l.split('\t').map(str::to_string).collect()).collect()
}

fn width(s: &str) -> usize {
    s.chars().count()
}

/// Go's `format`: finds the column blocks of `column = widths.len()` among `lines[line0..line1]`
/// and prints everything, recursing into the columns to the right of each block.
fn write_block(out: &mut String, lines: &[Line], line0: usize, line1: usize, widths: &mut Vec<usize>, padding: usize) {
    let column = widths.len();
    let mut line0 = line0;
    let mut this = line0;
    while this < line1 {
        if column + 1 >= lines[this].len() {
            this += 1;
            continue;
        }
        // The cell exists in this column: a block begins. Print what is unprinted before it.
        write_lines(out, lines, line0, this, widths);
        line0 = this;
        let mut w = 0;
        while this < line1 && column + 1 < lines[this].len() {
            w = w.max(width(&lines[this][column]) + padding);
            this += 1;
        }
        widths.push(w);
        write_block(out, lines, line0, this, widths, padding);
        widths.pop();
        line0 = this;
    }
    write_lines(out, lines, line0, line1, widths);
}

/// Go's `writeLines`: each cell padded to its column's width; the last cell of a line is not.
fn write_lines(out: &mut String, lines: &[Line], line0: usize, line1: usize, widths: &[usize]) {
    for i in line0..line1 {
        let line = &lines[i];
        for (j, cell) in line.iter().enumerate() {
            out.push_str(cell);
            if j < widths.len() && j + 1 < line.len() {
                out.push_str(&" ".repeat(widths[j].saturating_sub(width(cell))));
            }
        }
        // The text after the last newline has no newline of its own.
        if i + 1 < lines.len() {
            out.push('\n');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_are_as_wide_as_their_widest_cell_plus_padding() {
        let got = format("SEVERITY\tKEY\tID\nwarn\tload.high\ta1\ncritical\tx\tb22\n", 2);
        assert_eq!(got, "SEVERITY  KEY        ID\nwarn      load.high  a1\ncritical  x          b22\n");
    }

    #[test]
    fn a_line_without_tabs_ends_a_block() {
        // Go: the single-cell line breaks the column block, so the rows after it align alone.
        let got = format("a\tb\nlonger-cell\tc\n\nx\ty\nzz\tw\n", 2);
        assert_eq!(got, "a            b\nlonger-cell  c\n\nx   y\nzz  w\n");
    }

    #[test]
    fn widths_count_runes_not_bytes() {
        assert_eq!(format("héllo\tx\nab\ty\n", 2), "héllo  x\nab     y\n");
    }

    #[test]
    fn empty_cells_and_no_trailing_newline() {
        assert_eq!(format("a\t\tz\nbb\tc\td", 2), "a      z\nbb  c  d");
    }
}
