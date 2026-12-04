// Generates the printable-range table for Go's unicode.IsPrint.
package main

import ("fmt";"strings";"unicode")

func main() {
	var b strings.Builder
	fmt.Fprintf(&b, "// Code generated from Go %s's unicode.IsPrint (Unicode %s). DO NOT EDIT.\n", "1.26", unicode.Version)
	b.WriteString("// Regenerate with Go 1.26: go run scripts/gen_goquote_print.go > <this file>. Base and protocol keep identical copies.\n\n")
	b.WriteString("/// The inclusive ranges of code points from U+0080 up that Go's `unicode.IsPrint` accepts.\n")
	b.WriteString("pub(crate) static PRINT: &[(u32, u32)] = &[\n")
	lo := rune(-1)
	n := 0
	for r := rune(0x80); r <= unicode.MaxRune+1; r++ {
		p := r <= unicode.MaxRune && unicode.IsPrint(r)
		if p && lo < 0 { lo = r }
		if !p && lo >= 0 {
			if n%4 == 0 { b.WriteString("   ") }
			fmt.Fprintf(&b, " (0x%x, 0x%x),", lo, r-1)
			n++
			if n%4 == 0 { b.WriteString("\n") }
			lo = -1
		}
	}
	if n%4 != 0 { b.WriteString("\n") }
	b.WriteString("];\n")
	fmt.Print(b.String())
}
