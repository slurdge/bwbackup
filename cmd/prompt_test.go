package cmd

import "testing"

func TestPrintable(t *testing.T) {
	tests := []struct{ in, want string }{
		{"Café 🍕 Login", "Café 🍕 Login"},
		{`say "hi" C:\x`, `say "hi" C:\x`}, // nothing to escape: left as is
		{"\x1b]0;pwned\a", `\x1b]0;pwned\a`},
		{"me@example.com\rMaster password", `me@example.com\rMaster password`},
		{"a\tb\u202ec", `a\tb\u202ec`},
		{"line\nnext", `line\nnext`},
		{"", ""},
	}
	for _, tt := range tests {
		if got := printable(tt.in); got != tt.want {
			t.Errorf("printable(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
