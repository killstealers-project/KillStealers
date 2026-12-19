// Package cliutil contains the console I/O helpers shared by the pipeline:
// fixed-width section dividers, key/value lines, prompts and confirmation.
package cliutil

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// Divider is the fixed-width stage separator required by the spec.
const Divider = "--------------------"

// Printer writes the pipeline's console format.
type Printer struct {
	W io.Writer
}

func NewPrinter(w io.Writer) *Printer { return &Printer{W: w} }

func (p *Printer) line(s string) { fmt.Fprintln(p.W, s) }

// RawDivider prints the 20-dash separator.
func (p *Printer) RawDivider() { p.line(Divider) }

// Blank prints an empty line.
func (p *Printer) Blank() { p.line("") }

// Section prints a blank line, the divider, and a section header.
func (p *Printer) Section(title string) {
	p.Blank()
	p.RawDivider()
	p.line(title)
}

// KV prints a "Key         : Value" line, key padded to 12 characters.
func (p *Printer) KV(key, value string) {
	p.line(fmt.Sprintf("%-12s: %s", key, value))
}

// Linef prints a formatted line.
func (p *Printer) Linef(format string, args ...any) {
	p.line(fmt.Sprintf(format, args...))
}

// Info prints an "[i]" informational line.
func (p *Printer) Info(format string, args ...any) {
	p.line("[i] " + fmt.Sprintf(format, args...))
}

// Warn prints a "[!]" warning line.
func (p *Printer) Warn(format string, args ...any) {
	p.line("[!] " + fmt.Sprintf(format, args...))
}

// Verbatim writes text exactly as given (used for DIE/tool output).
func (p *Printer) Verbatim(s string) {
	if s == "" {
		return
	}
	fmt.Fprint(p.W, s)
	if !strings.HasSuffix(s, "\n") {
		fmt.Fprintln(p.W)
	}
}

// StdinIsInteractive reports whether stdin is attached to a terminal.
func StdinIsInteractive() bool {
	st, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

// DefaultPrompt reads a line from stdin after printing the message.
func DefaultPrompt(msg string) string {
	fmt.Print(msg)
	r := bufio.NewReader(os.Stdin)
	line, _ := r.ReadString('\n')
	return strings.TrimSpace(strings.Trim(line, "\"'"))
}

// DefaultConfirm asks a yes/no question, defaulting to no.
func DefaultConfirm(msg string) bool {
	fmt.Printf("%s [y/N] ", msg)
	r := bufio.NewReader(os.Stdin)
	line, _ := r.ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes"
}
