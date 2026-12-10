package logger

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// writerTarget is the single concrete type stored in writerBox's atomic.Value:
// atomic.Value panics ("inconsistently typed value") when successive stores
// have different concrete types (os.Stderr, *EventWriter, ansiStripWriter, ...),
// which used to crash StartNode on Android. Wrapping every target in this
// struct keeps the stored type uniform.
type writerTarget struct{ w io.Writer }

// writerBox holds the current writer target behind an atomic.Value so the log
// destination can be swapped at runtime (console ↔ TUI ↔ FFI buffer) without
// racing the goroutines that log concurrently.
type writerBox struct {
	w atomic.Value // holds writerTarget
}

func (b *writerBox) Write(p []byte) (int, error) {
	if t, ok := b.w.Load().(writerTarget); ok && t.w != nil {
		return t.w.Write(p)
	}
	return os.Stderr.Write(p)
}

func (b *writerBox) SetTarget(w io.Writer) { b.w.Store(writerTarget{w: w}) }

// ansiPattern matches the SGR color sequences zerolog's ConsoleWriter emits.
var ansiPattern = regexp.MustCompile("\x1b\\[[0-9;]*m")

// ansiStripWriter removes ANSI color sequences before forwarding, so a single
// colored ConsoleWriter can feed both the plain console and text UIs (which
// would otherwise render escape codes literally).
type ansiStripWriter struct{ w io.Writer }

func (s ansiStripWriter) Write(p []byte) (int, error) {
	return s.w.Write(ansiPattern.ReplaceAll(p, nil))
}

// logBox backs L. L itself is assigned exactly once in init; runtime
// destination changes swap the box target instead of reassigning L, which
// used to race every concurrent logger.L call.
var logBox = &writerBox{}

// Global logger instance
var L zerolog.Logger

// displayBox backs Displayf/Displayln; SetDisplayWriter swaps its target.
var displayBox = &writerBox{}

func init() {
	// Default to Info level
	zerolog.SetGlobalLevel(zerolog.InfoLevel)

	// Default output to pretty console. The ConsoleWriter is built once and
	// always writes through logBox, so SetOutput/SetOutputTUI only retarget the
	// box instead of reassigning L.
	logBox.SetTarget(os.Stderr)
	L = log.Output(zerolog.ConsoleWriter{Out: logBox, TimeFormat: time.RFC3339})
}

// SetOutput dynamically updates the logger destination
func SetOutput(w io.Writer) {
	logBox.SetTarget(w)
}

// SetOutputTUI redirects logs to the TUI text writer without ANSI color codes
func SetOutputTUI(w io.Writer) {
	logBox.SetTarget(ansiStripWriter{w: w})
}

// SetDisplayWriter updates the writer used by Displayf/Displayln. The old
// exported DisplayWriter variable raced its readers when the TUI or FFI layer
// reassigned it; use this setter instead.
func SetDisplayWriter(w io.Writer) {
	displayBox.SetTarget(w)
}

// SetDebug toggles between Debug and Info levels
func SetDebug(enabled bool) {
	if enabled {
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
		L.Debug().Msg("Debug logging ENABLED")
	} else {
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	}
}

// IsDebugEnabled returns true if global level is set to Debug
func IsDebugEnabled() bool {
	return zerolog.GlobalLevel() == zerolog.DebugLevel
}

// Displayf formats and writes to the display writer
func Displayf(format string, args ...interface{}) {
	fmt.Fprintf(displayBox, format, args...)
}

// Displayln writes to the display writer with a newline
func Displayln(args ...interface{}) {
	fmt.Fprintln(displayBox, args...)
}

// Shortcut functions for convenience
func Info() *zerolog.Event  { return L.Info() }
func Debug() *zerolog.Event { return L.Debug() }
func Warn() *zerolog.Event  { return L.Warn() }
func Error() *zerolog.Event { return L.Error() }
func Fatal() *zerolog.Event { return L.Fatal() }
