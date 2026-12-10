package logger

// RecoverLoop is a defer-guard for long-lived background goroutines. A panic
// inside such a loop would otherwise terminate the whole process; here it is
// logged and the loop exits instead. name identifies the loop in logs.
func RecoverLoop(name string) {
	if r := recover(); r != nil {
		L.Error().Str("loop", name).Interface("panic", r).Msg("background loop panic recovered; loop exited")
	}
}
