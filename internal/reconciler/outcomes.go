package reconciler

import (
	"context"
	"log/slog"
	"strings"
)

// logOutcomes reports failed writes on every cycle and planned dry-run writes
// per action. Providers log successful writes where they happen.
//
// A change held for the same reason at a given provider, name and record type
// produces one warning when it appears, then one debug line per cycle. An
// existing unmanaged record follows the same pattern, starting at info. A
// record that is already correct is not logged, and a name no provider serves
// is debug only.
//
// The caller must hold reconcileMu.
func (r *Reconciler) logOutcomes(ctx context.Context, result *Result) {
	standing := make(map[string]struct{})
	// report logs at level the first time an outcome appears, then at debug.
	report := func(level slog.Level, msg string, action Action, attrs []any) {
		key := strings.Join([]string{msg, action.Provider, action.Hostname, action.RecordType, action.Target, action.Error}, "|")
		if _, duplicate := standing[key]; duplicate {
			return
		}
		standing[key] = struct{}{}
		if _, seen := r.standingOutcomes[key]; seen {
			level = slog.LevelDebug
		}
		r.logger.Log(ctx, level, msg, attrs...)
	}
	for _, action := range result.Actions {
		if action.Type == ActionPublish {
			continue // retryPendingPublishes logs these with their own message.
		}
		if action.Type == ActionSkip && action.Status == StatusSkipped && !action.Unowned &&
			action.Hostname != "" && action.RecordType == "" {
			// A hold without a member type applies to the whole name.
			action.RecordType = "all"
		}
		attrs := []any{
			slog.String("provider", action.Provider),
			slog.String("hostname", action.Hostname),
			slog.String("type", action.RecordType),
		}
		target := slog.String("target", action.Target)
		switch {
		case action.Status == StatusFailed:
			r.logger.Error("failed to "+failedVerb(action.Type)+" record", append(attrs, target, slog.String("error", action.Error))...)
		case action.Status == StatusSuccess:
			if result.DryRun || action.DryRun {
				r.logPlanned(action.Type, append(attrs, target))
			}
		case action.Status != StatusSkipped || action.Error == "":
		case action.Unowned:
			report(slog.LevelInfo, "existing unmanaged record found, skipping", action, append(attrs, target))
		case action.Error == errRecordAlreadyExists:
		case action.Error == errNoMatchingProvider:
			// Many setups leave some names to another DNS server on purpose.
			r.logger.Debug("no matching providers for hostname", slog.String("hostname", action.Hostname))
		default:
			// The reason explains the hold without exposing the record value.
			action.Target = ""
			report(slog.LevelWarn, "record change held", action, append(attrs, slog.String("reason", action.Error)))
		}
	}
	r.standingOutcomes = standing
}

func (r *Reconciler) logPlanned(kind ActionType, attrs []any) {
	if kind == ActionCreate || kind == ActionUpdate || kind == ActionDelete {
		r.logger.Info("would "+string(kind)+" record (dry-run)", attrs...)
	}
}

// failedVerb names what a failed action was trying to do. A skip that fails is
// a record already in place whose ownership could not be saved.
func failedVerb(kind ActionType) string {
	if kind == ActionSkip {
		return "keep ownership of"
	}
	return string(kind)
}
