package mcp

import (
	"encoding/json"
	"errors"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/agentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/agents"
	"github.com/TheDirepack/Nix-nas/go/internal/audit"
	"github.com/TheDirepack/Nix-nas/go/internal/cockpitapi"
)

// recent drops the times that are older than the span.
func recent(times []time.Time, now time.Time, span time.Duration) []time.Time {
	return slices.DeleteFunc(times, func(at time.Time) bool { return !now.Before(at.Add(span)) })
}

// countCall counts a call and reports whether the agent had one left.
func (s *Server) countCall(from caller, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.calls == nil {
		s.calls = map[string][]time.Time{}
	}
	times := recent(s.calls[from.name], now, time.Minute)
	left := len(times) < from.agent.CallsPerMinute
	if left {
		times = append(times, now)
	}
	s.calls[from.name] = times
	return left
}

// decide answers a call, and counts and spends what an admitted call uses.
func (s *Server) decide(from caller, facts agentrule.Call, waiting agents.Waiting, now time.Time) (agentrule.Verdict, error) {
	s.mu.Lock()
	if s.changes == nil {
		s.changes = map[string][]time.Time{}
	}
	changes := recent(s.changes[from.name], now, time.Hour)
	mutates := facts.Effect == agentrule.Changes
	if mutates {
		facts.InTime = facts.InTime && len(changes)+s.pendingChanges[from.name] < from.agent.ChangesPerHour
	}
	verdict := agentrule.Decide(facts)
	if verdict == agentrule.Run && mutates {
		changes = append(changes, now)
	}
	s.changes[from.name] = changes
	if verdict != agentrule.Wait {
		s.mu.Unlock()
		return verdict, nil
	}

	// Reserve a slot until the approval check finishes, without holding the rate-limit lock during disk I/O.
	if mutates {
		if s.pendingChanges == nil {
			s.pendingChanges = map[string]int{}
		}
		s.pendingChanges[from.name]++
	}
	s.mu.Unlock()
	approved, err := agents.Spend(s.Waiting, waiting, now)
	facts.Approved = approved
	verdict = agentrule.Decide(facts)
	if mutates {
		s.mu.Lock()
		s.pendingChanges[from.name]--
		if verdict == agentrule.Run && err == nil {
			s.changes[from.name] = append(s.changes[from.name], now)
		}
		s.mu.Unlock()
	}
	if err != nil {
		return agentrule.Refused, err
	}
	return verdict, nil
}

// call runs one tool if the settings of the agent admit it.
func (s *Server) call(from caller, tool tool, raw json.RawMessage) object {
	now := s.Now()
	if !s.countCall(from, now) {
		return toolError("this agent has no calls left in this minute")
	}
	arguments, err := tool.read(raw)
	if err != nil {
		return toolError(err.Error())
	}
	target := arguments.target()
	record := func(outcome audit.Outcome) {
		audit.Record(audit.Actor{Users: []string{from.person}, Via: audit.ViaAgent(from.name)}, tool.name, target, outcome)
	}
	note := func(result string) {
		log.Printf("agent %q for %q: %s %q: %q", from.name, from.person, tool.name, target, result) // #nosec G706 -- the quotes keep the text of the caller on one line
	}
	facts := agentrule.Call{
		Mode: from.agent.ModeOf(), Effect: tool.effect, Granted: slices.Contains(from.agent.Tools, tool.name),
		InTarget: arguments.within(from.agent), InTime: from.agent.Hour(now),
	}
	refuse := func(reason string) object {
		note("refused")
		record(audit.Refused)
		return toolError("the settings of this agent do not permit the call: " + reason)
	}
	// The preparation reads the NAS, so it comes only after the settings
	// admitted everything else.
	if agentrule.Decide(facts) != agentrule.Run {
		return refuse(why(facts))
	}
	var reasons []string
	if tool.asks != "" {
		reasons = append(reasons, tool.asks)
	} else if slices.Contains(from.agent.Approval, tool.name) {
		reasons = append(reasons, "The settings of the agent want an approval for each use.")
	}
	if tool.prepare != nil {
		added, err := tool.prepare(s, from.agent, arguments)
		if err != nil {
			note("failed: " + err.Error())
			return toolError(err.Error())
		}
		reasons = append(reasons, added...)
	}
	waiting, err := agents.NewCall(from.name, from.person, tool.name, target, arguments, reasons)
	if err != nil {
		return toolError(err.Error())
	}
	facts.Asks = len(reasons) > 0
	verdict, err := s.decide(from, facts, waiting, now)
	if err != nil {
		log.Printf("the waiting calls are not readable: %q", err.Error()) // #nosec G706 -- the quotes keep the text on one line
		return toolError("the approvals are not readable; an administrator finds the reason in the journal")
	}
	switch verdict {
	case agentrule.Refused:
		return refuse("it has no changes left in this hour")
	case agentrule.Wait:
		id, asked, err := agents.Ask(s.Waiting, waiting, now)
		if err != nil {
			return toolError(err.Error())
		}
		if asked {
			note("waits for an administrator")
			record(audit.Waiting)
		}
		return toolError("This call waits for an administrator, who finds it in Cockpit on the page Agents. " +
			"Repeat the same call after the approval. Reasons: " + strings.Join(reasons, " ") + " ID: " + id)
	case agentrule.Run:
	}
	var entry *audit.Entry
	if tool.effect == agentrule.Changes {
		entry = audit.Begin(audit.Actor{Users: []string{from.person}, Via: audit.ViaAgent(from.name)}, tool.name, target)
	}
	result, err := tool.run(s, from.agent, arguments)
	outcome := audit.Of(err)
	switch {
	case err == nil && tool.starts:
		outcome = audit.Started
	case errors.As(err, new(*cockpitapi.UncertainError)):
		outcome = audit.Unknown
	}
	entry.End(outcome)
	note(string(outcome))
	if err != nil {
		if outcome == audit.Unknown {
			return toolError("The NAS may have changed before this failure; look at its state first. " + err.Error())
		}
		return toolError(err.Error())
	}
	return toolResult(result)
}

// why names the first limit that refuses a call.
func why(facts agentrule.Call) string {
	switch {
	case !facts.Granted:
		return "the agent does not have this tool"
	case !agentrule.Permits(facts.Mode, facts.Effect):
		return "its mode does not allow this tool"
	case !facts.InTarget:
		return "the application or account is none of its targets"
	}
	return "it may not work at this hour"
}
