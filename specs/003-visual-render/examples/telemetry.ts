// A live session board. The spec carries metric names, not values: the TUI resolves them from the
// session's own telemetry at draw time, so this panel updates without another render call.
const t = telemetry("Session");
["turn", "model", "calls", "tools", "denied", "tokens", "cost", "context", "live", "session_age"].forEach(
  (name) => t.metric(name),
);
render_to("session", t);
