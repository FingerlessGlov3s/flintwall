// What GET <row>/status and GET <path>/status answer, as the API documents it (internal/api/objects.go onRowStatus,
// openapi.go statusSchema): the status fields themselves, at the top. A status may have a field called status (an
// Ethernet port's link state, "link-ok"), so a reply is never unwrapped by guessing (A-4340). Only the listing,
// ?view=status, puts each row's status under "status".

export function statusReply(out: unknown): Record<string, unknown> {
  return out && typeof out === 'object' && !Array.isArray(out) ? (out as Record<string, unknown>) : {};
}

/**
 * A problem as one line: its code, then its message, unless the message already starts with the code, as the core's
 * action refusals do ("E-CAPTURE-1: tcpdump refused ..."), so the code is said once (A-4350).
 */
export function problemText(p: { code?: string; message?: string }): string {
  const m = p.message ?? '';
  if (p.code && !m.startsWith(p.code)) return m ? `${p.code}: ${m}` : p.code;
  return m;
}