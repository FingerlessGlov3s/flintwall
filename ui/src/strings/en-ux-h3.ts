// Lists, special windows, narrow and wide screens. No internal ids in these strings.
export const enUxH3 = {
  // A list with nothing in it, and one that cannot be changed.
  'list.empty.yet': 'Nothing in {title} yet.',
  'list.empty.view': 'Nothing to show in {title} right now.',
  'list.readonly': 'Read only',
  'list.readonly.help': 'This list shows what the box reports. It has nothing to add, change or remove.',
  'list.flags.word': 'Reported by the row: {word}',
  // The simulator: an address and a port under Source and under Destination.
  'sim.addr': 'Address',
  'sim.port': 'Port',
  // The dashboard.
  'dash.sev.info': 'Info',
  'dash.sev.warning': 'Warning',
  'dash.sev.error': 'Error',
  'dash.sev.critical': 'Critical',
  'dash.alarms.open': 'Open the alarm list',
  'dash.temps': 'Temperatures',
  // The Firewall window's search.
  'fw.search.placeholder': 'Search by words or terms',
  'fw.search.syntax': 'Words match anywhere. Terms narrow it: src:ADDRESS, dst:ADDRESS, port:NUMBER, zone:FROM>TO, action:accept, and a minus before a term leaves it out, as in -action:accept.',
  // The diff.
  'diff.notset': '(not set)',
  'diff.row.unnamed': 'A row of {title}',
  // The commit history.
  'hist.col.compare': 'Compare',
  // The zone matrix.
  'matrix.rule.one': '1 rule',
  'matrix.rule.none': 'no rules',
} as const;
