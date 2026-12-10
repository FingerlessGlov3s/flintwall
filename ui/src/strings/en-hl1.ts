// Acknowledging alarms from the health list itself: its toolbar and its right-click menu.
export const enHl1 = {
  'row.ack': 'Acknowledge',
  'row.ack.many': 'Acknowledge {n} alarms',
  'row.ack.help': 'Mutes the selected alarms until they clear or get more serious. They stay listed, with who and why, and leave the counts.',
  'row.unack': 'Unacknowledge',
  'row.unack.many': 'Unacknowledge {n} alarms',
  'row.unack.help': 'Undoes the acknowledgement of the selected alarms: they count again.',
  'row.failed': '{action} failed for {id}: {error}',
  'list.selected': '{n} selected',
} as const;
