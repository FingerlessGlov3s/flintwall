// Editing an interface from the Interfaces window: where its settings are, and why when it has none. No internal ids
// in these strings.
export const enIf1 = {
  'iface.edit.edit': 'Edit',
  'iface.edit.create': 'Create settings',
  'iface.edit.status': 'Status',
  'iface.edit.copy-name': 'Copy name',
  'iface.edit.copied': 'Copied {name}',
  'iface.edit.copy-refused': 'The browser gave no clipboard to this page. The name is {name}.',
  'iface.edit.enable': 'Enable',
  'iface.edit.disable': 'Disable',
  'iface.edit.has-row': 'Settings: {name} has a row under {path}. Edit opens it.',
  'iface.edit.no-row': '{name} has no settings row yet: it runs as the kernel brought it up. Create settings opens a new {path} row for it, filled in, staged only when you add it.',
  'iface.edit.client': 'Settings: {name} is made by the client row {client} under {path}. Edit opens it.',
  'iface.edit.create-note': '{name} has no settings row yet. Adding this row stores settings for it in the candidate; until it is committed, {name} keeps what it has.',
  'iface.edit.lo': "{name} is the kernel's own loopback, and has no settings. Its addresses are under IP, Addresses; a loopback you add (New, Loopback) has settings of its own.",
  'iface.edit.container': "{name} is the host end of container {container}'s network, and its settings are the container's.",
  'iface.edit.ppp-none': '{name} is a PPP link that no PPPoE or L2TP client row names, so it has no settings here.',
  'iface.edit.kernel': "{name} is the kernel's own, and this box has no settings for its type.",
  'iface.edit.external': '{name} was made outside Flintwall, and has no settings here. Flintwall leaves it as it is.',
  'iface.edit.owned': '{name} is made by {owner}, and its settings are there, not here.',
  'iface.edit.no-type': '{name} is of type {type}, which has no settings of its own on this box.',
  'iface.edit.no-type-unknown': '{name} reports no type, so there are no settings to open.',
} as const;
