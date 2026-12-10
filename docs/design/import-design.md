# One rule for every change that gets in

Design written before any code. It settles the two performance questions by measurement. Decisions A-2890 to A-2896 hold the rules.

## The fault, in one line

A direct edit (`Add`, `Set`, `Remove`, `Move`) asks four things of each row: the group's write rule for the path, the binding of a stored secret's reference to its field (A-1488), that an immutable field stays as it was, and that a personal object is not staged. An import asks none of them for the rows it stages in bulk, and a commit asks none of them again. Section 22's entry-path table lists every route; the routes this branch changes are the JSON import, the text import in both modes, the two restores that go through the JSON import, and the commit of a candidate.

## The rule (A-2890)

Every bulk stage, whatever the route, makes its target config and then runs one check, `stagedProblems`, over every row the target changes against the running config (`schema.Diff(running, target)`), before anything is written to the candidate:

| Check | What a direct edit does | What the bulk check does |
|---|---|---|
| Write rule | `requirePath(write, path)`; for `/system/user/api-token`, `tokenWriteAllowed` (a user's own tokens without `user-admin`, SECUSER-3) | The same calls, for each changed row. A token row is checked for the user it had and the user it gets |
| Personal object | `personalRefused` | E-PERSONAL for any changed row of a personal path. A view's path is already refused by `DecodeConfig` and the text parser |
| Immutable field | E-IMMUTABLE in `Set` | E-IMMUTABLE for any immutable field an updated row changes |
| Secret binding | `boundSecretRef` in `secretValue` | `boundSecretRef` for each secret field whose new value is a reference the store holds and that differs from the old one (a reference to nothing borrows nothing, and `checkSecrets` refuses the commit until it is entered again, as before), against the candidate's view before the import, running, the actor's own candidates and retained revisions. A named secret (`name:`) is not a reference and keeps its commit-time check (`namedSecretProblems`). A managed writer may not give a reference at all, as in `secretValue` |

Two kinds of reference are let through the binding because they are not someone else's secret:

- **Supplied by value.** A reference this import itself stores from the file's sealed `secrets` block, and a reference the text import in the clear stores through `secretValue`, holds a value the actor gave. It is in the set the check is handed.
- **The box's own snapshot.** `RestoreConfigSnapshot` stages a ZFS snapshot of this box's own config. Nobody can change what is in it, and its references were bound to their fields when they were written there, though they may be older than every retained revision. The binding is skipped for that one route; the write rule, immutability and the personal check are not.

The backup restore is held to the whole rule. A restore by someone whose group cannot write what the backup changes is refused, with each path named, as it would be at commit (below). A restore is meant for whoever may change the whole config.

The check runs inside the candidate's edit, so a refusal changes nothing, and is audited as a denied `candidate.edit` like any refused edit.

## What an import covers (A-2892)

The JSON export leaves out every path the actor can't read (A-794). An import that made the candidate equal to the document would then stage the removal of every row of those paths, and the diff, held to what the actor reads, would show none of it. So:

- **JSON import:** a path the document does not hold and the actor can't read is not covered: the target keeps running's rows there. A path the document holds is covered, read or not, and the write rule decides.
- **Text import, replace:** only a path the actor can read, or that a line of the file names, is emptied before the file's lines are put back. The subtree header still narrows it further.

For an administrator nothing changes: they read every path. For a reader of part of the config, export then import on the same box is an empty diff, as A-127 says it is.

## Asked again at commit (A-2891)

`prepare` runs the write rule and the personal check over `schema.Diff(running, target)` for every candidate commit by an actor with path rules, with the rights the actor has at commit time. It closes a candidate staged before the owner's group was narrowed and anything that reached a candidate by a route that did not ask. A rollback is a whole revision under the `rollback` permission (by design, section 22's table) and is not held to it.

Immutability is checked at every candidate commit, whoever makes it, apart from a replicated commit (the primary checked it). A rollback and the reverts are not held to it: they restore whole earlier rows, which can't have changed an immutable field under one id once this check is in place.

A candidate belongs to its owner's name. When a commit removes a user's row, or replaces it with another row of the same name, every candidate of that name is dropped with a `candidate.discard` audit entry, in `finish`, which every applied commit and revert goes through. A new user of a removed user's name never inherits the old one's candidates.

## The secrets block (A-2893)

- A JSON import whose document has a `secrets` key needs `backup-secrets`, checked before anything is decrypted, as the text import in the clear and the backup restore with secrets already do.
- Every entry is decrypted and checked before any is stored. A wrong passphrase, a bad reference, or anything the staging check refuses stores nothing.
- A reference already in the store gets one answer whatever its value, for anyone who can't read every path: it is left as it is, not compared, not counted as supplied, and the result carries a notice with the count. So the import is no longer an equality test against a stored secret.
- For an actor who reads every path and holds `backup-secrets` (who could export every secret anyway), an existing reference is compared: equal counts as supplied (a real restore onto the same box, whose references may be older than retained history), and different is refused as before.

`RestorePersonal` has the same cause in another caller of `PutAt`; the same rule applies there.

## What a report shows (A-2894, A-2895)

A commit, a dry run (`/validate`), a rollback and a rollback of a session return a `Report`. For an actor with path rules, before it leaves `Commit`:

- **Rows** of a path the actor can't read are left out, and `withheld` counts them.
- **Conflicts** on such a path are left out the same way.
- **Problems** on such a path keep their code and severity, so a warning can still be acknowledged, and lose their path, row, field and message.
- **The plan, drift and a failed step's detail** are made from the whole config. When any row was withheld, each plan step keeps its subsystem, kind and impact and loses its object and detail, drift is left out, and the failure keeps its step and subsystem with its error withheld.

The safe-mode discard's report (`resolveSafeMode`) goes through the same filter.

A candidate's own diff (`/diff`) never hides the candidate's own changes: a row of a path the actor can't read is shown with its path, id and operation, marked withheld, with no fields, and is counted in `pending`. With the import fixed, such a row can only come from rights narrowed after staging, which the commit then refuses.

## Performance findings (A-2897, A-2898)

Measured first; the decision to keep or drop each change followed the numbers.

- **Text import row matching:** the text import matches each keyless row by copying the path and comparing every row. Planned fix: index the view's rows of a path once per import by a digest of their fields, and take the first unused row with that digest, in path order, so the match is the one the scan would have made.
- **Enum near-miss:** a wrong enum value is compared with every value by edit distance. Planned fix: the distance is at least the difference of the two lengths, so an input longer than the longest value by more than the allowed distance has no near value; say so without computing any. The answer is unchanged for every input.

## What this design does not change

- The escalation check, raw DNS, claims and lockout at commit stay as they are; they already run on every candidate commit.
- A token row added by an import may carry `token-id` and `created` from the file, as a restore of the box's own tokens needs. Its secret is a reference the binding and `checkSecrets` hold, so a forged token needs a value supplied through the `secrets` block, which now needs `backup-secrets`.
- The text import in the clear still stores each value through `secretValue` while it builds the target, before the staging check can refuse; the value is collected after an hour like any unused secret (section 22, smaller things). Not changed here.
- Managed writes, replicated commits, the first config and keep-auth are outside this rule, as section 22's table records.
