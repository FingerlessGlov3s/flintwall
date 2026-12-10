package system

import "flintwall.org/flintwall/internal/schema"

// MasterKeyPath is the secret store's master key (D-14, A-500).
const MasterKeyPath = "/system/master-key"

// MasterKey is how the secret store's master key is kept: sealed to the TPM, or in a key file
// on a box with none. Its one setting is the TPM's policy. Nothing here ever shows the key.
var MasterKey = schema.Object{
	Path: MasterKeyPath, Title: "Master key", Kind: schema.Singleton,
	Help: "The secret store's master key: sealed to the TPM if the box has one, otherwise a root-only key file. The key itself is never shown.",
	Fields: []schema.Field{
		{Name: "tpm-policy", Type: schema.Enum("none", "pcr7"), Default: "none", Impact: schema.Live, Group: general,
			Help: "What the sealed key is bound to: none, so no update or revert can make the secrets unreadable, or pcr7, the Secure Boot state, after which a change to it needs the recovery key. A box with no TPM ignores it."},
	},
	Status: []schema.StatusField{
		{Name: "mode", Type: schema.Enum("tpm", "file"), Help: "tpm when the key is sealed to the TPM, file when it's a root-only key file."},
		{Name: "state", Type: schema.Enum("unlocked", "locked"), Help: "locked when the TPM wouldn't unseal the key, as on new hardware: recover unlocks it."},
		{Name: "locked-reason", Type: schema.String(512), Help: "Why it's locked."},
		{Name: "tpm-present", Type: schema.Bool, Help: "Whether the box has a TPM."},
		{Name: "tpm-policy-actual", Type: schema.Enum("none", "pcr7"), Help: "The policy the sealed key has now."},
		{Name: "tpm-identity", Type: schema.Enum("recorded", "unrecorded", "changed"), Help: "Whether the TPM the key is sealed to is known by the name of its storage root key. recorded: a TPM that names it otherwise is refused. unrecorded: sealed before the name was kept, so it is kept at the next start. changed: a TPM named it otherwise and was refused, and the key stays locked."},
		{Name: "recovery-key", Type: schema.Bool, Help: "Whether a recovery key exists. It's never shown again after it's made."},
		{Name: "recovery-key-created", Type: schema.String(64), Help: "When the recovery key was made."},
		{Name: "recovery-key-id", Type: schema.String(16), Help: "Tells one recovery key from the next, saying nothing about it."},
	},
	Actions: []schema.Action{
		{Name: "new-recovery-key", Also: []schema.Need{{Perm: "backup-secrets"}}, Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Makes a recovery key, retiring the old one, and shows it once, to print or store away from the box. TPM only. Needs backup-secrets."},
		{Name: "seal-to-tpm", Also: []schema.Need{{Perm: "backup-secrets"}}, Scope: schema.ScopeObject, Help: "Moves a key kept in a file into the TPM, for a box whose TPM was not usable when the key was made. The new sealed key is checked before the file is replaced. The old key's blocks may remain on the copy-on-write dataset until they are overwritten. Make a recovery key afterwards. Needs backup-secrets."},
		{Name: "recover", Also: []schema.Need{{Perm: "backup-secrets"}}, Scope: schema.ScopeObject, Help: "Unlocks a locked key with the recovery key and seals it to this box's TPM, or keeps it in a key file on a box with none. Needs backup-secrets.", Args: []schema.Field{
			{SecretText: true, Name: "recovery-key", Type: schema.String(64), Required: true, Help: "The recovery key, in any case, with or without its dashes."}}},
	},
}
