# Break checks for the master key and secrets, M7: /system/master-key, T-SECRET (A-500 to A-502).
# Run with MUTATIONS=secrets VM=... perl test/lab/mutate.pl
my $mk = "internal/masterkey";
[
 { name => "pcr7 seals with no policy", file => "$mk/tpm.go",
   from => "\tif policy == PolicyPCR7 {\n\t\tif authPolicy, err = pcr7Policy(t); err != nil {",
   to => "\tif false {\n\t\tif authPolicy, err = pcr7Policy(t); err != nil {",
   test => 'TestMasterKeyTPM' },
 { name => "a locked key raises no alarm", file => "internal/recon/masterkey/masterkey.go",
   from => "\tif st.Locked {\n\t\tout = append(out, recon.Alert{Kind: \"master-key-locked\"",
   to => "\tif false {\n\t\tout = append(out, recon.Alert{Kind: \"master-key-locked\"",
   test => 'TestMasterKeyTPM' },
 { name => "a store opened locked never asks again", file => "internal/store/secrets.go",
   from => "\tk, err := s.src.Key()\n\tif err != nil {\n\t\treturn nil, fmt.Errorf(\"secrets: %w\", err)",
   to => "\tk, err := []byte(nil), ErrKeyLocked\n\tif err != nil {\n\t\treturn nil, fmt.Errorf(\"secrets: %w\", err)",
   test => 'TestMasterKeyTPM' },
 { name => "recover keeps the key from the old TPM's blob", file => "$mk/masterkey.go",
   from => "\t\tif err := k.sealAndWrite(key, policy, nil); err != nil {\n\t\t\treturn fmt.Errorf(\"sealing the recovered key",
   to => "\t\tif err := error(nil); err != nil {\n\t\t\treturn fmt.Errorf(\"sealing the recovered key",
   test => 'TestMasterKeyTPM' },
 { name => "a key file is world-readable", file => "internal/store/secrets.go",
   from => "if err := WriteAtomic(k.Path, data, 0o600); err != nil {", to => "if err := WriteAtomic(k.Path, data, 0o644); err != nil {",
   test => 'TestMasterKeyFile' },
 { name => "master-key actions need only commit", file => "internal/schema/system/masterkey.go", unit => "./internal/commit",
   from => '{Name: "new-recovery-key", Also: []schema.Need{{Perm: "backup-secrets"}}', to => '{Name: "new-recovery-key", Also: []schema.Need{}',
   test => 'TestMasterKeyActionsNeedBackupSecrets' },
 { name => "the store writes values in the clear", file => "internal/store/secrets.go", unit => "./internal/commit",
   from => "ct := aead.Seal(nil, nonce, plain, []byte(id))", to => "ct := append([]byte(nil), plain...)",
   test => 'TestEverySecretFieldIsPlantedAndFoundNowhere' },
 { name => "the daemon may dump core", file => "cmd/flintwalld/harden_linux.go",
   from => "func hardenProcess() error {
", to => "func hardenProcess() error {
	return nil
}

func hardenOff() error {
",
   test => 'TestNoCoreDump' },
]
