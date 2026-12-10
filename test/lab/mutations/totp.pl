# Break checks for TOTP, M7 (A-311, A-502). Run with MUTATIONS=totp perl test/lab/mutate.pl
# All of them run as unit tests, so no VM is needed.
[
 { name => "a TOTP code can be replayed", file => "internal/totp/totp.go", unit => "./internal/commit",
   from => "if eq == 1 && s > last && ok == 0 {", to => "if eq == 1 && ok == 0 {",
   test => 'TestTOTPPasswordLoginsAskForACode' },
 { name => "the clock window is three steps", file => "internal/totp/totp.go", unit => "./internal/commit",
   from => "Window = 1", to => "Window = 3",
   test => 'TestTOTPClockSkew' },
 { name => "a recovery code works twice", file => "internal/commit/totp.go", unit => "./internal/commit",
   from => "r.Recovery = slices.Delete(r.Recovery, i, i+1)", to => "_ = i",
   test => 'TestTOTPRecoveryCodesWorkOnce' },
 { name => "wrong codes are not counted toward lockout", file => "internal/commit/totp.go", unit => "./internal/commit",
   from => "if locked, err = cache.RecordSecondFactorFailure(a.User, sess.Source, channel, now); err != nil {", to => "if locked, err = false, error(nil); err != nil {",
   test => 'TestTOTPWrongCodesLockOutBySource' },
 { name => "an IPv6 source counts alone for TOTP lockout", file => "internal/login/cache.go", unit => "./internal/commit",
   from => 'p, _ := a.Prefix(v6bits)', to => 'p, _ := a.Prefix(128)',
   test => 'TestTOTPWrongCodesLockOutBySource' },
 { name => "a key login is asked for a code", file => "internal/commit/totp.go", unit => "./internal/commit",
   from => 'user == "system" || method == login.MethodPublicKey {', to => 'user == "system" {',
   test => 'TestTOTPPasswordLoginsAskForACode' },
 { name => "the rescue shell opens for a password login needing a code", file => "cmd/flint-auth/rescue.go", unit => "./cmd/flint-auth",
   from => 'if !needsCode {', to => 'if true {',
   test => 'TestRescueDecidesFromTheSessionRecord' },
 { name => "a user who must enrol is not asked to", file => "internal/commit/totp.go", unit => "./internal/commit",
   from => 'if row.Get("totp-required").Bool() {', to => 'if row.Get("totp-required").Bool() && false {',
   test => 'TestTOTPRequiredForcesEnrolment' },
 { name => "wrong codes count with the password's failures", file => "internal/login/check.go", unit => "./internal/login",
   from => 'fk := lockKey(user, "second-factor:"+SourceKey(src, lock.IPv6Prefix))' . "
	locked := false", to => "fk := k
	locked := false",
   test => 'TestSecondFactorFailuresSurviveRightPasswords' },
]
