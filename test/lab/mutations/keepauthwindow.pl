# Break checks for A-1940 (logins held at start while a keep-auth carry for this version is decided,
# KEEPAUTH-WINDOW-1). All run as unit tests, so no VM is needed:
# MUTATIONS=keepauthwindow perl test/lab/mutate.pl
my $l = "internal/login";
my $f = "cmd/flint-auth";
my $cm = "internal/commit";
my $b = "internal/update/box";
[
 # The hold itself.
 { name => "a hold never runs out", file => "$l/hold.go", unit => "./$l",
   from => "\tif now >= h.Until {\n\t\th.State = Lapsed", to => "\tif now >= h.Until && false {\n\t\th.State = Lapsed",
   test => '^TestHoldStates$' },
 { name => "a hold's file that can't be read holds nothing", file => "$l/hold.go", unit => "./$l",
   from => 'h := Hold{State: Held, Until: HoldUnreadableUntil}', to => 'h := Hold{State: Lapsed, Until: HoldUnreadableUntil}',
   test => '^TestHoldStates$' },
 { name => "a second start pushes the deadline on", file => "$l/hold.go", unit => "./$l",
   from => 'if h := ReadHold(path, clock); h.State != NotHeld {', to => 'if h := ReadHold(path, clock); false && h.State != NotHeld {',
   test => '^TestSetHoldKeepsTheDeadline$' },
 # The helpers.
 { name => "keys are given while held", file => "$f/main.go", unit => "./$f",
   from => "\t\tif loginsHeld(getenv, args[0]+\" for \"+login.Clean(args[1]), stderr) {\n\t\t\treturn 1",
   to => "\t\tif loginsHeld(getenv, args[0]+\" for \"+login.Clean(args[1]), stderr) && false {\n\t\t\treturn 1",
   test => '^TestLoginsHeldForKeepAuth$' },
 { name => "a password is checked while held", file => "$f/main.go", unit => "./$f",
   from => "\tif loginsHeld(getenv, \"the \"+channel+\" login of \"+login.Clean(user), stderr) {", to => "\tif loginsHeld(getenv, \"the \"+channel+\" login of \"+login.Clean(user), stderr) && false {",
   test => '^TestLoginsHeldForKeepAuth$' },
 { name => "a held login's record says no such user", file => "$f/main.go", unit => "./$f",
   from => "\trec.Reason = login.HoldRefusal // not", to => "\t_ = 0 // not",
   test => '^TestLoginsHeldForKeepAuth$' },
 { name => "the console logs in while held", file => "$f/main.go", unit => "./$f",
   from => "\tif !loginsHeld(getenv, \"the console login of \"+login.Clean(name), stderr) {", to => "\tif loginsHeld(getenv, \"the console login of \"+login.Clean(name), stderr) || true {",
   test => '^TestLoginsHeldForKeepAuth$' },
 { name => "the helpers read the hold from nowhere", file => "$f/main.go", unit => "./$f",
   from => "\tif p := getenv(\"FLINTWALL_LOGIN_HOLD\"); p != \"\" {", to => "\tif p := getenv(\"FLINTWALL_LOGIN_HOLD\"); p == \"-\" {",
   test => '^TestLoginsHeldForKeepAuth$' },
 # The core.
 { name => "the core holds nothing for its keep-auth file", file => "$cm/keepauth.go", unit => "./$cm",
   from => 'return err != nil || doc.For == e.opts.Version', to => 'return false && (err != nil || doc.For == e.opts.Version)',
   test => '^TestKeepAuthHoldsLoginsUntilTheCarry$' },
 { name => "the core holds for another version's file", file => "$cm/keepauth.go", unit => "./$cm",
   from => 'return err != nil || doc.For == e.opts.Version', to => 'return true || (err != nil || doc.For == e.opts.Version)',
   test => '^TestKeepAuthHoldsLoginsUntilTheCarry$' },
 { name => "the core never lifts the hold", file => "$cm/keepauth.go", unit => "./$cm",
   from => "\th, err := login.LiftHold(path, e.bootClock())\n\tif err != nil {\n\t\te.log.Error(\"the hold on logins can't be lifted\", \"error\", err)\n\t\te.raiseAlarm(keepAuthAlarm, fmt.Sprintf(\"the hold on logins can't be lifted, so",
   to => "\th, err := login.ReadHold(path, e.bootClock()), error(nil)\n\tif err != nil {\n\t\te.log.Error(\"the hold on logins can't be lifted\", \"error\", err)\n\t\te.raiseAlarm(keepAuthAlarm, fmt.Sprintf(\"the hold on logins can't be lifted, so",
   test => '^TestKeepAuthHoldsLoginsUntilTheCarry$|^TestKeepAuthHoldLiftedOnARefusedCarry$' },
 { name => "a hold that ran out raises no alarm", file => "$cm/keepauth.go", unit => "./$cm",
   from => "\tif h.State != login.Lapsed {\n", to => "\tif true {\n",
   test => '^TestKeepAuthHoldRunsOut$' },
 { name => "a hold left for another version stays", file => "$cm/keepauth.go", unit => "./$cm",
   from => "\t\tif h, err := login.LiftHold(path, e.bootClock()); err != nil {", to => "\t\tif h, err := login.ReadHold(path, e.bootClock()), error(nil); err != nil {",
   test => '^TestKeepAuthHoldsLoginsUntilTheCarry$' },
 # The boot.
 { name => "the boot holds nothing", file => "image/overlay/usr/libexec/flintwall/common", unit => "./$b",
   from => "\t[ -z \"\$_for\" ] || [ \"\$_for\" = \"\$_ver\" ] || return 0\n", to => "\treturn 0\n",
   test => '^TestBootHoldsLoginsForKeepAuth$' },
 { name => "the boot holds for another version", file => "image/overlay/usr/libexec/flintwall/common", unit => "./$b",
   from => "\t[ -z \"\$_for\" ] || [ \"\$_for\" = \"\$_ver\" ] || return 0\n", to => "\t:\n",
   test => '^TestBootHoldsLoginsForKeepAuth$' },
 { name => "the boot replaces a hold that is there", file => "image/overlay/usr/libexec/flintwall/common", unit => "./$b",
   from => "\t[ -e \"\$_hold\" ] && return 0\n", to => "\t:\n",
   test => '^TestBootHoldsLoginsForKeepAuth$' },
]
