# Break checks for the quick batch (A-3287 to A-3310),  Each breaks one fix and names
# the test that must notice; all are unit tests that run on this PC:
#   MUTATIONS=p7quick perl test/lab/mutate.pl
# Not here, because they need Linux: internal/cli/term_linux.go (a ttyACM terminal is a console) and the
# kernel half of internal/recon/netdev (iphone_linux.go); the first is left to OS test 03 and the answer-file test.
my $fw = "image/fwplatform";
my $pl = "internal/recon/platform";
my $ip = "internal/iphone";
my $up = "internal/recon/update";
[
 { name => "an activation is not refused while a confirm waits", file => "$up/be.go", unit => "./$up",
   from => 'env != nil && env.ConfirmWaiting != nil && env.ConfirmWaiting()', to => 'false',
   test => 'TestBEActivateRefusedWhileConfirmWaits' },
 { name => "the engine always answers that no confirm waits", file => "internal/commit/reconcile.go", unit => "./internal/commit",
   from => 'ConfirmWaiting: func() bool { return e.ConfirmStatusNow() != nil },', to => 'ConfirmWaiting: func() bool { return false },',
   test => 'TestActionEnvSaysWhetherAConfirmWaits' },
 { name => "the answer file does not take a ttyACM port", file => "$fw/answer.go", unit => "./$fw",
   from => '|ttyUSB[0-9]+|ttyACM[0-9]+)', to => '|ttyUSB[0-9]+)',
   test => 'TestAnswerAccepts' },
 { name => "the update's console check does not count a ttyACM port", file => "internal/update/box/console.go", unit => "./internal/update/box",
   from => '|ttyUSB[0-9]+|ttyACM[0-9]+|', to => '|ttyUSB[0-9]+|',
   test => 'TestLocalConsoles' },
 { name => "a ttyACM console with no device raises no alarm", file => "$pl/console.go", unit => "./$pl",
   from => 'line := strings.TrimSpace(read(s.cmdlinePath()))', to => 'line := strings.TrimSpace(strings.ReplaceAll(read(s.cmdlinePath()), "ttyACM", "ttyAAA"))',
   test => 'TestAConsoleWithNoDeviceIsAnAlarm' },
 { name => "the queue-memory warning never fires", file => "internal/schema/system/logging.go", unit => "./internal/recon/logging",
   from => 'est > limit/2 {', to => 'est > limit*1000 {',
   test => 'TestQueueMemoryWarning' },
 { name => "the queue-memory warning counts a disabled action", file => "internal/schema/system/logging.go", unit => "./internal/recon/logging",
   from => "\t\tif a.Disabled {\n\t\t\tcontinue", to => "\t\tif false {\n\t\t\tcontinue",
   test => 'TestQueueMemoryWarning' },
 { name => "a label read failure beside four empty labels is taken for no label", file => "$fw/namereuse.go", unit => "./$fw",
   from => "\tif labelReadLine.MatchString(out) {\n\t\treturn \"\", labelUnread\n\t}\n", to => "",
   test => 'TestParseLabelOutputTellsNoLabelFromUnreadable' },
 { name => "the cmdline option is not the file the reboot-pending status reads", file => "$pl/console.go", unit => "./$pl",
   from => 'if running := read(s.cmdlinePath()); running != "" {', to => 'if running := read(filepath.Join(s.o.Proc, "cmdline")); running != "" {',
   test => 'TestRebootPendingReadsTheCmdlineOption' },
 { name => "a phone whose owner chose Don't Trust is asked again", file => "$ip/iphone.go", unit => "./$ip",
   from => 'case NotPaired, Denied:', to => 'case NotPaired:',
   test => 'TestADeniedPhoneIsNotAskedAgain' },
 { name => "a phone that is not paired is asked again", file => "$ip/iphone.go", unit => "./$ip",
   from => 'case NotPaired, Denied:', to => 'case Denied:',
   test => 'TestCheckNotPairedIsSaidAndNotRepeated' },
 { name => "the recovery code check holds the TOTP lock through the hashes", file => "internal/commit/totp.go", unit => "./internal/commit",
   from => "		for _, h := range hashes {
			if login.VerifyPassword([]byte(h), []byte(c)) {
				usedHash, right = h, true
				break
			}
		}
",
   to => "		totpMu.Lock()
		for _, h := range hashes {
			if login.VerifyPassword([]byte(h), []byte(c)) {
				usedHash, right = h, true
				break
			}
		}
		totpMu.Unlock()
",
   test => 'TestRecoveryCodeCheckDoesNotHoldTheTOTPLock' },
 { name => "a dynamic MTU the kernel refuses is an apply error (linux, needs root and a scratch namespace)", file => "internal/recon/netdev/kernel_linux.go", unit => "./internal/recon/netdev",
   from => "				if c.Dyn {
					// A value from the network never fails an apply", to => "				if false {
					// A value from the network never fails an apply",
   test => 'TestARefusedDynamicMTUIsNotAnApplyErrorOnTheRealKernel' },
 { name => "a refused dynamic MTU is not recorded (linux)", file => "internal/recon/netdev/kernel_linux.go", unit => "./internal/recon/netdev",
   from => "s.refuseMTU(l, to, err)", to => "_ = to",
   test => 'TestARefusedDynamicMTUIsNotAnApplyErrorOnTheRealKernel' },
 { name => "a peer's zone is not the compiler's interface match", file => "internal/compile/nft/routingproto.go", unit => "./internal/compile/nft",
   from => "src, ok := peerSourceIn(peer.Get(\"remote-address\").Str(), c.ifMatch)", to => "src, ok := peerSourceIn(peer.Get(\"remote-address\").Str(), func(field, name string, neg bool) string { return \"\" })",
   test => 'TestAPeerWithAZoneIsAcceptedOnItsInterfaceByTheCompiler' },
 { name => "a withdraw that goes through leaves a refused port held", file => "addons/port-mapping/instance/instance.go", unit => "./addons/port-mapping/instance",
   from => "	err := in.box.Withdraw(ctx, id)
	if err == nil {
		in.forgetRefused()
	}", to => "	err := in.box.Withdraw(ctx, id)
	if err == nil {
	}",
   test => 'TestRefusedPortHoldsUntilTheEndOrAWithdrawGoesThrough' },
 { name => "a refused port is freed as soon as the reason is gone, inside the hold", file => "addons/port-mapping/instance/instance.go", unit => "./addons/port-mapping/instance",
   from => "	in.holdRefused()
	var oldID string", to => "	in.forgetRefused()
	var oldID string",
   test => 'TestRefusedPortHoldsUntilTheEndOrAWithdrawGoesThrough' },
];
