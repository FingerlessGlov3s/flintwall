# zed in a memory-limited control group of its own (A-2150), checked by running fw-zed's start in
# test/repo with a stand-in cgroup directory. MUTATIONS=os33 runs these alone.
[
 { name => "zed starts outside its group", file => "image/overlay/etc/init.d/fw-zed", unit => "./test/repo",
   from => q{sh -c 'echo $$ >"$1/cgroup.procs" && shift && exec start-stop-daemon "$@"'}, to => q{sh -c 'shift && exec start-stop-daemon "$@"'},
   test => 'TestZedStartsInItsOwnMemoryLimitedGroup' },
 { name => "zed starts with no limit when the limit fails", file => "image/overlay/etc/init.d/fw-zed", unit => "./test/repo",
   from => q{	if ! zed_cgroup; then}, to => q{	if ! zed_cgroup && false; then},
   test => 'TestZedStartsInItsOwnMemoryLimitedGroup' },
 { name => "zed's limit isn't 64 MiB", file => "image/overlay/etc/init.d/fw-zed", unit => "./test/repo",
   from => 'memory_max=67108864 # 64 MiB', to => 'memory_max=max # 64 MiB',
   test => 'TestZedStartsInItsOwnMemoryLimitedGroup' },
 { name => "the limit isn't read back", file => "image/overlay/etc/init.d/fw-zed", unit => "./test/repo",
   from => q{	[ "$(cat "$cgroup/memory.max" 2>/dev/null)" = "$memory_max" ]}, to => q{	true},
   test => 'TestZedStartsInItsOwnMemoryLimitedGroup' },
 { name => "the memory controller isn't turned on", file => "image/overlay/etc/init.d/fw-zed", unit => "./test/repo",
   from => q{	*) echo +memory >/sys/fs/cgroup/cgroup.subtree_control || return 1 ;;}, to => q{	*) ;;},
   test => 'TestZedStartsInItsOwnMemoryLimitedGroup' },
 { name => "no alarm when zed isn't started", file => "image/overlay/etc/init.d/fw-zed", unit => "./test/repo",
   from => q{fwlog "ALARM: the ZFS fault agents were not started}, to => q{: "ALARM: the ZFS fault agents were not started},
   test => 'TestZedStartsInItsOwnMemoryLimitedGroup' },
];
