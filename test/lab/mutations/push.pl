# The status push (A-4730 to A-4739): the registry, the patch and the API's side. MUTATIONS=push.
[
 { name => "each subscriber is its own computation", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => 'key := rkey + "\x00" + path + "?" + query', to => 'key := rkey + "\x00" + path + "?" + query + sub.id + sub.ps.sock.actor.Session',
   test => 'TestPushComputesEachReadOnceForEverySubscriber' },
 { name => "one key for every user's rights", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => 'return base + "|" + strings.Join(perms, ",") + "|" + strconv.FormatBool(a.Allow == nil)', to => 'return "all" + strings.Join(nil, "")',
   test => 'TestPushComputesEachReadOnceForEverySubscriber|TestPushSubscriptionEndsWhenItsRightsGo' },
 { name => "rights are not read again after a commit", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => '	if rev == r.lastRev {
		r.mu.Unlock()
		return
	}', to => '	if true {
		r.mu.Unlock()
		return
	}',
   test => 'TestPushSubscriptionEndsWhenItsRightsGo' },
 { name => "a refusal does not end the subscription", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => 'return st == 400 || st == 401 || st == 403 || st == 404 || st == 405 || st == 413', to => 'return false',
   test => 'TestPushSubscriptionEndsWhenItsRightsGo' },
 { name => "a watcher outlives its last subscriber", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => '	if len(w.subs) == 0 && !w.final {', to => '	if false && len(w.subs) == 0 && !w.final {',
   test => 'TestPushWatcherGoesWithItsLastSubscriber' },
 { name => "an unchanged answer is sent again", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => '		if !changed {
			return
		}', to => '		if !changed {
			changed = true
		}',
   test => 'TestPushSendsOnlyWhatChanged|TestPushComputesEachReadOnceForEverySubscriber' },
 { name => "a slow page is sent a patch for an answer it lacks", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => 'case s.pending == pendPatch && s.pendGen == w.gen && w.patch != nil && s.lastGen == w.gen-1:', to => 'case w.patch != nil:',
   test => 'TestPushSlowPageIsSentTheNewestWhole' },
 { name => "the patch leaves out a changed row", file => "internal/commit/pushdiff.go", unit => "./internal/commit",
   from => '		if !bytes.Equal(canon(pr), canon(cRows[id])) {
			put = append(put, cRows[id])
		}', to => '		_ = pr',
   test => 'TestPushPatchMakesTheNewAnswer|TestPushSendsOnlyWhatChanged' },
 { name => "a reorder is not said", file => "internal/commit/pushdiff.go", unit => "./internal/commit",
   from => '	reorder := !slices.Equal(implied, cIDs)', to => '	reorder := false',
   test => 'TestPushPatchMakesTheNewAnswer' },
 { name => "a container's line goes to who may not read it", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => '				if !secrets && slices.Contains(WithheldTopics, l.topic) {', to => '				if false && !secrets && slices.Contains(WithheldTopics, l.topic) {',
   test => 'TestPushLogTailSharesOneFollow' },
 { name => "a burst is cut with nothing counted", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => '				s.skipped += uint64(n)
			}', to => '			}',
   test => 'TestPushLogTailSharesOneFollow' },
 { name => "a follow for each subscriber", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => '		f := r.follows[key]
		if f == nil {', to => '		f := r.follows[key+req.ID+ps.sock.actor.Session]
		if f == nil {',
   test => 'TestPushLogTailSharesOneFollow' },
 { name => "the socket's cap is not held", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => '	if len(ps.subs) >= MaxPushSubsPerSocket {', to => '	if false && len(ps.subs) >= MaxPushSubsPerSocket {',
   test => 'TestPushCaps' },
 { name => "an action is pushed as a read", file => "internal/api/push.go", unit => "./internal/api",
   from => '	case len(rest) == 1 && rest[0] != "action" && rest[0] != "move":', to => '	case len(rest) >= 1:',
   test => 'TestPushOverTheEventSocket' },
 { name => "the read is made as the core, not the subscriber", file => "internal/commit/pushhub.go", unit => "./internal/commit",
   from => '		st, body := read(ctx, w.actor, w.path, w.query)', to => '		st, body := read(ctx, Actor{User: "root", Via: "system", Perms: AllPerms()}, w.path, w.query)',
   test => 'TestPushSubscriptionEndsWhenItsRightsGo' },
]
