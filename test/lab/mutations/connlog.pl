# Break checks for the Rust connection log, the only engine (A-765, A-802): the core's supervision of
# the helper, what a stopped helper held, a core that always runs it, logd's socket for the helper, and
# in the helper itself its logd queue, its IP database cache, and what the Go engine's tests held it to. Unit tests and cargo tests only, so they run
# anywhere with Go and the Rust toolchain:
#   MUTATIONS=connlog perl test/lab/mutate.pl
my $fw = "internal/recon/fw";
my $rs = "rust/connlog";
[
 { name => "a helper that stopped isn't counted", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "\t\th.restarts++
", to => "
",
   test => 'TestAStoppedHelperIsStartedAgainAndSaid' },
 { name => "a helper that can't start is said as one that stopped", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "\t\tif err != nil {
\t\t\th.state = \"failed\"", to => "\t\tif err != nil && false {
\t\t\th.state = \"failed\"",
   test => 'TestAStoppedHelperIsStartedAgainAndSaid' },
 { name => "the backoff never comes down after a long run", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "if now().Sub(started) > time.Minute {", to => "if now().Sub(started) > 1000*time.Hour {",
   test => 'TestAStoppedHelperIsStartedAgainAndSaid' },
 { name => "the backoff doesn't grow", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "backoff = min(2*backoff, 30*time.Second)", to => "backoff = min(backoff, 30*time.Second)",
   test => 'TestAStoppedHelperIsStartedAgainAndSaid' },
 { name => "the alert never clears", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "if h.state == \"running\" && time.Since(h.runningSince) > time.Minute {", to => "if false {",
   test => 'TestAHelperAlertClearsAfterAMinuteRunning' },
 { name => "the alert clears as soon as it runs", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "if h.state == \"running\" && time.Since(h.runningSince) > time.Minute {", to => "if h.state == \"running\" {",
   test => 'TestAHelperAlertClearsAfterAMinuteRunning' },
 { name => "what a stopped helper held isn't said", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "\t\tlost := s[\"held\"]
", to => "\t\tlost := uint64(0)
",
   test => 'TestWhatAStoppedHelperHeldIsSaidByTheNext' },
 { name => "a crashed helper's denied attempts aren't counted", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "\t\tif !asked {
\t\t\tlost += s[\"held-denied\"]", to => "\t\tif false {
\t\t\tlost += s[\"held-denied\"]",
   test => 'TestWhatAStoppedHelperHeldIsSaidByTheNext' },
 { name => "what logd was owed isn't said", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "logdLost: h.resume.logdLost + s[\"logd-queued\"]}", to => "logdLost: h.resume.logdLost}",
   test => 'TestWhatAStoppedHelperHeldIsSaidByTheNext' },
 { name => "the loss is said by every helper after", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "\th.resume.lost, h.resume.logdLost = 0, 0 // said once
", to => "
",
   test => 'TestWhatAStoppedHelperHeldIsSaidByTheNext' },
 { name => "new sockets keep the old numbering", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "\tif fresh {
\t\th.resume.last", to => "\tif false {
\t\th.resume.last",
   test => 'TestWhatAStoppedHelperHeldIsSaidByTheNext' },
 { name => "a core given no path runs no helper", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => "\tif path == \"\" {
\t\tpath = DefaultConnLogHelper
\t}
", to => "",
   test => 'TestACoreAlwaysRunsTheHelper' },
 { name => "a helper that can't run is no alert", file => "$fw/connlog.go", unit => "./$fw",
   from => "\tif c.helper != nil && !c.off {
\t\tif f := c.helper.fault()", to => "\tif false {
\t\tif f := c.helper.fault()",
   test => 'TestACoreAlwaysRunsTheHelper' },
 { name => "status says the core is listening with no helper", file => "$fw/connlog.go", unit => "./$fw",
   from => 'listening := c.helper != nil && c.listening()', to => 'listening := c.helper != nil',
   test => 'TestACoreAlwaysRunsTheHelper' },
 { name => "bound sockets with no helper on them are listening", file => "$fw/connlog_helper.go", unit => "./$fw",
   from => 'return c.running() && c.helper.bound.Load() && c.helper.started()', to => 'return c.running() && c.helper.bound.Load()',
   test => 'TestACoreAlwaysRunsTheHelper' },
 { name => "logd's helper socket takes any topic", file => "rust/logd/src/protocol.rs", cargo => "rust/logd",
   from => "if e.topic == \"connection\" || (e.topic == \"logging\" && e.event == \"dropped\") {", to => "if true {",
   test => 'the_helper_socket_takes_only_connections' },
 { name => "logd's helper socket takes any logging line", file => "rust/logd/src/protocol.rs", cargo => "rust/logd",
   from => "(e.topic == \"logging\" && e.event == \"dropped\")", to => "e.topic == \"logging\"",
   test => 'the_helper_socket_takes_only_connections' },
 { name => "logd's helper socket takes any op", file => "rust/logd/src/protocol.rs", cargo => "rust/logd",
   from => "    if r.op != \"submit\" {", to => "    if false {",
   test => 'the_helper_socket_takes_only_connections' },
 # The helper itself
 { name => "a broken connection's submits come back out of order", file => "$rs/src/ship.rs", cargo => $rs,
   from => "while let Some(f) = self.flight.pop_back() {", to => "while let Some(f) = self.flight.pop_front() {",
   test => 'a_broken_connection_loses_nothing_that_fits' },
 { name => "logd's queue grows past its limit", file => "$rs/src/ship.rs", cargo => $rs,
   from => "while self.bytes > SHIP_BYTES && !self.q.is_empty() {", to => "while false && !self.q.is_empty() {",
   test => 'a_broken_connection_loses_nothing_that_fits' },
 { name => "a drop isn't counted", file => "$rs/src/ship.rs", cargo => $rs,
   from => "            self.lost += 1;
            self.dropped += 1;
", to => "            self.dropped += 1;
",
   test => 'a_broken_connection_loses_nothing_that_fits' },
 { name => "a notice on its way is said again", file => "$rs/src/ship.rs", cargo => $rs,
   from => "let notice = q.lost - q.saying;", to => "let notice = q.lost;",
   test => 'a_broken_connection_loses_nothing_that_fits' },
 { name => "a requeued notice isn't said again", file => "$rs/src/ship.rs", cargo => $rs,
   from => "            self.saying -= f.notice;
            self.refused_saying -= f.refused_notice;
            self.queued", to => "            self.refused_saying -= f.refused_notice;
            self.queued",
   test => 'a_broken_connection_loses_nothing_that_fits' },
 { name => "the cache isn't least recently used", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "        if self.head != i {
            self.unlink(i);
            self.front(i);
        }
        Some(", to => "        Some(",
   test => 'the_geo_cache_keeps_what_was_used_last' },
 { name => "an evicted address keeps its place in the map", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "            self.map.remove(&old);
", to => "            let _ = old;
",
   test => 'the_geo_cache_answers_as_the_database' },
 { name => "private addresses are looked up", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "if !a.wants_lookup() || (self.country.is_none()", to => "if (self.country.is_none()",
   test => 'private_addresses_are_not_looked_up' },
 { name => "a denied attempt's retransmits are records of their own", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "            d.count += 1;
            if !d.changed {
                d.changed = true;
                self.denied_changed.push(k);
            }
            return;", to => "            let _ = d;",
   test => 'a_denied_attempt_is_one_record_with_a_count' },
 { name => "ports-changed counts a late NAT message again", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "                if m.kind == \"snat\" && !r.ports_counted {", to => "                if m.kind == \"snat\" {",
   test => 'ports_changed_counts_each_clash_once' },
 { name => "a full join table loses all but the newest", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "let cut = seqs[seqs.len() / 10];", to => "let cut = seqs[seqs.len() - 2];",
   test => 'a_full_join_table_loses_its_oldest' },
 { name => "the cache isn't used", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "        if let Some(r) = self.cache.get(&a) {
            self.hits += 1;", to => "        if let Some(r) = None::<Rc<GeoAns>> {
            self.hits += 1;",
   test => 'the_geo_cache_answers_as_the_database' },
 # A-814, . Two parts are checked by hand, not here: without
 # the depth limit, values_nested_too_deep_are_refused and a_pointer_to_itself_is_refused end the test
 # binary with a stack overflow, which this can't tell from a broken environment; and without the
 # value budget, a_record_that_multiplies_is_refused runs for hours.
 { name => "a pointer may point at a pointer", file => "$rs/src/mmdb.rs", cargo => $rs,
   from => "            if pointed {", to => "            if false {",
   test => 'a_pointer_to_a_pointer_is_refused' },
 { name => "a string's end isn't checked", file => "$rs/src/mmdb.rs", cargo => $rs,
   from => "            2 => (Val::Str(p, end(size)?), end(size)?),", to => "            2 => (Val::Str(p, p + size), p + size),",
   test => 'a_string_past_the_end_is_refused' },
 { name => "a record in the separator wraps into the tree", file => "$rs/src/mmdb.rs", cargo => $rs,
   from => "let off = ((node - self.node_count) as usize).checked_sub(16)? + self.data;", to => "let off = ((node - self.node_count) as usize).wrapping_sub(16).wrapping_add(self.data);",
   test => 'a_record_inside_the_separator_is_nothing' },
 { name => "an extended type is added in a byte", file => "$rs/src/mmdb.rs", cargo => $rs,
   from => "            typ = 7 + *b.get(p).ok_or_else(bad)? as usize;", to => "            typ = (7 + *b.get(p).ok_or_else(bad)?) as usize;",
   test => 'an_extended_type_cant_overflow' },
 { name => "an IP database that won't open drops the one before", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "Err(e) => Opened::Kept(old.cloned(), e),", to => "Err(e) => Opened::Kept(None, e),",
   test => 'a_file_that_wont_open_keeps_the_one_before' },
 { name => "denied attempts are held without a limit", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "if self.denied.len() >= self.denied_limit {", to => "if false {",
   test => 'denied_attempts_are_held_to_a_limit' },
 { name => "an attempt past the limit isn't written", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "            self.c.denied_not_held += 1;
            self.emit(&mut r);
", to => "            self.c.denied_not_held += 1;
            self.emit(&mut r);
            return;
",
   test => 'denied_attempts_are_held_to_a_limit' },
 { name => "a retransmit of a held attempt isn't sent to the history", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "                d.changed = true;
                self.denied_changed.push(k);", to => "                d.changed = true;",
   test => 'a_denied_attempt_is_held_for_the_history_at_once' },
 { name => "every tick walks every pending", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "        if self.full_scan {
            ids.clear();", to => "        if true {
            ids.clear();",
   test => 'a_tick_looks_only_at_what_changed_or_is_due' },
 { name => "a message or event doesn't bring a pending to the tick", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "        // Whatever the caller changes, the next tick looks at it
        if !p.touched {", to => "        // Whatever the caller changes, the next tick looks at it
        if false {",
   test => 'the_queue_finishes_what_the_full_scan_would' },
 { name => "a destroy before the message doesn't bring it to the tick", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "                p.ended = Some(end);
                if !p.touched {", to => "                p.ended = Some(end);
                if false {",
   test => 'the_queue_finishes_what_the_full_scan_would' },
 { name => "a rule set change doesn't bring pendings to the tick", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "        for (&id, p) in self.pendings.iter_mut() {
            if !p.touched {", to => "        for (&id, p) in self.pendings.iter_mut() {
            if false {",
   test => 'the_queue_finishes_what_the_full_scan_would' },
 { name => "a pending waiting for its event is never due", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "            self.schedule(now, id, LOST_AFTER + 1);", to => "",
   test => 'the_queue_finishes_what_the_full_scan_would' },
 { name => "a pending held for its SYN-ACK is due late", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "return self.schedule(now, id, HOLD_FOR_ACK);", to => "return self.schedule(now, id, HOLD_FOR_ACK + 500_000_000);",
   test => 'the_queue_finishes_what_the_full_scan_would' },
 { name => "a reader reads on past its bytes", file => "$rs/src/pool.rs", cargo => $rs,
   from => "            if self.out.load(Ordering::Acquire) < self.limit {", to => "            if true {",
   test => 'a_reader_waits_past_its_bytes' },
 { name => "a reader makes batches past its most", file => "$rs/src/pool.rs", cargo => $rs,
   from => "                if self.made < self.max {", to => "                if true {",
   test => 'a_reader_makes_at_most_max_batches' },
 { name => "a burst's batches are all kept", file => "$rs/src/pool.rs", cargo => $rs,
   from => "        if self.idle.len() >= self.keep {", to => "        if false {",
   test => 'a_reader_waits_past_its_bytes' },
 { name => "a batch given back in a backlog is freed and another made (RUST-2)", file => "$rs/src/pool.rs", cargo => $rs,
   from => "        if self.idle.len() >= self.keep {", to => "        if self.made > self.keep {",
   test => 'a_batch_given_back_in_a_backlog_is_used_again' },
 { name => "a mangle row's before put again keeps the old (RUST-2)", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "            s.1 = pkt;
            return;
", to => "            return;
",
   test => 'before_slots_work_as_a_map' },
 { name => "a mangle row's before taken stays (RUST-2)", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "        self.n -= 1;
        self.slots.swap(i, self.n);
        Some(self.slots[self.n].1)", to => "        Some(self.slots[i].1)",
   test => 'before_slots_work_as_a_map' },
 { name => "a pending's before packets go to the next connection (RUST-2)", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "                before.clear();
", to => "
",
   test => 'a_pendings_before_packets_go_with_it' },
 { name => "a pending's before slots aren't kept (RUST-2)", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "                p.before = before;
", to => "                drop(before);
",
   test => 'the_join_allocates_little_a_connection' },
 { name => "a record's lists are copied, not moved (RUST-2)", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "        mangle: std::mem::take(&mut p.mangle),", to => "        mangle: p.mangle.clone(),",
   test => 'the_join_allocates_little_a_connection' },
 { name => "joins are let go newest first (RUST-2)", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "            let Some((seq, id)) = self.by_conn_order.pop_front() else {", to => "            let Some((seq, id)) = self.by_conn_order.pop_back() else {",
   test => 'evicting_joins_lets_the_same_ones_go_as_sorting' },
 { name => "an id's old place lets its new record go (RUST-2)", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "            if self.by_conn.get(&id).is_some_and(|r| r.sequence == seq) {", to => "            if self.by_conn.contains_key(&id) {",
   test => 'evicting_joins_lets_the_same_ones_go_as_sorting' },
 { name => "the joins' queue is never made again (RUST-2)", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "        if self.by_conn_order.len() > 2 * self.by_conn.len() + 1024 {", to => "        if false {",
   test => 'evicting_joins_lets_the_same_ones_go_as_sorting' },
 { name => "an address held in place is one byte short (RUST-2)", file => "$rs/src/connlog.rs", cargo => $rs,
   from => "    pub const MAX: usize = 47;", to => "    pub const MAX: usize = 46;",
   test => 'ports_and_tuples_are_written_as_go_writes_them' },
 { name => "the log's limit back at the old 0.5 GiB", file => "$rs/src/pool.rs", cargo => $rs,
   from => "pub const LOG_LIMIT_BYTES: usize = 256 << 20;", to => "pub const LOG_LIMIT_BYTES: usize = 512 << 20;",
   test => 'the_bound_is_below_the_count_it_replaced' },
 { name => "a reader's wait for a full pool isn't counted (RUST-1)", file => "$rs/src/pool.rs", cargo => $rs,
   from => "            self.waited
                .fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
", to => "
",
   test => 'a_readers_wait_for_the_join_is_counted' },
 { name => "a reader's wait for a full channel isn't added (RUST-1)", file => "$rs/src/pool.rs", cargo => $rs,
   from => "        self.waited.fetch_add(ns, Ordering::Relaxed);
", to => "
",
   test => 'a_readers_wait_for_the_join_is_counted' },
 { name => "taking below the limit counts as waiting (RUST-1)", file => "$rs/src/pool.rs", cargo => $rs,
   from => "                    self.made += 1;
", to => "                    self.made += 1;
                    self.waited.fetch_add(10_000_000, Ordering::Relaxed);
",
   test => 'a_readers_wait_for_the_join_is_counted' },
 { name => "the tick is scheduled on the wall clock", file => "$rs/src/tick.rs", cargo => $rs,
   from => "        let now = clock.mono();", to => "        let now = clock.wall();",
   test => 'wall_clock_stepping_back_does_not_stop_the_tick' },
 { name => "the tick wait is read from the wall clock", file => "$rs/src/tick.rs", cargo => $rs,
   from => "(self.next - clock.mono()).max(0)", to => "(self.next - clock.wall()).max(0)",
   test => 'wall_clock_stepping_back_does_not_stop_the_tick' },
 { name => "a refused submit isn't counted as dropped", file => "$rs/src/ship.rs", cargo => $rs,
   from => "            self.dropped += n;
            self.refused += n;", to => "            self.refused += n;",
   test => 'a_refused_submit_is_dropped_and_said_not_sent_for_ever' },
 { name => "a refused submit isn't said", file => "$rs/src/ship.rs", cargo => $rs,
   from => "            self.dropped += n;
            self.refused += n;", to => "            self.dropped += n;",
   test => 'a_refused_submit_is_dropped_and_said_not_sent_for_ever' },
 { name => "a refusal notice lost on the way isn't said again", file => "$rs/src/ship.rs", cargo => $rs,
   from => "            self.refused_saying -= f.refused_notice;
            self.queued", to => "            self.queued",
   test => 'a_refused_submit_is_dropped_and_said_not_sent_for_ever' },
 { name => "a refused submit is kept, not dropped", file => "$rs/src/ship.rs", cargo => $rs,
   from => "if let Some(f) = self.flight.pop_front() {", to => "if let Some(f) = None::<InFlight> {",
   test => 'a_refused_submit_is_dropped_and_said_not_sent_for_ever' },
# Not here: without the count check a count of four billion makes read_meta reserve room for it and the
# test binary aborts (no test result for mutate.pl to read), so it's held by a_corrupt_count_and_a_zero_length_frame_are_refused alone.
 { name => "a zero-length frame is left in the buffer, unsaid", file => "$rs/src/wire.rs", cargo => $rs,
   from => "            return (at, true);", to => "            break;",
   test => 'a_corrupt_count_and_a_zero_length_frame_are_refused' },
]
