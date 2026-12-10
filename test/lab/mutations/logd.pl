# Break checks for flintwall-logd, Rust since A-801: routing, rate limits and their notices, the
# intake, queues and the spool, formats, the config's JSON and hash against the core's, and what's
# kept across a restart. cargo tests that run anywhere, on the host:
#   MUTATIONS=logd perl test/lab/mutate.pl
# The parts that need Linux (sockets, the senders, NFLOG, the privilege split) are held by
# internal/logd's tests against the built binary, run by test/lab/run-logd-tests.sh.
my $rs = "rust/logd";
[
 { name => "an action gets an entry once per rule", file => "$rs/src/logd.rs", cargo => $rs,
   from => "                if done.contains(&r.action.as_str()) {
                    continue;
                }", to => "",
   test => 'defaults_route_by_topic_and_severity' },
 { name => "a debug line passes an info rule", file => "$rs/src/config.rs", cargo => $rs,
   from => "!self.disabled && severity <= self.severity && self.takes(topic)", to => "!self.disabled && self.takes(topic)",
   test => 'rules_take_topics' },
 { name => "an excluded topic is taken", file => "$rs/src/config.rs", cargo => $rs,
   from => "                if neg == topic {
                    return false;
                }", to => "",
   test => 'rules_take_topics' },
 { name => "rate-limit drops aren't said", file => "$rs/src/logd.rs", cargo => $rs,
   from => "            a.sink.deliver(&e, a.cfg.facility);
        }
    }

    fn prune", to => "        }
    }

    fn prune",
   test => 'rate_limits_drop_count_and_say_so' },
 { name => "a full intake waits instead of counting", file => "$rs/src/logd.rs", cargo => $rs,
   from => "                self.dropped[i].fetch_add(1, SeqCst);
                false", to => "                false",
   test => 'the_intake_drops_and_counts_when_full' },
 { name => "a durable submit isn't synced", file => "$rs/src/logd.rs", cargo => $rs,
   from => "        if durable {
            return self.flush(true);", to => "        if false {
            return self.flush(true);",
   test => 'acknowledged_survives_a_crash' },
 { name => "a config change remakes every action", file => "$rs/src/logd.rs", cargo => $rs,
   from => "if o.cfg == *a && o.settings == set.for_target(&a.target) {", to => "if false {",
   test => 'a_change_leaves_other_actions_alone' },
 { name => "a full memory queue's gap isn't carried", file => "$rs/src/queue.rs", cargo => $rs,
   from => "                Some(f) => f.gap += g,", to => "                Some(_) => {}",
   test => 'drops_oldest_and_says_where' },
 { name => "a spool forgets its cursor", file => "$rs/src/spool.rs", cargo => $rs,
   from => "                (cseg, coff, cseq) = (a, o, q);", to => "                (cseg, coff, cseq) = (0, 0, q);",
   test => 'keeps_order_across_a_restart' },
 { name => "a torn spool record is read", file => "$rs/src/spool.rs", cargo => $rs,
   from => "    if crc32(&p) != u32::from_le_bytes([h[4], h[5], h[6], h[7]]) {", to => "    if false {",
   test => 'a_torn_tail_is_cut' },
 { name => "a spool over its limit drops nothing", file => "$rs/src/spool.rs", cargo => $rs,
   from => "        while self.total() > self.max && self.segs.len() > 1 {", to => "        while false {",
   test => 'overflow_drops_oldest_and_counts_the_gap' },
 { name => "the config's hash isn't the core's", file => "$rs/src/config.rs", cargo => $rs,
   from => "        if self.retention != 0 {
            s(
", to => "        if true {
            s(
",
   test => 'configs_hash_as_the_core_hashes_them' },
 { name => "an entry's JSON leaves out a zero pid's omission", file => "$rs/src/entry.rs", cargo => $rs,
   from => "        if self.pid != 0 {", to => "        if true {",
   test => 'entries_are_written_back_as_go_wrote_them' },
 { name => "a sequence number is reused after a crash", file => "$rs/src/seq.rs", cargo => $rs,
   from => "next.insert(name.to_owned(), n.saturating_add(block));", to => "next.insert(name.to_owned(), n);",
   test => 'reserves_ahead_and_settles' },
 { name => "an IPv6 fragment's ports are read", file => "rust/connlog/src/nl.rs", cargo => $rs,
   from => "if be16(&rest[2..4]) & 0xfff8 != 0 {", to => "if false {",
   test => 'packets_both_families' },
 { name => "a newline reaches the wire", file => "$rs/src/entry.rs", cargo => $rs,
   from => q{'\n' => o.push_str("\\\\n"),}, to => q{'\n' => o.push('\n'),},
   test => 'no_newline_reaches_the_wire' },
 { name => "RFC 5424's sequence doesn't wrap", file => "$rs/src/format.rs", cargo => $rs,
   from => "(r.seq - 1) % 2147483647 + 1", to => "r.seq",
   test => 'rfc5424_with_meta_sequence' },
 # The second . L-1's TLS
 # writes and L-9's channel to the parent are Linux's, held by internal/logd's Review2 tests.
 { name => "descriptors after a datagram's credentials stay open", file => "$rs/src/cmsg.rs", cargo => $rs,
   from => "        at += align(l);", to => "        break;",
   test => 'descriptors_after_the_credentials_are_found' },
 { name => "records a full disk refused go uncounted", file => "$rs/src/spool.rs", cargo => $rs,
   from => "        self.lose(lost);
        Err(e)", to => "        Err(e)",
   test => 'a_full_disk_loses_nothing_uncounted' },
 { name => "a lost spool record isn't in the gap", file => "$rs/src/spool.rs", cargo => $rs,
   from => "        self.gap_count += n;", to => "",
   test => 'a_full_disk_loses_nothing_uncounted' },
 { name => "a damaged spool record stops the reader for good", file => "$rs/src/spool.rs", cargo => $rs,
   from => "                // rest, counted, rather than stop here for good
                self.skip_rest();
                continue;", to => "                self.r = None;
                return None;",
   test => 'a_damaged_record_is_stepped_over_and_counted' },
 # The second . L-3's order of checks (the sender before the rest of
 # the line) and L-10's start again are Linux's, held by server.rs's test on the lab and internal/logd's
 # Review2 tests.
 { name => "a request nested past the limit is read", file => "$rs/src/jread.rs", cargo => $rs,
   from => "        if self.depth >= MAX_DEPTH {", to => "        if false {",
   test => 'requests_over_the_limits_are_refused' },
 { name => "a request's entries have no limit", file => "$rs/src/protocol.rs", cargo => $rs,
   from => "                    if r.entries.len() >= MAX_ENTRIES {", to => "                    if false {",
   test => 'requests_over_the_limits_are_refused' },
 { name => "a duplicate key in a field's object keeps its first value", file => "$rs/src/jread.rs", cargo => $rs,
   from => "                kv.insert(k.to_owned(), v);", to => "                kv.entry(k.to_owned()).or_insert(v);",
   test => 'many_keys_read_in_linear_time' },
 { name => "what a damaged segment loses at start goes uncounted", file => "$rs/src/spool.rs", cargo => $rs,
   from => "                s.lose(lost);
            }
        }
        if let (Some(&first)", to => "            }
        }
        if let (Some(&first)",
   test => 'a_damaged_record_at_start_is_counted' },
 { name => "a finished spool segment isn't synced", file => "$rs/src/spool.rs", cargo => $rs,
   from => "        if !self.dirty {
            return;
        }
        match w.sync_all() {", to => "        if true {
            return;
        }
        match w.sync_all() {",
   test => 'durable_covers_every_segment_a_batch_went_to' },
 { name => "a new spool segment's directory isn't synced", file => "$rs/src/spool.rs", cargo => $rs,
   from => "        if durable && self.dir_dirty {
            match crate::config::sync_dir(&self.dir) {", to => "        if false {
            match crate::config::sync_dir(&self.dir) {",
   test => 'durable_covers_every_segment_a_batch_went_to' },
 { name => "a rotated log file isn't synced", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "            if self.dirty {
                if let Err(e) = w.get_ref().f.sync_all() {", to => "            if false {
                if let Err(e) = w.get_ref().f.sync_all() {",
   test => 'durable_covers_every_file_a_batch_went_to' },
 { name => "a rotation's directory isn't synced", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "        if durable && self.dir_dirty {
            if let Some(d) = self.path.parent() {", to => "        if false {
            if let Some(d) = self.path.parent() {",
   test => 'durable_covers_every_file_a_batch_went_to' },
 { name => "a failed write before a rotation drops what's buffered", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "        if let Some(w) = self.w.as_mut() {
            w.flush()?;
        }
        self.stamp();
        if let Some(w) = self.w.take() {", to => "        if let Some(mut w) = self.w.take() {
            w.flush()?;
        }
        self.stamp();
        if let Some(w) = None::<BufWriter<Out>> {",
   test => 'a_failed_write_before_a_rotation_loses_nothing_uncounted' },
 # Disk searches (A-834): the newest limit kept in order, the line bound, the skip rule and the
 # mtime it trusts, one search at a time, and an asker gone.
 { name => "a search keeps the oldest of the newest, not the newest", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "            self.keep.pop_front();", to => "            self.keep.pop_back();",
   test => 'the_newest_limit_in_file_order_with_ties_across_files' },
 { name => "a search keeps every match", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "        if self.keep.len() == self.n {
            self.keep.pop_front();", to => "        if self.keep.len() == usize::MAX {
            self.keep.pop_front();",
   test => 'a_search_holds_only_the_newest_limit' },
 { name => "memory's read keeps the oldest matches", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "            .ordered()
            .into_iter()
            .rev()
            .filter(|e| f.matches(e))", to => "            .ordered()
            .into_iter()
            .filter(|e| f.matches(e))",
   test => 'the_newest_limit_in_file_order_with_ties_across_files' },
 { name => "a line over the bound is read, uncounted", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "                } else if line.len() > max_line {", to => "                } else if line.len() > max_line + 1 {",
   test => 'a_line_over_the_bound_is_skipped_and_counted' },
 { name => "a line at the bound is cut", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "                    .take(max_line as u64 + 1)", to => "                    .take(max_line as u64)",
   test => 'a_line_over_the_bound_is_skipped_and_counted' },
 { name => "a rotated file before since is read", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "        Ok(m) => m.duration_since(UNIX_EPOCH).is_ok() && m < since,", to => "        Ok(_) => false,",
   test => 'a_file_last_written_before_since_is_skipped_and_one_in_range_never_is' },
 { name => "the file being written is skipped", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "            if !last && f.since.as_ref()", to => "            if f.since.as_ref()",
   test => 'a_file_last_written_before_since_is_skipped_and_one_in_range_never_is' },
 { name => "the coarse mtime has no slack", file => "$rs/src/sinks.rs", cargo => $rs,
   from => ".and_then(|s| s.checked_sub(SKIP_SLACK))", to => ".and_then(|s| s.checked_sub(Duration::ZERO))",
   test => 'a_file_last_written_before_since_is_skipped_and_one_in_range_never_is' },
 { name => "an entry stamped ahead isn't carried into the mtime", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "        if t <= SystemTime::now() {", to => "        if t <= SystemTime::now() || true {",
   test => 'a_file_last_written_before_since_is_skipped_and_one_in_range_never_is' },
 { name => "the mtime isn't carried across a restart", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "            .filter(|_| m.len() > 0)", to => "            .filter(|_| false)",
   test => 'a_file_last_written_before_since_is_skipped_and_one_in_range_never_is' },
 { name => "a search reads on after its asker went", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "if n.is_multiple_of(4096) && stop.load(SeqCst) {", to => "if n.is_multiple_of(4096) && stop.load(SeqCst) && false {",
   test => 'a_search_ends_when_its_asker_goes' },
 { name => "two disk searches run at once", file => "$rs/src/logd.rs", cargo => $rs,
   from => "                Some(self.searches.take(stop, asker)?)", to => "                None::<crate::search::Slot>",
   test => 'a_disk_search_waits_for_the_one_running_and_is_refused_past_the_bound' },
 { name => "a follow's look back waits for a search", file => "$rs/src/logd.rs", cargo => $rs,
   from => "            turn = if one_at_a_time {", to => "            turn = if one_at_a_time || true {",
   test => 'a_disk_search_waits_for_the_one_running_and_is_refused_past_the_bound' },
 { name => "lines over the bound aren't counted in status", file => "$rs/src/logd.rs", cargo => $rs,
   from => "                    self.searches.count_lines_over(scan.lines_over);", to => "",
   test => 'a_disk_search_waits_for_the_one_running_and_is_refused_past_the_bound' },
 { name => "a refused search isn't counted", file => "$rs/src/search.rs", cargo => $rs,
   from => "        let n = self.refused.fetch_add(1, SeqCst) + 1;", to => "        let n = self.refused.load(SeqCst) + 1;",
   test => 'one_search_at_a_time' },
 { name => "a search waits without bound", file => "$rs/src/search.rs", cargo => $rs,
   from => "        let wait = *self.wait.lock().unwrap();", to => "        let wait = *self.wait.lock().unwrap() * 10;",
   test => 'one_search_at_a_time' },
 { name => "a read's reply is put together whole before it's written", file => "$rs/src/protocol.rs", cargo => $rs,
   from => "        if b.len() >= REPLY_CHUNK {", to => "        if b.len() >= usize::MAX {",
   test => 'a_reply_written_holds_its_entries_not_the_whole_reply' },
 { name => "a reply with no entries says an empty list", file => "$rs/src/protocol.rs", cargo => $rs,
   from => "    let any = !es.is_empty();", to => "    let any = true;",
   test => 'a_streamed_reply_is_the_bytes_of_the_whole_one' },
 { name => "a reply's writer doesn't stop at its bound", file => "$rs/src/protocol.rs", cargo => $rs,
   from => "        if left.is_zero() {", to => "        if false {",
   test => 'a_reply_is_cut_at_its_bound_by_a_stalled_or_slow_reader' },
 { name => "a reply's write may block past its bound", file => "$rs/src/protocol.rs", cargo => $rs,
   from => "        self.w.set_timeout(left)?;", to => "",
   test => 'a_reply_is_cut_at_its_bound_by_a_stalled_or_slow_reader' },
 { name => "a stalled reader's reply isn't said to be cut", file => "$rs/src/protocol.rs", cargo => $rs,
   from => "                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {", to => "                if false {",
   test => 'a_reply_is_cut_at_its_bound_by_a_stalled_or_slow_reader' },
 { name => "what a cut reply wrote isn't counted", file => "$rs/src/protocol.rs", cargo => $rs,
   from => "                self.written += n as u64;", to => "",
   test => 'a_reply_is_cut_at_its_bound_by_a_stalled_or_slow_reader' },
 { name => "a cut reply isn't counted in status", file => "$rs/src/search.rs", cargo => $rs,
   from => "        let n = self.cut.fetch_add(1, SeqCst) + 1;", to => "        let n = self.cut.load(SeqCst) + 1;",
   test => 'a_reply_written_holds_its_entries_not_the_whole_reply' },
 { name => "an entry in two actions is given twice", file => "$rs/src/logd.rs", cargo => $rs,
   from => "        out.retain(|e| seen.insert(e.id));", to => "",
   test => 'defaults_route_by_topic_and_severity' },
 { name => "a found entry keeps the room reading left", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "                        e.fields.shrink_to_fit();", to => "",
   test => 'a_found_entry_holds_what_its_copy_does' },
 { name => "fields keep their buffer's spare room", file => "$rs/src/entry.rs", cargo => $rs,
   from => "        self.buf.shrink_to_fit();", to => "",
   test => 'a_found_entry_holds_what_its_copy_does' },
 { name => "a search's ring grows past its limit", file => "$rs/src/sinks.rs", cargo => $rs,
   from => "let to = (self.keep.capacity() * 2).min(self.n);", to => "let to = self.keep.capacity() * 2;",
   test => 'a_found_entry_holds_what_its_copy_does' },
 { name => "the sort takes room of its own", file => "$rs/src/logd.rs", cargo => $rs,
   from => "        out.sort_unstable_by(|a, b| {", to => "        out.sort_by(|a, b| {",
   test => 'a_reply_written_holds_its_entries_not_the_whole_reply' },
 { name => "a config change closes what's going under the write lock", file => "$rs/src/logd.rs", cargo => $rs,
   from => "            s.actions = next;
            // From here until step 4", to => "            for (_, o) in &going {
                o.sink.close();
            }
            s.actions = next;
            // From here until step 4",
   test => 'a_slow_wind_down_does_not_hold_the_pipeline' },
 { name => "a config change leaves what's going in the pipeline while it closes", file => "$rs/src/logd.rs", cargo => $rs,
   from => "            s.actions = next;
            // From here until step 4", to => "            s.actions = next.clone();
            for (n, o) in &going {
                next.insert(n.clone(), o.clone());
            }
            s.actions = next;
            // From here until step 4",
   test => 'a_slow_wind_down_does_not_hold_the_pipeline' },
 { name => "a MSGID is written as given", file => "$rs/src/format.rs", cargo => $rs,
   from => "if ('!'..='~').contains(&c) { c } else { '_' }", to => "c",
   test => 'a_msgid_cannot_start_another_line_or_field' },
 { name => "a MSGID may hold a space", file => "$rs/src/format.rs", cargo => $rs,
   from => "('!'..='~').contains(&c)", to => "(' '..='~').contains(&c)",
   test => 'a_msgid_cannot_start_another_line_or_field' },
 { name => "a MSGID may be longer than 32 characters", file => "$rs/src/format.rs", cargo => $rs,
   from => "            .take(32)
", to => "",
   test => 'a_msgid_cannot_start_another_line_or_field' },
 { name => "a forged MSGID from /dev/log keeps its break", file => "$rs/src/format.rs", cargo => $rs,
   from => "('!'..='~').contains(&c)", to => "(c == '\\n' || ('!'..='~').contains(&c))",
   test => 'a_forged_msgid_from_dev_log_is_one_line_at_the_collector' },
 { name => "a byte budget has no bound", file => "$rs/src/budget.rs", cargo => $rs,
   from => "if cur != 0 && cur.saturating_add(n) > self.max {", to => "if false {",
   test => 'takes_up_to_the_bound_and_gives_back' },
 { name => "a byte budget refuses an item over the whole bound for ever", file => "$rs/src/budget.rs", cargo => $rs,
   from => "if cur != 0 && cur.saturating_add(n) > self.max {", to => "if cur.saturating_add(n) > self.max {",
   test => 'an_item_over_the_whole_bound_is_taken_alone' },
 { name => "the intake ignores its byte bound", file => "$rs/src/logd.rs", cargo => $rs,
   from => "        if !self.intake_budget.take(w) {", to => "        if false && !self.intake_budget.take(w) {",
   test => 'the_intake_drops_and_counts_past_its_bytes' },
 { name => "the pipeline taking an entry frees no bytes", file => "$rs/src/logd.rs", cargo => $rs,
   from => "                Ok(mut e) => {
                    self.intake_len.fetch_sub(1, SeqCst);
                    self.intake_budget.give(weight(&e));", to => "                Ok(mut e) => {
                    self.intake_len.fetch_sub(1, SeqCst);",
   test => 'the_intake_drops_and_counts_past_its_bytes' },
 { name => "a failed reservation isn't counted", file => "$rs/src/seq.rs", cargo => $rs,
   from => "let c = self.failed.fetch_add(1, SeqCst) + 1;", to => "let c = 1;",
   test => 'a_reservation_that_fails_is_counted_and_retried' },
 { name => "a failed reservation is tried again for every number", file => "$rs/src/seq.rs", cargo => $rs,
   from => "*self.failed_at.lock().unwrap() = Some(Instant::now());", to => "",
   test => 'a_reservation_that_fails_is_counted_and_retried' },
 { name => "a failed reservation is never tried again", file => "$rs/src/seq.rs", cargo => $rs,
   from => "last.is_some_and(|t| t.elapsed() < self.retry)", to => "last.is_some()",
   test => 'a_reservation_that_fails_is_counted_and_retried' },
 { name => "a failed reservation is taken as made", file => "$rs/src/seq.rs", cargo => $rs,
   from => "            Err(e) => {
                let c", to => "            Err(e) => {
                *h = next;
                let c",
   test => 'a_reservation_that_fails_is_counted_and_retried' },
 { name => "a kmsg position is saved before its entry is written", file => "$rs/src/parse.rs", cargo => $rs,
   from => "            if t > written {", to => "            if false {",
   test => 'kmsg_position_is_the_last_record_written' },
 { name => "a kmsg position settles on the oldest, not the newest", file => "$rs/src/parse.rs", cargo => $rs,
   from => "            at = Some(seq);", to => "            at = at.or(Some(seq));",
   test => 'kmsg_position_is_the_last_record_written' },
 { name => "a kmsg position is given twice", file => "$rs/src/parse.rs", cargo => $rs,
   from => "            self.0.pop_front();
        }
        at", to => "            self.0.pop_front();
            self.0.push_back((t, seq));
            break;
        }
        at",
   test => 'kmsg_position_is_the_last_record_written' },
 { name => "a follow drops a live entry below its look back's highest id", file => "$rs/src/logd.rs", cargo => $rs,
   from => "        self.ids.insert(id);", to => "        self.ids.extend(0..=id);",
   test => 'a_follow_sends_a_live_entry_numbered_below_its_look_back' },
 { name => "a follow sends an entry twice", file => "$rs/src/logd.rs", cargo => $rs,
   from => "id > self.after && !self.ids.remove(&id)", to => "id > self.after",
   test => 'a_follow_sends_a_live_entry_numbered_below_its_look_back' },
 { name => "a follow sends what it asked to follow from", file => "$rs/src/logd.rs", cargo => $rs,
   from => "id > self.after && !self.ids.remove(&id)", to => "!self.ids.remove(&id)",
   test => 'a_follow_sends_a_live_entry_numbered_below_its_look_back' },
 { name => "logd's release build doesn't trap overflow", file => "rust/Cargo.toml", cargo => $rs,
   from => "[profile.release.package.flintwall-logd]
overflow-checks = true", to => "[profile.release.package.flintwall-logd]
overflow-checks = false",
   test => 'the_workspace_turns_overflow_checks_on_for_logd_only' },
 { name => "the packet walker skips no authentication header", file => "rust/connlog/src/nl.rs", cargo => $rs,
   from => "            51 => {", to => "            51 if false => {",
   test => 'both_parsers_read_ipv6_with_an_authentication_header_alike' },
 { name => "the packet walker stops after 8 headers", file => "rust/connlog/src/nl.rs", cargo => $rs,
   from => "const MAX_EXT: usize = 32;", to => "const MAX_EXT: usize = 8;",
   test => 'both_parsers_read_ipv6_with_an_authentication_header_alike' },
 { name => "the authentication header's length is in 8-byte units", file => "rust/connlog/src/nl.rs", cargo => $rs,
   from => "let n = (rest[1] as usize + 2) * 4;", to => "let n = (rest[1] as usize + 1) * 8;",
   test => 'both_parsers_read_ipv6_with_an_authentication_header_alike' },
]
