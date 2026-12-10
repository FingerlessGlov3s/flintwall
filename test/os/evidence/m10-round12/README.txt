Round 12, test 15: why the box stopped answering SSH during the release refusals.

1-serial-around-first-refusal.txt   serial lines around the first "Connection refused" (T-UPD-3 payload, test log 17:50:29)
2-serial-events-1749-1759.txt       serial lines 17:49-17:59 with the boot, sshd, power-down and install events
3-test15-fails-in-order.txt         test 15's PASS/FAIL/GAP/note lines from the first FAIL onward, with the note times
4-capture-head60.txt                capture-trial.log, first 60 lines
4-capture-keylines.txt              capture-trial.log lines with ALARM, ERROR, refused, reset or panic
5-box-state.txt                     qm status 902 at the time of the extract

Timeline (serial clock):
17:49:13-25  install 1.0.0 (answer file), power down 17:49:25
17:49:41-52  boot 1.0.0, sshd ok 17:49:52, power down 17:49:56
17:50:13-22  second install 1.0.0 (no serial), power down 17:50:22
17:50:34-50  boot 1.0.0, sshd ok 17:50:49, flintwalld, sealing, consoles 17:50:50
17:50:53    "reboot: Power down"
17:51:08    next install started (first config)
