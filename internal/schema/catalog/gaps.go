package catalog

// KnownGaps are the MVP catalogue rows with nothing built behind them, each with a reason and a todo
// the owner can see (R13-B2, R13-B3). The rule is "implemented or listed as omitted"; this is the
// third state, "not built, said out loud". Every entry fails the check once it excuses nothing, so the
// list shrinks as objects are built and can't hold a stale one. Keys are "/path" for an object that
// isn't in the schema and "/path name" for one row of an object that is. The decision for each is
// parked as UNBUILT-OBJECTS-1.
var KnownGaps = func() map[string]Gap {
	out := map[string]Gap{}
	// Nothing is listed now: the update objects' rows that later steps built are all built (frees was
	// the last, UPD-REST-5). A gap is added here as {Reason, Todo} when an MVP row has nothing behind it.
	return out
}()
