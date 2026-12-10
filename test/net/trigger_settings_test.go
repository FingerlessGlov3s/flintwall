package nettest

import "flintwall.org/flintwall/internal/schema/system"

// Triggers have no kernel value to read back: what they do is the managed layer's and the
// evaluator's, unit-tested in internal/recon/trigger and internal/trigger, and proved on a box by
// T-TRIG (m9-test-request.md), which reads the held object from the kernel.
func init() {
	why := "a trigger's settings are the evaluator's, unit-tested in internal/trigger and internal/recon/trigger; T-TRIG reads the held object and the webhook received on a box"
	for _, o := range system.TriggerObjects {
		for _, f := range o.Fields {
			systemNotRead[o.Path+" "+f.Name] = why
		}
		// The fields every collection has.
		systemNotRead[o.Path+" disabled"] = why
		systemNotRead[o.Path+" comment"] = why
	}
}
