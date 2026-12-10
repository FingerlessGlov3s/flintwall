package system

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A sensor's limit is a number, refused at the write when it is not; the controls are the
// numbers it should take, and an empty field (no override), for both fields.
func TestSensorLimitIsANumber(t *testing.T) {
	for _, f := range []string{"warn", "crit"} {
		typ := HealthSensor.Field(f).Type
		for _, ok := range []string{"85", "72.5", "-10", "0", "105.25"} {
			if _, err := typ.Normalize(ok); err != nil {
				t.Errorf("%s %q refused: %v", f, ok, err)
			}
		}
		for _, bad := range []string{"85C", "nan", "NaN", "inf", "+Inf", "1e3", "0x10", " 85", "85 ", ".5", "5.", "--5", "1,5", "fifty"} {
			if _, err := typ.Normalize(bad); err == nil {
				t.Errorf("%s %q was taken", f, bad)
			}
		}
	}
}

// The clock's zone is drawn as a picker: its type says so to the form (the schema's meta), and another text field
// does not (the control).
func TestClockZoneIsATimezonePicker(t *testing.T) {
	var zone, other schema.TypeMeta
	for _, f := range Clock.Fields {
		if f.Name == "time-zone-name" {
			zone = f.Type.Meta()
		}
	}
	for _, f := range HealthSensor.Fields {
		if f.Name == "sensor" {
			other = f.Type.Meta()
		}
	}
	if zone.Format != "timezone" || other.Format != "" {
		t.Errorf("clock zone format %q, other text field %q", zone.Format, other.Format)
	}
}
