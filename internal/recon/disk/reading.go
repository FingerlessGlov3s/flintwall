// Package disk is disk health: SMART readings from smartctl --json, scheduled self-tests, the pools'
// health from zpool status -j, and the kernel's ZFS events as they come, each sign of trouble an
// alarm (A-233).
package disk

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Attribute is one ATA SMART attribute.
type Attribute struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	Value     int    `json:"value"`
	Worst     int    `json:"worst"`
	Threshold int    `json:"threshold"`
	Raw       int64  `json:"raw"`
	Failed    string `json:"failed,omitempty"`
}

// Reading is one smartctl -j -a of one disk, as Flintwall uses it.
type Reading struct {
	Device, Type, Model, Serial, Firmware string
	Size                                  int64
	Rotation                              int // 0 for an SSD, -1 unknown (NVMe has none)
	SMART                                 bool
	Health                                string // passed, failed, unknown
	Temperature                           int
	DriveWarn                             int // the drive's own warning threshold, 0 if none
	LifeMin, LifeMax                      int // SCT lifetime, 0 if none
	Wear                                  int // percent of life used, -1 unknown
	PowerOnHours, PowerCycles             int64
	UnsafeShutdowns                       int64
	Written                               int64 // bytes, -1 unknown
	CriticalWarning                       int   // NVMe, -1 for none
	Spare, SpareThreshold                 int   // NVMe, -1 for none
	Reallocated, Pending, Uncorrectable   int64
	MediaErrors, CRC                      int64
	ErrorLog                              int64
	SelfTest                              string // the last result
	SelfTestFailed                        bool
	TestInProgress                        string
	TestLong                              bool // a test is on that is longer than a short one could be
	Attributes                            []Attribute
	Asleep                                bool // -n standby skipped it
	ExitStatus                            int
	// Namespaces are the whole disks an NVMe controller carries, such as /dev/nvme0n1 for Device /dev/nvme0:
	// smartctl names the controller and the pool names the namespace, so a pool member is tied to its drive
	// through them. Empty for any other drive.
	Namespaces []string `json:",omitempty"`
}

// Devices are every device name the drive answers to: the one smartctl read it on, and an NVMe controller's
// namespaces.
func (r Reading) Devices() []string {
	if r.Device == "" {
		return r.Namespaces
	}
	return append([]string{r.Device}, r.Namespaces...)
}

// CriticalBits names NVMe's Critical Warning bits, from the NVMe base specification.
var CriticalBits = []string{"spare below threshold", "temperature", "reliability degraded", "read-only", "volatile memory backup failed", "persistent memory read-only"}

// CriticalNames names the bits set.
func CriticalNames(v int) []string {
	var out []string
	for i, n := range CriticalBits {
		if v&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	if v>>len(CriticalBits) != 0 {
		out = append(out, fmt.Sprintf("bits 0x%x", v>>len(CriticalBits)<<len(CriticalBits)))
	}
	return out
}

type raw struct {
	Smartctl struct {
		ExitStatus int `json:"exit_status"`
		Messages   []struct {
			String string `json:"string"`
		} `json:"messages"`
	} `json:"smartctl"`
	Device struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Protocol string `json:"protocol"`
	} `json:"device"`
	Model    string `json:"model_name"`
	Serial   string `json:"serial_number"`
	Firmware string `json:"firmware_version"`
	Capacity struct {
		Bytes int64 `json:"bytes"`
	} `json:"user_capacity"`
	NVMeCapacity int64 `json:"nvme_total_capacity"`
	Rotation     *int  `json:"rotation_rate"`
	Support      struct {
		Available bool  `json:"available"`
		Enabled   *bool `json:"enabled"`
	} `json:"smart_support"`
	Status *struct {
		Passed bool `json:"passed"`
	} `json:"smart_status"`
	Temperature struct {
		Current       int `json:"current"`
		DriveTrip     int `json:"drive_trip"`
		OpLimitMax    int `json:"op_limit_max"`
		CriticalLimit int `json:"critical_limit_max"`
		LifetimeMin   int `json:"lifetime_min"`
		LifetimeMax   int `json:"lifetime_max"`
	} `json:"temperature"`
	PowerOn struct {
		Hours int64 `json:"hours"`
	} `json:"power_on_time"`
	PowerCycles int64 `json:"power_cycle_count"`
	NVMe        *struct {
		CriticalWarning int   `json:"critical_warning"`
		Temperature     int   `json:"temperature"`
		Spare           int   `json:"available_spare"`
		SpareThreshold  int   `json:"available_spare_threshold"`
		PercentUsed     int   `json:"percentage_used"`
		UnitsWritten    int64 `json:"data_units_written"`
		PowerCycles     int64 `json:"power_cycles"`
		PowerOnHours    int64 `json:"power_on_hours"`
		Unsafe          int64 `json:"unsafe_shutdowns"`
		MediaErrors     int64 `json:"media_errors"`
		ErrLog          int64 `json:"num_err_log_entries"`
	} `json:"nvme_smart_health_information_log"`
	NVMeTestLog *struct {
		Current struct {
			Value  int    `json:"value"`
			String string `json:"string"`
		} `json:"current_self_test_operation"`
		Table []struct {
			Result struct {
				Value  int    `json:"value"`
				String string `json:"string"`
			} `json:"self_test_result"`
		} `json:"table"`
	} `json:"nvme_self_test_log"`
	ATA *struct {
		Table []struct {
			ID     int    `json:"id"`
			Name   string `json:"name"`
			Value  int    `json:"value"`
			Worst  int    `json:"worst"`
			Thresh int    `json:"thresh"`
			Failed string `json:"when_failed"`
			Raw    struct {
				Value int64 `json:"value"`
			} `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
	ATAData *struct {
		SelfTest struct {
			Status struct {
				Value     int    `json:"value"`
				String    string `json:"string"`
				Remaining *int   `json:"remaining_percent"`
			} `json:"status"`
			Polling struct {
				Short    int `json:"short"`
				Extended int `json:"extended"`
			} `json:"polling_minutes"`
		} `json:"self_test"`
	} `json:"ata_smart_data"`
	ATAErrors *struct {
		Summary struct {
			Count int64 `json:"count"`
		} `json:"summary"`
	} `json:"ata_smart_error_log"`
	ATAXErrors *struct {
		Extended struct {
			Count int64 `json:"count"`
		} `json:"extended"`
	} `json:"ata_smart_ext_comprehensive_error_log"`
	ATATests *struct {
		Standard struct {
			Table []struct {
				Status struct {
					Value  int    `json:"value"`
					String string `json:"string"`
					Passed *bool  `json:"passed"`
				} `json:"status"`
			} `json:"table"`
		} `json:"standard"`
	} `json:"ata_smart_self_test_log"`
	SCT *struct {
		Temperature struct {
			LifetimeMin int `json:"lifetime_min"`
			LifetimeMax int `json:"lifetime_max"`
		} `json:"temperature"`
	} `json:"ata_sct_status"`
}

// Parse reads smartctl -j -a. smartctl's exit status is a bit mask that says what it found, so it
// isn't an error here: bit 1, the device couldn't be opened, and bit 2 with nothing read, are.
func Parse(data []byte) (Reading, error) {
	var r raw
	if err := json.Unmarshal(data, &r); err != nil {
		return Reading{}, err
	}
	out := Reading{Device: r.Device.Name, Type: r.Device.Type, Model: r.Model, Serial: strings.TrimSpace(r.Serial), Firmware: r.Firmware,
		Size: r.Capacity.Bytes, Rotation: -1, Health: "unknown", Wear: -1, Written: -1, CriticalWarning: -1, Spare: -1, SpareThreshold: -1,
		ExitStatus: r.Smartctl.ExitStatus}
	for _, m := range r.Smartctl.Messages {
		if strings.Contains(m.String, "STANDBY") || strings.Contains(m.String, "SLEEP") {
			out.Asleep = true
		}
	}
	if out.Asleep {
		return out, nil
	}
	if r.Smartctl.ExitStatus&2 != 0 && out.Model == "" {
		msg := "smartctl couldn't read the device"
		if len(r.Smartctl.Messages) > 0 {
			msg = r.Smartctl.Messages[0].String
		}
		return out, fmt.Errorf("%s: %s", out.Device, msg)
	}
	if out.Size == 0 {
		out.Size = r.NVMeCapacity
	}
	if r.Rotation != nil {
		out.Rotation = *r.Rotation
	}
	out.SMART = r.Support.Available && (r.Support.Enabled == nil || *r.Support.Enabled) || r.NVMe != nil
	if r.Status != nil {
		out.Health = map[bool]string{true: "passed", false: "failed"}[r.Status.Passed]
	}
	out.Temperature = r.Temperature.Current
	out.DriveWarn = r.Temperature.OpLimitMax
	if out.DriveWarn == 0 {
		out.DriveWarn = r.Temperature.DriveTrip
	}
	out.LifeMin, out.LifeMax = r.Temperature.LifetimeMin, r.Temperature.LifetimeMax
	if r.SCT != nil && r.SCT.Temperature.LifetimeMax != 0 {
		out.LifeMin, out.LifeMax = r.SCT.Temperature.LifetimeMin, r.SCT.Temperature.LifetimeMax
	}
	out.PowerOnHours, out.PowerCycles = r.PowerOn.Hours, r.PowerCycles
	if n := r.NVMe; n != nil {
		out.CriticalWarning, out.Spare, out.SpareThreshold, out.Wear = n.CriticalWarning, n.Spare, n.SpareThreshold, n.PercentUsed
		out.Written = n.UnitsWritten * 512000 // NVMe counts units of 1000 512-byte blocks
		out.UnsafeShutdowns, out.MediaErrors, out.ErrorLog = n.Unsafe, n.MediaErrors, n.ErrLog
		if out.PowerOnHours == 0 {
			out.PowerOnHours = n.PowerOnHours
		}
		if out.PowerCycles == 0 {
			out.PowerCycles = n.PowerCycles
		}
		if out.Temperature == 0 {
			out.Temperature = n.Temperature
		}
	}
	if t := r.NVMeTestLog; t != nil {
		if t.Current.Value != 0 {
			out.TestInProgress = t.Current.String
		}
		if len(t.Table) > 0 {
			out.SelfTest = t.Table[0].Result.String
			v := t.Table[0].Result.Value
			out.SelfTestFailed = v >= 4 && v <= 7
		}
	}
	if a := r.ATA; a != nil {
		for _, at := range a.Table {
			out.Attributes = append(out.Attributes, Attribute{ID: at.ID, Name: at.Name, Value: at.Value, Worst: at.Worst, Threshold: at.Thresh, Raw: at.Raw.Value, Failed: at.Failed})
			switch at.ID {
			case 5:
				out.Reallocated = at.Raw.Value
			case 197:
				out.Pending = at.Raw.Value
			case 198:
				out.Uncorrectable = at.Raw.Value
			case 199:
				out.CRC = at.Raw.Value
			case 241:
				out.Written = at.Raw.Value * 512 // Total_LBAs_Written, in 512-byte sectors on most drives
			case 177, 231, 233, 202:
				// Wear_Leveling_Count, SSD_Life_Left, Media_Wearout_Indicator, Percent_Lifetime_Remain:
				// the normalised value counts down from 100.
				if at.Value > 0 && at.Value <= 100 && out.Wear < 0 {
					out.Wear = 100 - at.Value
				}
			}
		}
		sort.Slice(out.Attributes, func(i, j int) bool { return out.Attributes[i].ID < out.Attributes[j].ID })
	}
	if e := r.ATAXErrors; e != nil {
		out.ErrorLog = e.Extended.Count
	} else if e := r.ATAErrors; e != nil {
		out.ErrorLog = e.Summary.Count
	}
	if d := r.ATAData; d != nil && d.SelfTest.Status.Remaining != nil {
		out.TestInProgress = fmt.Sprintf("%s, %d%% left", d.SelfTest.Status.String, *d.SelfTest.Status.Remaining)
		// The status says how the test stands, not which test it is. What is left is more than a
		// whole short test takes only for a long one.
		p := d.SelfTest.Polling
		out.TestLong = p.Extended > 0 && p.Short > 0 && *d.SelfTest.Status.Remaining*p.Extended > p.Short*100
	}
	if t := r.ATATests; t != nil && len(t.Standard.Table) > 0 {
		s := t.Standard.Table[0].Status
		out.SelfTest = s.String
		out.SelfTestFailed = s.Passed != nil && !*s.Passed
	}
	return out, nil
}

// TempWarn is the threshold in use: the setting, or with auto the drive's own, else 60 for a disk
// that spins and 70 for one that doesn't.
func (r Reading) TempWarn(setting int) int {
	if setting > 0 {
		return setting
	}
	if r.DriveWarn > 0 {
		return r.DriveWarn
	}
	if r.Rotation > 0 {
		return 60
	}
	return 70
}
