package all

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A config integer that is a quantity declares its unit (Int(...).In("s")), so a form shows and converts it. The
// names that mark a quantity are the ones the status fields are found by.
var quantityName = regexp.MustCompile(`(^|-)(timeout|interval|time|delay|lifetime|age|size|bytes|rate|burst|mtu|mss|window|ttl|hold|wait|expire|expiry|retention|period|duration|latency|bandwidth|thresh|snaplen)(-|$)`)

// unitless are the integers named like a quantity that take no unit, each with why. A unit is one of
// schema.StatusUnits: what is a quantity of something no unit names (a rate in queries a second, a power of two
// of seconds, days) is listed here until the list has the unit.
var unitless = map[string]string{
	"/firewall/policy source-connection-rate-ipv4-prefix": "a prefix length",
	"/firewall/policy source-connection-rate-ipv6-prefix": "a prefix length",
	"/interface/gre ttl":                        "a hop count",
	"/interface/ipip ttl":                       "a hop count",
	"/interface/sit ttl":                        "a hop count",
	"/interface/vxlan ttl":                      "a hop count",
	"/ip/settings default-ttl":                  "a hop count",
	"/ip/settings icmp-rate-mask":               "a bit mask of ICMP types",
	"/routing/bgp/peer ttl":                     "a hop count",
	"/routing/bgp/template ttl":                 "a hop count",
	"/routing/check ttl":                        "a hop count",
	"/system/ha/vrrp unicast-max-ttl":           "a hop count",
	"/system/ha/vrrp unicast-min-ttl":           "a hop count",
	"/system/ha/vrrp unicast-ttl":               "a hop count",
	"/system/lldp tx-hold":                      "a multiplier of tx-interval, not a time",
	"/system/lldp/settings tx-hold":             "a multiplier of tx-interval, not a time",
	"/system/ntp/server nts-ratelimit-interval": "a power of two of seconds (log2), not seconds",
	"/system/ntp/server ratelimit-interval":     "a power of two of seconds (log2), not seconds",
}

// configOnlyUnits are units a config integer may name that a status gauge does not: what the value counts in, where a
// form has to convert it to show it.
var configOnlyUnits = map[string]string{
	"hundredths of a percent": "the DHCP server's timers are a share of a lifetime in hundredths of a percent, as the server takes a fraction",
}

func configUnitProblems(objs []*schema.Object, skip map[string]string) []string {
	var out []string
	for _, o := range objs {
		for i := range o.Fields {
			f := &o.Fields[i]
			it, ok := f.Type.(schema.IntType)
			if !ok {
				if or, isOr := f.Type.(schema.OrType); isOr {
					it, ok = or.Elem.(schema.IntType)
				}
			}
			if !ok {
				continue
			}
			key := o.Path + " " + f.Name
			_, listed := skip[key]
			named := quantityName.MatchString(f.Name)
			switch {
			case named && it.Unit == "" && !listed:
				out = append(out, key+": named like a quantity and declares no unit")
			case listed && (!named || it.Unit != ""):
				out = append(out, key+": listed as unitless, and it is not named like a quantity or has a unit")
			case it.Unit != "" && !schema.StatusUnitKnown(it.Unit) && configOnlyUnits[it.Unit] == "":
				out = append(out, key+": unit "+it.Unit+" is not in schema.StatusUnits")
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestConfigQuantitiesDeclareTheirUnit(t *testing.T) {
	objs := Objects()
	for _, p := range configUnitProblems(objs, unitless) {
		t.Error(p)
	}
	// The check looks at something: a good share of the integers carry a unit.
	n := 0
	for _, o := range objs {
		for _, f := range o.Fields {
			if it, ok := f.Type.(schema.IntType); ok && it.Unit != "" {
				n++
			}
		}
	}
	if n < 100 {
		t.Errorf("only %d config integers carry a unit: the check is not looking where the units are", n)
	}
}

// The control: a quantity with no unit is found, one with a unit is not, and a stale listing is.
func TestConfigUnitCheckCanFail(t *testing.T) {
	objs := []*schema.Object{{Path: "/x", Fields: []schema.Field{
		{Name: "idle-timeout", Type: schema.Int(1, 9)},
		{Name: "hello-interval", Type: schema.Int(1, 9).In("s")},
		{Name: "retries", Type: schema.Int(1, 9)},
		{Name: "mtu", Type: schema.Or(schema.Int(576, 9000), "auto")},
		{Name: "quiet-time", Type: schema.Int(1, 9)},
	}}}
	got := strings.Join(configUnitProblems(objs, map[string]string{"/x retries": "stale", "/x quiet-time": "days: no unit names it"}), "\n")
	for _, want := range []string{"/x idle-timeout: named like a quantity", "/x mtu: named like a quantity", "/x retries: listed"} {
		if !strings.Contains(got, want) {
			t.Errorf("not reported: %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "hello-interval") || strings.Contains(got, "quiet-time") {
		t.Errorf("reported what is fine:\n%s", got)
	}
}
