package dns

import (
	"net/url"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// BlocklistPath is /ip/dns/blocklist (A-310).
const BlocklistPath = "/ip/dns/blocklist"

// BlocklistName names a feed, and its RPZ zone: one DNS label.
var BlocklistName = withSample(schema.Matching(40, `^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`, "must be lower-case letters, digits and hyphens, as one DNS label"), "ads")

// FeedURL is a feed's address: https, or http with allow-http.
var FeedURL = withSample(schema.Canonical(1024, func(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return "", errMsg("must be an https:// or http:// URL, such as https://feeds.example.net/hosts.txt")
	}
	return u.String(), nil
}), "https://feeds.example.net/hosts.txt")

type errMsg string

func (e errMsg) Error() string { return string(e) }

// Blocklist is /ip/dns/blocklist: feeds of names unbound answers for itself, as an RPZ zone each.
var Blocklist = schema.Object{
	Path: BlocklistPath, Title: "DNS blocklists", Kind: schema.Collection, Key: "name",
	Help: "Feeds of names to block, in hosts, domain-list or RPZ format, fetched like alias feeds: the last good list is kept, a failure raises an alarm, and a list that shrinks too far is refused. /ip/dns blocklist-allow names exceptions.",

	Fields: []schema.Field{
		req("name", BlocklistName, live, general, "The feed's name, and its RPZ zone's, which unbound's log names on each hit with log=yes."),
		req("url", FeedURL, live, "Feed", "Where the feed is fetched from. HTTPS, unless allow-http is set."),
		f("format", schema.Enum("hosts", "domains", "rpz"), "hosts", live, "Feed", "hosts: address and names per line, as a hosts file. domains: one name per line, || and ^ allowed around it. rpz: an RPZ zone, of which the QNAME triggers are taken."),
		f("action", schema.Enum("nxdomain", "nodata", "null", "as-feed"), "nxdomain", live, general, "The answer for a blocked name: NXDOMAIN, no data, 0.0.0.0 and ::, or, for an RPZ feed, what each of its records says."),
		f("include-subdomains", schema.Bool, true, live, general, "Block what's under each name too, as the feeds mean."),
		f("refresh-interval", schema.Duration(5*time.Minute, 30*24*time.Hour), "1d", live, "Feed", "How often it's fetched. A failure retries after a minute."),
		f("max-entries", schema.Int(1, 5000000), 1000000, live, "Feed", "A larger list is refused, and the last good one stays."),
		f("max-shrink", schema.Int(0, 100).In("percent"), 50, live, "Feed", "Percent. A list with this many fewer names than the last good one is refused, as it's probably damaged."),
		f("allow-http", schema.Bool, false, live, "Feed", "Allow a feed over plain HTTP."),
		{Name: "url-auth", Type: schema.SecretType{}, Impact: live, Group: "Feed", Help: "Write-only. Sent as the feed's Authorization header, as written, such as Bearer and a token. Not sent on to another host a redirect names."},
		f("log", schema.Bool, false, live, general, "rpz-log: each hit is logged, naming this feed, the client and the name."),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("ok=ok,waiting=warning,failed=error").Detailed(), "ok, waiting for its first fetch, or failed with the last good list in use."),
		st("entries", schema.Gauge("count"), "Names in the list now."),
		st("loaded-serial", anyStr, "The zone's serial unbound has loaded, from list_auth_zones, against the one written."),
		st("last-fetch", schema.Time, "When it was last fetched."),
		st("last-success", schema.Time, "When a fetch last gave a list that was taken."),
		st("next-fetch", anyStr, "When it's fetched next."),
		st("last-error", schema.FromNetwork(anyStr), "Why the last fetch wasn't taken."),
		st("skipped-lines", schema.Counter("count"), "Lines of the last list taken that held no name or no valid record, or were too long."),
		st("zone-dropped-lines", schema.Counter("count"), "Lines of the list left out of the zone file unbound reads, because a name or record failed the check made again as the file was written."),
	},
	Actions: []schema.Action{
		{Name: "fetch-now", Run: schema.RunJob, Cancel: true, Scope: schema.ScopeRow, Help: "Fetch the feed now, rather than at next-fetch."},
	},
}

// E-DNS-19: a feed over http with allow-http off. E-DNS-20: action=as-feed on a feed that isn't RPZ.
// E-DNS-21: two feeds with one URL.
func validateBlocklist(c *schema.RowCheck) {
	if strings.HasPrefix(c.Get("url").Str(), "http://") && !c.Get("allow-http").Bool() {
		c.Error("E-DNS-19", "url", "http", "a feed over plain HTTP needs allow-http, as anyone on the way can change it")
	}
	if c.Get("action").Str() == "as-feed" && c.Get("format").Str() != "rpz" {
		c.Error("E-DNS-20", "action", "not-rpz", "as-feed takes each record's own action, which only an RPZ feed has")
	}
	for _, r := range c.Config.Rows(BlocklistPath) {
		if r.ID != c.Row.ID && r.Get("url").Str() == c.Get("url").Str() && !r.Get("disabled").Bool() && !c.Get("disabled").Bool() {
			c.Error("E-DNS-21", "url", "twice", "feed "+r.Get("name").Str()+" fetches the same URL")
		}
	}
}
