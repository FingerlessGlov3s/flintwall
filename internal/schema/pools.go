package schema

// PoolName names a space of permanent numbers.
type PoolName string

// Pool describes a space of numbers handed out by the identity allocator (R-12).
// Mark pools are bit fields packed into one 32-bit mark, so overflowing a pool
// would corrupt its neighbour: the range comes from the layout in
// settings/firewall.md, and allocation stops at Max rather than wrapping.
type Pool struct {
	Min, Max uint32
	// Shift moves a number into its place in the mark word.
	Shift uint
}

// Encode returns the number as it appears in the mark word.
func (p Pool) Encode(n uint32) uint32 { return n << p.Shift }

// The identity pools.
const (
	PoolPacketMark  PoolName = "packet-mark"
	PoolRoutingMark PoolName = "routing-mark"
	PoolTinMark     PoolName = "tin-mark"
	PoolConnMark    PoolName = "connection-mark"
	PoolZone        PoolName = "zone"
	PoolReturn      PoolName = "return-path"
	PoolTable       PoolName = "routing-table"
	PoolCTZone      PoolName = "conntrack-zone"
	PoolWGPort      PoolName = "wireguard-port"
	PoolUID         PoolName = "uid"
	PoolSubnetID    PoolName = "ipv6-subnet-id"
	PoolNexthop     PoolName = "nexthop"
	// PoolDHCPSubnet numbers Kea's subnets, which its leases name, so a lease keeps its subnet across
	// restarts and edits. IPv4 networks and IPv6 servers draw from it alike.
	PoolDHCPSubnet PoolName = "dhcp-subnet"
	// PoolHTBClass numbers /queue/htb rows: a class's minor in its classid, and its leaf qdisc's
	// major is 0x1000 plus it, so a class keeps its handle across edits, and a mangle set-priority
	// naming it stays right.
	PoolHTBClass PoolName = "htb-class"
	// PoolCTVeth numbers containers' host-end veths, ct<n>, kept for the container's life, so a rule
	// or a capture naming one stays right across restarts (M13).
	PoolCTVeth PoolName = "container-veth"
	// PoolCTUserns numbers containers' user namespace ranges: n's range starts at
	// CTUsernsBase + n × CTUsernsSize, above every host and addon uid, kept for the container's
	// life, so files it owns stay its own (A-401).
	PoolCTUserns PoolName = "container-userns"
	// PoolCompanionLabel numbers port forwards with a companion: the row's translation sets its
	// number in the connection's label, and its companion accepts only that label (A-820). A number
	// is never reused, as old connections may still carry it.
	PoolCompanionLabel PoolName = "companion-label"
)

// A container's user namespace range (A-401): 65,536 ids, the n-th from 1,000,000 + n × 65,536.
const (
	CTUsernsBase = 1_000_000
	CTUsernsSize = 65536
)

// Pools is the allocation layout. Zero is left out of every mark pool because an
// unmarked packet has mark 0. Zone numbers share one pool and appear twice in the
// connection mark, as from-zone (bits 12-17) and to-zone (bits 18-23), so the
// compiler does that shift itself. Tables start at 1000, which keeps them clear of
// main, local and default (253 to 255) and of anything a shell user typed by hand.
var Pools = map[PoolName]Pool{
	PoolPacketMark:  {Min: 1, Max: 1<<12 - 1, Shift: 0},
	PoolRoutingMark: {Min: 1, Max: 1<<8 - 1, Shift: 12},
	PoolTinMark:     {Min: 1, Max: 1<<4 - 1, Shift: 20},
	PoolConnMark:    {Min: 1, Max: 1<<12 - 1, Shift: 0},
	PoolZone:        {Min: 1, Max: 1<<6 - 2}, // 63 is self
	PoolReturn:      {Min: 1, Max: 1<<5 - 1, Shift: 24},
	PoolTable:       {Min: 1000, Max: 1<<32 - 2},
	PoolCTZone:      {Min: 1, Max: 1<<16 - 1},
	// A WireGuard tunnel with listen-port=auto keeps its number for life. A rollback that
	// brings a tunnel back gets the same port, which is what its peers were told.
	PoolWGPort: {Min: 51820, Max: 65535},
	// A user keeps its account number for the life of its row, so files it owned stay its own.
	// 2000 up keeps clear of the system's accounts, and of 65534, nobody.
	PoolUID: {Min: 2000, Max: 59999},
	// A network taking a piece of an IPv6 pool with subnet-id auto keeps its number, so a new
	// delegation puts it in the same place (A-105). 0 is left for the WAN side, as is common.
	PoolSubnetID: {Min: 1, Max: 0xffff},
	// A nexthop object keeps its kernel id for the life of its row, as routes name it by that.
	// 1000 up keeps clear of anything typed by hand, as tables do.
	PoolNexthop: {Min: 1000, Max: 1<<32 - 1},
	// Kea takes 1 to 2^32-2. An IPv6 server takes eight in a row from its number, one for each /64.
	PoolDHCPSubnet: {Min: 1, Max: 1<<28 - 1},
	// 1 is left out, and 0xfff keeps leaf qdisc majors below 0x2000.
	PoolHTBClass: {Min: 2, Max: 0xfff},
	// ct1 to ct99999 fit a 15-character interface name with room to spare.
	PoolCTVeth: {Min: 1, Max: 99999},
	// The last range ends below 2^32-1, which is (uid_t)-1 and never an id.
	PoolCTUserns: {Min: 1, Max: (1<<32-1-CTUsernsBase)/CTUsernsSize - 1},
	// 1 to 128 are one bit each of the 128-bit label, and past that a number of two bits or more
	// (CompanionLabel in compile/nft), so the pool isn't bound by the label's width.
	PoolCompanionLabel: {Min: 1, Max: 1<<24 - 1},
}
