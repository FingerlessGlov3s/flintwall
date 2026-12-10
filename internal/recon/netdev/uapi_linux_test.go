//go:build linux

package netdev

import (
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// The attribute numbers are written out so planning runs on any OS. This checks them against
// the kernel's headers, as x/sys carries them, so a wrong number fails here rather than
// writing the wrong attribute.
func TestAttributeNumbers(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"VLAN ID", iflaVlanID, unix.IFLA_VLAN_ID}, {"VLAN FLAGS", iflaVlanFlags, unix.IFLA_VLAN_FLAGS}, {"VLAN PROTOCOL", iflaVlanProtocol, unix.IFLA_VLAN_PROTOCOL},
		{"BR FORWARD_DELAY", iflaBrForwardDelay, unix.IFLA_BR_FORWARD_DELAY}, {"BR HELLO", iflaBrHelloTime, unix.IFLA_BR_HELLO_TIME}, {"BR MAX_AGE", iflaBrMaxAge, unix.IFLA_BR_MAX_AGE},
		{"BR AGEING", iflaBrAgeingTime, unix.IFLA_BR_AGEING_TIME}, {"BR STP", iflaBrStpState, unix.IFLA_BR_STP_STATE}, {"BR PRIO", iflaBrPriority, unix.IFLA_BR_PRIORITY},
		{"BR FILTERING", iflaBrVlanFiltering, unix.IFLA_BR_VLAN_FILTERING}, {"BR ROOT", iflaBrRootID, unix.IFLA_BR_ROOT_ID}, {"BR ID", iflaBrBridgeID, unix.IFLA_BR_BRIDGE_ID},
		{"BR ROOT_PORT", iflaBrRootPort, unix.IFLA_BR_ROOT_PORT}, {"BR ROOT_COST", iflaBrRootPathCost, unix.IFLA_BR_ROOT_PATH_COST}, {"BR TC", iflaBrTopologyChange, unix.IFLA_BR_TOPOLOGY_CHANGE},
		{"BR SNOOPING", iflaBrMcastSnooping, unix.IFLA_BR_MCAST_SNOOPING}, {"BR PVID", iflaBrVlanDefaultPvid, unix.IFLA_BR_VLAN_DEFAULT_PVID},
		{"BRPORT STATE", iflaBrportState, unix.IFLA_BRPORT_STATE}, {"BRPORT PRIO", iflaBrportPriority, unix.IFLA_BRPORT_PRIORITY}, {"BRPORT COST", iflaBrportCost, unix.IFLA_BRPORT_COST},
		{"BRPORT MODE", iflaBrportMode, unix.IFLA_BRPORT_MODE}, {"BRPORT GUARD", iflaBrportGuard, unix.IFLA_BRPORT_GUARD}, {"BRPORT LEARN", iflaBrportLearning, unix.IFLA_BRPORT_LEARNING},
		{"BRPORT FLOOD", iflaBrportUnicast, unix.IFLA_BRPORT_UNICAST_FLOOD}, {"BRPORT ID", iflaBrportPortID, unix.IFLA_BRPORT_ID}, {"BRPORT MCAST", iflaBrportMcast, unix.IFLA_BRPORT_MCAST_FLOOD},
		{"BRPORT BCAST", iflaBrportBroadcast, unix.IFLA_BRPORT_BCAST_FLOOD},
		{"BOND MODE", iflaBondMode, unix.IFLA_BOND_MODE}, {"BOND ACTIVE", iflaBondActiveSlave, unix.IFLA_BOND_ACTIVE_SLAVE}, {"BOND MII", iflaBondMiimon, unix.IFLA_BOND_MIIMON},
		{"BOND UP", iflaBondUpdelay, unix.IFLA_BOND_UPDELAY}, {"BOND DOWN", iflaBondDowndelay, unix.IFLA_BOND_DOWNDELAY}, {"BOND ARP", iflaBondArpInterval, unix.IFLA_BOND_ARP_INTERVAL},
		{"BOND TARGET", iflaBondArpIPTarget, unix.IFLA_BOND_ARP_IP_TARGET}, {"BOND VALIDATE", iflaBondArpValidate, unix.IFLA_BOND_ARP_VALIDATE}, {"BOND ALL", iflaBondArpAllTargets, unix.IFLA_BOND_ARP_ALL_TARGETS},
		{"BOND PRIMARY", iflaBondPrimary, unix.IFLA_BOND_PRIMARY}, {"BOND RESELECT", iflaBondPrimaryReselect, unix.IFLA_BOND_PRIMARY_RESELECT}, {"BOND FOM", iflaBondFailOverMac, unix.IFLA_BOND_FAIL_OVER_MAC},
		{"BOND HASH", iflaBondXmitHashPolicy, unix.IFLA_BOND_XMIT_HASH_POLICY}, {"BOND NOTIF", iflaBondNumPeerNotif, unix.IFLA_BOND_NUM_PEER_NOTIF}, {"BOND ACTIVE_ALL", iflaBondAllSlavesActive, unix.IFLA_BOND_ALL_SLAVES_ACTIVE},
		{"BOND MIN", iflaBondMinLinks, unix.IFLA_BOND_MIN_LINKS}, {"BOND LP", iflaBondLpInterval, unix.IFLA_BOND_LP_INTERVAL}, {"BOND PPS", iflaBondPacketsPerSlave, unix.IFLA_BOND_PACKETS_PER_SLAVE},
		{"BOND RATE", iflaBondAdLacpRate, unix.IFLA_BOND_AD_LACP_RATE}, {"BOND SELECT", iflaBondAdSelect, unix.IFLA_BOND_AD_SELECT}, {"BOND INFO", iflaBondAdInfo, unix.IFLA_BOND_AD_INFO},
		{"BOND SYSPRIO", iflaBondAdActorSysPrio, unix.IFLA_BOND_AD_ACTOR_SYS_PRIO}, {"BOND SYSTEM", iflaBondAdActorSystem, unix.IFLA_BOND_AD_ACTOR_SYSTEM}, {"BOND TLB", iflaBondTlbDynamicLb, unix.IFLA_BOND_TLB_DYNAMIC_LB},
		{"BOND NOTIF_DELAY", iflaBondPeerNotifDelay, unix.IFLA_BOND_PEER_NOTIF_DELAY}, {"BOND LACP_ACTIVE", iflaBondAdLacpActive, unix.IFLA_BOND_AD_LACP_ACTIVE}, {"BOND MISSED", iflaBondMissedMax, unix.IFLA_BOND_MISSED_MAX},
		{"BOND NS", iflaBondNsIP6Target, unix.IFLA_BOND_NS_IP6_TARGET},
		{"AD AGG", iflaBondAdInfoAggregator, unix.IFLA_BOND_AD_INFO_AGGREGATOR}, {"AD PORTS", iflaBondAdInfoNumPorts, unix.IFLA_BOND_AD_INFO_NUM_PORTS}, {"AD KEY", iflaBondAdInfoActorKey, unix.IFLA_BOND_AD_INFO_ACTOR_KEY},
		{"AD PKEY", iflaBondAdInfoPartnerKey, unix.IFLA_BOND_AD_INFO_PARTNER_KEY}, {"AD PMAC", iflaBondAdInfoPartnerMac, unix.IFLA_BOND_AD_INFO_PARTNER_MAC},
		{"SLAVE STATE", iflaBondSlaveState, unix.IFLA_BOND_SLAVE_STATE}, {"SLAVE MII", iflaBondSlaveMiiStatus, unix.IFLA_BOND_SLAVE_MII_STATUS}, {"SLAVE FAILS", iflaBondSlaveLinkFailures, unix.IFLA_BOND_SLAVE_LINK_FAILURE_COUNT},
		{"SLAVE PERM", iflaBondSlavePermHwaddr, unix.IFLA_BOND_SLAVE_PERM_HWADDR}, {"SLAVE AGG", iflaBondSlaveAdAggregatorID, unix.IFLA_BOND_SLAVE_AD_AGGREGATOR_ID},
		{"SLAVE ACTOR", iflaBondSlaveAdActorState, unix.IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE}, {"SLAVE PARTNER", iflaBondSlaveAdPartnerState, unix.IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE},
		{"GRE LINK", iflaGreLink, nl.IFLA_GRE_LINK}, {"GRE IFLAGS", iflaGreIflags, nl.IFLA_GRE_IFLAGS}, {"GRE OFLAGS", iflaGreOflags, nl.IFLA_GRE_OFLAGS}, {"GRE IKEY", iflaGreIkey, nl.IFLA_GRE_IKEY},
		{"GRE OKEY", iflaGreOkey, nl.IFLA_GRE_OKEY}, {"GRE LOCAL", iflaGreLocal, nl.IFLA_GRE_LOCAL}, {"GRE REMOTE", iflaGreRemote, nl.IFLA_GRE_REMOTE}, {"GRE TTL", iflaGreTTL, nl.IFLA_GRE_TTL},
		{"GRE TOS", iflaGreTos, nl.IFLA_GRE_TOS}, {"GRE PMTU", iflaGrePmtudisc, nl.IFLA_GRE_PMTUDISC}, {"GRE FLOWINFO", iflaGreFlowinfo, nl.IFLA_GRE_FLOWINFO}, {"GRE FLAGS", iflaGreFlags, nl.IFLA_GRE_FLAGS},

		{"IPTUN LINK", iflaIptunLink, nl.IFLA_IPTUN_LINK}, {"IPTUN LOCAL", iflaIptunLocal, nl.IFLA_IPTUN_LOCAL}, {"IPTUN REMOTE", iflaIptunRemote, nl.IFLA_IPTUN_REMOTE}, {"IPTUN TTL", iflaIptunTTL, nl.IFLA_IPTUN_TTL},
		{"IPTUN TOS", iflaIptunTos, nl.IFLA_IPTUN_TOS}, {"IPTUN PROTO", iflaIptunProto, nl.IFLA_IPTUN_PROTO}, {"IPTUN PMTU", iflaIptunPmtudisc, nl.IFLA_IPTUN_PMTUDISC},
		{"VXLAN ID", iflaVxlanID, unix.IFLA_VXLAN_ID}, {"VXLAN GROUP", iflaVxlanGroup, unix.IFLA_VXLAN_GROUP}, {"VXLAN LINK", iflaVxlanLink, unix.IFLA_VXLAN_LINK}, {"VXLAN LOCAL", iflaVxlanLocal, unix.IFLA_VXLAN_LOCAL},
		{"VXLAN TTL", iflaVxlanTTL, unix.IFLA_VXLAN_TTL}, {"VXLAN TOS", iflaVxlanTos, unix.IFLA_VXLAN_TOS}, {"VXLAN LEARN", iflaVxlanLearning, unix.IFLA_VXLAN_LEARNING}, {"VXLAN AGE", iflaVxlanAgeing, unix.IFLA_VXLAN_AGEING},
		{"VXLAN LIMIT", iflaVxlanLimit, unix.IFLA_VXLAN_LIMIT}, {"VXLAN RANGE", iflaVxlanPortRange, unix.IFLA_VXLAN_PORT_RANGE}, {"VXLAN PROXY", iflaVxlanProxy, unix.IFLA_VXLAN_PROXY}, {"VXLAN PORT", iflaVxlanPort, unix.IFLA_VXLAN_PORT},
		{"VXLAN GROUP6", iflaVxlanGroup6, unix.IFLA_VXLAN_GROUP6}, {"VXLAN LOCAL6", iflaVxlanLocal6, unix.IFLA_VXLAN_LOCAL6}, {"VXLAN CSUM", iflaVxlanUDPCsum, unix.IFLA_VXLAN_UDP_CSUM},
		{"IFA SECONDARY", ifaSecondary, unix.IFA_F_SECONDARY}, {"IFA NODAD", ifaNoDAD, unix.IFA_F_NODAD}, {"IFA DEPRECATED", ifaDeprecated, unix.IFA_F_DEPRECATED}, {"IFA TENTATIVE", ifaTentative, unix.IFA_F_TENTATIVE},
		{"IFA PERMANENT", ifaPermanent, unix.IFA_F_PERMANENT}, {"IFA DADFAILED", ifaDadFailed, unix.IFA_F_DADFAILED},
		{"NUD REACHABLE", nudReachable, unix.NUD_REACHABLE}, {"NUD STALE", nudStale, unix.NUD_STALE}, {"NUD NOARP", nudNoARP, unix.NUD_NOARP}, {"NUD PERMANENT", nudPermanent, unix.NUD_PERMANENT}, {"NUD FAILED", nudFailed, unix.NUD_FAILED},
		{"SCOPE LINK", scopeLink, unix.RT_SCOPE_LINK}, {"SCOPE HOST", scopeHost, unix.RT_SCOPE_HOST}, {"SCOPE SITE", scopeSite, unix.RT_SCOPE_SITE},
		{"GRE KEY", greKey, 0x2000},
		{"GSO MAX", iflaGSOMaxSize, unix.IFLA_GSO_MAX_SIZE}, {"GRO MAX", iflaGROMaxSize, unix.IFLA_GRO_MAX_SIZE},
		{"BR VLAN_PROTOCOL", iflaBrVlanProtocol, unix.IFLA_BR_VLAN_PROTOCOL}, {"BR FWD_MASK", iflaBrGroupFwdMask, unix.IFLA_BR_GROUP_FWD_MASK}, {"BR MCAST_ROUTER", iflaBrMcastRouter, unix.IFLA_BR_MCAST_ROUTER},
		{"BR QUERY_IFADDR", iflaBrMcastQueryIfaddr, unix.IFLA_BR_MCAST_QUERY_USE_IFADDR}, {"BR QUERIER", iflaBrMcastQuerier, unix.IFLA_BR_MCAST_QUERIER}, {"BR HASH_MAX", iflaBrMcastHashMax, unix.IFLA_BR_MCAST_HASH_MAX},
		{"BR LAST_MEMBER_CNT", iflaBrMcastLastMemberCnt, unix.IFLA_BR_MCAST_LAST_MEMBER_CNT}, {"BR STARTUP_CNT", iflaBrMcastStartupQueryCnt, unix.IFLA_BR_MCAST_STARTUP_QUERY_CNT},
		{"BR LAST_MEMBER_INTVL", iflaBrMcastLastMemberIntvl, unix.IFLA_BR_MCAST_LAST_MEMBER_INTVL}, {"BR MEMBERSHIP_INTVL", iflaBrMcastMembershipIntvl, unix.IFLA_BR_MCAST_MEMBERSHIP_INTVL},
		{"BR QUERIER_INTVL", iflaBrMcastQuerierIntvl, unix.IFLA_BR_MCAST_QUERIER_INTVL}, {"BR QUERY_INTVL", iflaBrMcastQueryIntvl, unix.IFLA_BR_MCAST_QUERY_INTVL},
		{"BR RESPONSE_INTVL", iflaBrMcastQueryResponseIntvl, unix.IFLA_BR_MCAST_QUERY_RESPONSE_INTVL}, {"BR STARTUP_INTVL", iflaBrMcastStartupQueryIntvl, unix.IFLA_BR_MCAST_STARTUP_QUERY_INTVL},
		{"BR VLAN_STATS", iflaBrVlanStatsEnabled, unix.IFLA_BR_VLAN_STATS_ENABLED}, {"BR MCAST_STATS", iflaBrMcastStatsEnabled, unix.IFLA_BR_MCAST_STATS_ENABLED},
		{"BR IGMP", iflaBrMcastIgmpVersion, unix.IFLA_BR_MCAST_IGMP_VERSION}, {"BR MLD", iflaBrMcastMldVersion, unix.IFLA_BR_MCAST_MLD_VERSION}, {"BR STATS_PER_PORT", iflaBrVlanStatsPerPort, unix.IFLA_BR_VLAN_STATS_PER_PORT},
		{"BR BOOLOPT", iflaBrMultiBoolopt, unix.IFLA_BR_MULTI_BOOLOPT}, {"BR FDB_MAX", iflaBrFdbMaxLearned, unix.IFLA_BR_FDB_MAX_LEARNED},
		{"BRPORT FAST_LEAVE", iflaBrportFastLeave, unix.IFLA_BRPORT_FAST_LEAVE}, {"BRPORT PROXYARP", iflaBrportProxyARP, unix.IFLA_BRPORT_PROXYARP}, {"BRPORT MCAST_ROUTER", iflaBrportMcastRouter, unix.IFLA_BRPORT_MULTICAST_ROUTER},
		{"BRPORT TO_UCAST", iflaBrportMcastToUcast, unix.IFLA_BRPORT_MCAST_TO_UCAST}, {"BRPORT FWD_MASK", iflaBrportGroupFwdMask, unix.IFLA_BRPORT_GROUP_FWD_MASK},
		{"BRPORT NEIGH_SUPPRESS", iflaBrportNeighSuppress, unix.IFLA_BRPORT_NEIGH_SUPPRESS}, {"BRPORT ISOLATED", iflaBrportIsolated, unix.IFLA_BRPORT_ISOLATED}, {"BRPORT BACKUP", iflaBrportBackupPort, unix.IFLA_BRPORT_BACKUP_PORT},
		{"BRPORT LOCKED", iflaBrportLocked, unix.IFLA_BRPORT_LOCKED}, {"BRPORT MAB", iflaBrportMab, unix.IFLA_BRPORT_MAB}, {"BRPORT MAX_GROUPS", iflaBrportMcastMaxGroups, unix.IFLA_BRPORT_MCAST_MAX_GROUPS},
		{"BOND RESEND_IGMP", iflaBondResendIgmp, unix.IFLA_BOND_RESEND_IGMP}, {"BOND USER_KEY", iflaBondAdUserPortKey, unix.IFLA_BOND_AD_USER_PORT_KEY}, {"BOND COUPLED", iflaBondCoupledControl, unix.IFLA_BOND_COUPLED_CONTROL},
		{"BOND SLAVE QUEUE", iflaBondSlaveQueueID, unix.IFLA_BOND_SLAVE_QUEUE_ID}, {"BOND BROADCAST_NEIGH, one past COUPLED", iflaBondBroadcastNeigh, unix.IFLA_BOND_COUPLED_CONTROL + 1},
		{"VLAN EGRESS", iflaVlanEgressQos, unix.IFLA_VLAN_EGRESS_QOS}, {"VLAN INGRESS", iflaVlanIngressQos, unix.IFLA_VLAN_INGRESS_QOS}, {"VLAN QOS_MAPPING", iflaVlanQosMapping, unix.IFLA_VLAN_QOS_MAPPING},
		{"VXLAN RSC", iflaVxlanRSC, unix.IFLA_VXLAN_RSC}, {"VXLAN ZERO_TX6", iflaVxlanZeroTx6, unix.IFLA_VXLAN_UDP_ZERO_CSUM6_TX}, {"VXLAN ZERO_RX6", iflaVxlanZeroRx6, unix.IFLA_VXLAN_UDP_ZERO_CSUM6_RX},
		{"VXLAN REM_TX", iflaVxlanRemTx, unix.IFLA_VXLAN_REMCSUM_TX}, {"VXLAN REM_RX", iflaVxlanRemRx, unix.IFLA_VXLAN_REMCSUM_RX}, {"VXLAN LABEL", iflaVxlanLabel, unix.IFLA_VXLAN_LABEL},
		{"IPTUN 6RD_PREFIX", iflaIptun6rdPrefix, nl.IFLA_IPTUN_6RD_PREFIX}, {"IPTUN 6RD_RELAY", iflaIptun6rdRelayPrefix, nl.IFLA_IPTUN_6RD_RELAY_PREFIX}, {"IPTUN 6RD_LEN", iflaIptun6rdPrefixLen, nl.IFLA_IPTUN_6RD_PREFIXLEN}, {"IPTUN 6RD_RELAY_LEN", iflaIptun6rdRelayPrefixLen, nl.IFLA_IPTUN_6RD_RELAY_PREFIXLEN}, {"RTA PREF", rtaPref, unix.RTA_PREF}, {"RTA EXPIRES", rtaExpires, unix.RTA_EXPIRES}, {"RTA SRC", rtaSrc, unix.RTA_SRC},
		{"RTAX CC_ALGO", rtaxCCAlgo, unix.RTAX_CC_ALGO}, {"RTAX FASTOPEN", rtaxFastOpenNC, unix.RTAX_FASTOPEN_NO_COOKIE}, {"RTAX LOCK", rtaxLock, unix.RTAX_LOCK}, {"RTAX FEATURES", rtaxFeatures, unix.RTAX_FEATURES},
	} {
		if c.got != c.want {
			t.Errorf("%s: this package says %d, the kernel's header %d", c.name, c.got, c.want)
		}
	}
}
