#ifndef SRV6_H
#define SRV6_H
#include <linux/types.h>

#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/in6.h>

// ========== SRv6 Local Action (Endpoint functions) ==========
// Maps to Srv6LocalAction enum in protobuf
enum srv6_local_action {
    SRV6_LOCAL_ACTION_UNSPECIFIED = 0,
    SRV6_LOCAL_ACTION_END = 1,
    SRV6_LOCAL_ACTION_END_X = 2,
    SRV6_LOCAL_ACTION_END_T = 3,
    SRV6_LOCAL_ACTION_END_DX2 = 4,
    SRV6_LOCAL_ACTION_END_DX6 = 5,
    SRV6_LOCAL_ACTION_END_DX4 = 6,
    SRV6_LOCAL_ACTION_END_DT6 = 7,
    SRV6_LOCAL_ACTION_END_DT4 = 8,
    SRV6_LOCAL_ACTION_END_DT46 = 9,
    SRV6_LOCAL_ACTION_END_B6 = 10,
    SRV6_LOCAL_ACTION_END_B6_ENCAPS = 11,
    SRV6_LOCAL_ACTION_END_BM = 12,
    SRV6_LOCAL_ACTION_END_S = 13,
    SRV6_LOCAL_ACTION_END_AS = 14,
    SRV6_LOCAL_ACTION_END_AM = 15,
    SRV6_LOCAL_ACTION_END_BPF = 16,  // BPF-defined local action
    SRV6_LOCAL_ACTION_END_DT2 = 17,  // End.DT2 (L2 table lookup with FDB)
    SRV6_LOCAL_ACTION_END_M_GTP6_D = 18,     // End.M.GTP6.D (GTP-U/IPv6 => SRv6)
    SRV6_LOCAL_ACTION_END_M_GTP6_D_DI = 19,  // End.M.GTP6.D.Di (GTP-U/IPv6 => SRv6, Drop-In)
    SRV6_LOCAL_ACTION_END_M_GTP6_E = 20,     // End.M.GTP6.E (SRv6 => GTP-U/IPv6)
    SRV6_LOCAL_ACTION_END_M_GTP4_E = 21,     // End.M.GTP4.E (SRv6 => GTP-U/IPv4)
    SRV6_LOCAL_ACTION_END_DX2V = 22,         // End.DX2V (VLAN L2 cross-connect)
    SRV6_LOCAL_ACTION_END_DT2M = 23,         // End.DT2M (L2 flood for BUM, RFC 8986 Sec.4.12)
    SRV6_LOCAL_ACTION_END_AD = 24,           // End.AD (dynamic proxy, draft-ietf-spring-srv6-service-programming)
    SRV6_LOCAL_ACTION_END_AN = 25,           // End.AN (SR-aware service, draft-ietf-spring-srv6-service-programming)
    SRV6_LOCAL_ACTION_END_UN = 26,           // uN: End with NEXT-C-SID (RFC 9800 Sec.4.1.1)
    SRV6_LOCAL_ACTION_END_UA = 27,           // uA: End.X with NEXT-C-SID (RFC 9800 Sec.4.1.2)
    SRV6_LOCAL_ACTION_END_UT = 28,           // uT: End.T with NEXT-C-SID (RFC 9800 Sec.4.1.3)
    SRV6_LOCAL_ACTION_END_REPLACE = 29,      // End with REPLACE-CSID (RFC 9800 Sec.4.2.1)
    SRV6_LOCAL_ACTION_END_X_REPLACE = 30,    // End.X with REPLACE-CSID (RFC 9800 Sec.4.2.2)
};

// ========== SRv6 Local Flavor ==========
// Maps to Srv6LocalFlavor enum in protobuf
enum srv6_local_flavor {
    SRV6_LOCAL_FLAVOR_UNSPECIFIED = 0,
    SRV6_LOCAL_FLAVOR_NONE = 1,
    SRV6_LOCAL_FLAVOR_PSP = 2,
    SRV6_LOCAL_FLAVOR_USP = 3,
    SRV6_LOCAL_FLAVOR_USD = 4,
};


// ========== SRv6 Headend Behavior ==========
// Maps to Srv6HeadendBehavior enum in protobuf
enum srv6_headend_behavior {
    SRV6_HEADEND_BEHAVIOR_UNSPECIFIED = 0,
    SRV6_HEADEND_BEHAVIOR_H_INSERT = 1,        // H.Insert (Insert SRH after IPv6 header)
    SRV6_HEADEND_BEHAVIOR_H_ENCAPS = 2,        // H.Encaps (Encapsulate with outer IPv6+SRH)
    SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2 = 3,     // H.Encaps.L2 (L2 frame encapsulation)
    SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D = 4,      // H.M.GTP4.D (GTP-U encapsulation)
    SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED = 5,    // H.Encaps.Red (Reduced SRH encapsulation)
    SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED = 6, // H.Encaps.L2.Red (Reduced SRH L2 encapsulation)
    SRV6_HEADEND_BEHAVIOR_H_INSERT_RED = 7,    // H.Insert.Red (Reduced SRH insertion)
    SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID = 8, // H.M.GTP4.D with F-TEID lookup (BGP MUP, draft-mpmz-bess-mup-safi)
    SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D = 9,      // H.M.GTP6.D (GTP-U/IPv6 => SRv6)
    SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID = 10, // H.M.GTP6.D with F-TEID lookup (BGP MUP)
};

// aux_owner: persistent owner tag for an sid_aux_map index, paired
// with aux_owner_map. The 64-byte payload is a null-terminated ASCII
// string in one of two formats today:
//   "builtin:v1"          -- vinbero-managed (End.X / End.DT2 / etc.)
//   "plugin:v1:<mt>:<n>"  -- plugin-allocated, mt=endpoint|headend_v4|headend_v6
// The version prefix lets future format evolutions parse old pins.
struct aux_owner {
    char tag[64];
};

// Protocol numbers
#define IPPROTO_ROUTING 43

// Routing header types
#define IPV6_SRCRT_TYPE_4 4  // Segment Routing

// IPv6 Segment Routing Header (SRH)
// RFC 8754 Section 2
struct ipv6_sr_hdr {
    __u8 nexthdr;         // Next Header
    __u8 hdrlen;          // Header Extension Length (in 8-octet units, not including first 8)
    __u8 type;            // Routing Type = 4 (Segment Routing)
    __u8 segments_left;   // Segments Left
    __u8 first_segment;   // First Segment (index of the first segment)
    __u8 flags;           // Flags
    __be16 tag;           // Tag
    struct in6_addr segments[0]; // Segment list (variable length)
} __attribute__((packed));

// Whether an SRH (a Routing header of type 4) directly follows ip6h, which
// must be bounds-checked for a struct ipv6hdr.
static __always_inline int ipv6_srh_follows(const struct ipv6hdr *ip6h, const void *data_end)
{
    const struct ipv6_sr_hdr *srh = (const struct ipv6_sr_hdr *)(ip6h + 1);
    return ip6h->nexthdr == IPPROTO_ROUTING && (const void *)(srh + 1) <= data_end &&
           srh->type == IPV6_SRCRT_TYPE_4;
}

// Whether Segment List[idx] lies inside the SRH: idx is at most Last Entry,
// and the segment list that Last Entry declares fits in Hdr Ext Len (8-octet
// units, 16 bytes per segment). Without this, bytes of the payload behind a
// short SRH would be read as a segment (RFC 8986 Sec.4.1 S08-S09 and RFC
// 8754 Sec.4.3.1.1 refuse such a packet too).
static __always_inline int srh_has_segment(const struct ipv6_sr_hdr *srh, __u8 idx)
{
    return idx <= srh->first_segment &&
           srh->hdrlen >= 2 * (srh->first_segment + 1);
}

// SRH Flags (RFC 8754)
#define SR6_FLAG1_PROTECTED (1 << 6)
#define SR6_FLAG1_OAM       (1 << 5)
#define SR6_FLAG1_ALERT     (1 << 4)
#define SR6_FLAG1_HMAC      (1 << 3)

#endif // SRV6_H
