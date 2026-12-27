//! Matching captured frames to the frames they answer (MOON-412).

use comb_wire::{answers, signature, Answer, DissectOptions, Packet, Registry};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn dissect(first: &str, frame: &str) -> Packet {
    Registry::standard().dissect(first, &hex(frame), &DissectOptions::default())
}

/// 10.0.0.1 → 10.0.0.2 echo request, id 0x1234, seq 1.
const ECHO: &str = "4500002012340000400154a70a0000010a000002 080006fa1234000170696e67";
/// The reply to it.
const ECHO_REPLY: &str = "4500002012340000400154a70a0000020a000001 00000efa1234000170696e67";
/// A reply to seq 2 of the same conversation.
const ECHO_REPLY_2: &str = "4500002012340000400154a70a0000020a000001 00000ef91234000270696e67";

/// 10.0.0.1:5353 → 10.0.0.2:53, a 38-byte UDP datagram.
const UDP: &str = "4500002612344000401114910a0000010a000002 14e900350012a8e8 00010203040506070809";
/// 10.0.0.2 → 10.0.0.1 port unreachable, quoting the header and first 8 bytes of [`UDP`].
const UNREACH: &str = "45000038123400004001548f0a0000020a000001 03033ee400000000
    4500002612344000401114910a0000010a000002 14e900350012a8e8";
/// The same error about a datagram from 10.0.0.9.
const UNREACH_OTHER: &str = "45000038123400004001548f0a0000020a000001 03033ee400000000
    4500002612344000401114910a0000090a000002 14e900350012a8e8";
/// The same error with the quote cut off after the IP header.
const UNREACH_SHORT: &str = "45000030123400004001548f0a0000020a000001 03033ee400000000
    4500002612344000401114910a0000010a000002";

/// 10.0.0.1:40000 → 10.0.0.2:80 SYN.
const SYN: &str = "4500002800010000400600000a0000010a000002
    9c400050 00000001 00000000 5002 ffff 0000 0000";
/// The SYN-ACK back.
const SYN_ACK: &str = "4500002800010000400600000a0000020a000001
    00509c40 00000009 00000002 5012 ffff 0000 0000";
/// A reset from another port.
const RST_OTHER: &str = "4500002800010000400600000a0000020a000001
    00519c40 00000000 00000002 5014 0000 0000 0000";

/// Who has 10.9.0.2? Tell 10.9.0.1.
const ARP_REQUEST: &str = "0001080006040001 020000000001 0a090001 000000000000 0a090002";
const ARP_REPLY: &str = "0001080006040002 020000000002 0a090002 020000000001 0a090001";
/// A reply about another address.
const ARP_REPLY_OTHER: &str = "0001080006040002 020000000002 0a090003 020000000001 0a090001";

/// ::1 → ::2 echo request, id 0x1234, seq 1.
const ECHO6: &str =
    "60000000000c3a40 00000000000000000000000000000001 00000000000000000000000000000002
    80008eb01234000170696e67";
const ECHO6_REPLY: &str =
    "60000000000c3a40 00000000000000000000000000000002 00000000000000000000000000000001
    81008db01234000170696e67";

/// ::1 → ::2 with a hop-by-hop header (next_header = 58) carrying ECHO6.
const ECHO6_HOP: &str =
    "6000000000140040 00000000000000000000000000000001 00000000000000000000000000000002
    3a00010400000000
    80008eb01234000170696e67";
/// ::2 → ::1 ICMPv6 destination unreachable quoting a truncated IPv6 UDP header (next_header = 17).
const UNREACH6_UDP_SHORT: &str =
    "6000000000303a40 00000000000000000000000000000002 00000000000000000000000000000001
    0104000000000000
    6000000000081140 00000000000000000000000000000001 00000000000000000000000000000002";
/// ::2 → ::1 ICMPv6 destination unreachable quoting only the 40-byte IPv6 header of [`ECHO6_HOP`]
/// (truncated before the hop-by-hop extension header, so next_header = 0).
const UNREACH6_HOP_SHORT: &str =
    "6000000000303a40 00000000000000000000000000000002 00000000000000000000000000000001
    0104000000000000
    6000000000140040 00000000000000000000000000000001 00000000000000000000000000000002";

/// NDP neighbor solicitation for fd00:9::2, and matching/non-matching advertisements.
const NDP_NS: &str =
    "6000000000183aff fd000009000000000000000000000001 ff0200000000000000000001ff000002
    87000000 00000000 fd000009000000000000000000000002";
const NDP_NA: &str =
    "6000000000183aff fd000009000000000000000000000002 fd000009000000000000000000000001
    88000000 60000000 fd000009000000000000000000000002";
const NDP_NA_OTHER: &str =
    "6000000000183aff fd000009000000000000000000000003 fd000009000000000000000000000001
    88000000 60000000 fd000009000000000000000000000003";

#[test]
fn replies_match_by_address_and_identifier() {
    let echo = dissect("ipv4", ECHO);
    assert_eq!(
        answers(&echo, &dissect("ipv4", ECHO_REPLY)),
        Some(Answer::Reply)
    );
    assert_eq!(answers(&echo, &dissect("ipv4", ECHO_REPLY_2)), None);
    // A request does not answer itself, and a reply answers nothing.
    assert_eq!(answers(&echo, &echo), None);
    assert_eq!(answers(&dissect("ipv4", ECHO_REPLY), &echo), None);

    let echo6 = dissect("ipv6", ECHO6);
    assert_eq!(
        answers(&echo6, &dissect("ipv6", ECHO6_REPLY)),
        Some(Answer::Reply)
    );
    assert_eq!(answers(&echo6, &dissect("ipv4", ECHO_REPLY)), None);

    let syn = dissect("ipv4", SYN);
    assert_eq!(
        answers(&syn, &dissect("ipv4", SYN_ACK)),
        Some(Answer::Reply)
    );
    assert_eq!(answers(&syn, &dissect("ipv4", RST_OTHER)), None);
    // Another protocol between the same hosts is not an answer.
    assert_eq!(answers(&syn, &dissect("ipv4", ECHO_REPLY)), None);
}

#[test]
fn errors_match_by_the_datagram_they_quote() {
    let udp = dissect("ipv4", UDP);
    assert_eq!(
        answers(&udp, &dissect("ipv4", UNREACH)),
        Some(Answer::Error)
    );
    assert_eq!(answers(&udp, &dissect("ipv4", UNREACH_OTHER)), None);
    // A quote too short to hold the ports still matches on addresses and protocol.
    assert_eq!(
        answers(&udp, &dissect("ipv4", UNREACH_SHORT)),
        Some(Answer::Error)
    );
    // Even when cut off after the IPv4 header, a UDP quote does not match TCP or ICMP between the
    // same hosts.
    assert_eq!(
        answers(&dissect("ipv4", SYN), &dissect("ipv4", UNREACH_SHORT)),
        None
    );
    assert_eq!(
        answers(&dissect("ipv4", ECHO), &dissect("ipv4", UNREACH_SHORT)),
        None
    );
    // The quote is of a UDP datagram, so it is not about a SYN between the same hosts.
    assert_eq!(
        answers(&dissect("ipv4", SYN), &dissect("ipv4", UNREACH)),
        None
    );

    // IPv6: a truncated UDP quote does not match an ICMPv6 echo between the same hosts, while a
    // quote cut short mid-extension-header chain falls back to matching on addresses.
    assert_eq!(
        answers(
            &dissect("ipv6", ECHO6),
            &dissect("ipv6", UNREACH6_UDP_SHORT)
        ),
        None
    );
    assert_eq!(
        answers(
            &dissect("ipv6", ECHO6_HOP),
            &dissect("ipv6", UNREACH6_HOP_SHORT),
        ),
        Some(Answer::Error)
    );
}

#[test]
fn arp_and_ndp_match_by_the_address_asked_for() {
    let request = dissect("arp", ARP_REQUEST);
    assert_eq!(
        answers(&request, &dissect("arp", ARP_REPLY)),
        Some(Answer::Reply)
    );
    assert_eq!(answers(&request, &dissect("arp", ARP_REPLY_OTHER)), None);
    assert_eq!(answers(&request, &request), None);

    let ns = dissect("ipv6", NDP_NS);
    assert_eq!(answers(&ns, &dissect("ipv6", NDP_NA)), Some(Answer::Reply));
    assert_eq!(answers(&ns, &dissect("ipv6", NDP_NA_OTHER)), None);
}

#[test]
fn signatures_name_what_came_back() {
    assert_eq!(signature(&dissect("ipv4", ECHO_REPLY)), "icmp:0/0");
    assert_eq!(signature(&dissect("ipv4", UNREACH)), "icmp:3/3");
    assert_eq!(signature(&dissect("ipv6", ECHO6_REPLY)), "icmpv6:129/0");
    assert_eq!(signature(&dissect("ipv4", SYN_ACK)), "tcp:SA");
    assert_eq!(signature(&dissect("ipv4", RST_OTHER)), "tcp:RA");
    assert_eq!(signature(&dissect("ipv4", UDP)), "udp");
    assert_eq!(signature(&dissect("arp", ARP_REPLY)), "arp:2");
    assert_eq!(signature(&dissect("ethernet", "00")), "raw");
}
