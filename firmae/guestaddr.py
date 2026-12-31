"""Which IPv4 addresses the host accepts as a guest's (scripts/makeNetwork.py and
firmae/check.py; scripts/emulate.sh has the same rule in Bash, emu_guest_ipv4).

Guest addresses come from the guest's serial log. The host probes them as root
(check.py: curl, ping) and emulate.sh puts the derived host address on a TAP
device and routes the guest address there, so an address that names the host
itself or no single host must never get that far."""

import ipaddress

_THIS_NETWORK = ipaddress.IPv4Network("0.0.0.0/8")
_BROADCAST = ipaddress.IPv4Address("255.255.255.255")


def unusable_guest_ip_reason(addr):
    """None if `addr` (an ipaddress.IPv4Address) is an acceptable guest address
    (private or public unicast), else why not: loopback (127/8), unspecified or
    "this network" (0/8), multicast (224/4), link-local (169.254/16), reserved
    (240/4) or the limited broadcast 255.255.255.255."""
    if addr == _BROADCAST:
        return "limited broadcast"
    if addr.is_loopback:
        return "loopback"
    if addr.is_unspecified or addr in _THIS_NETWORK:
        return "unspecified / this network (0.0.0.0/8)"
    if addr.is_multicast:
        return "multicast"
    if addr.is_link_local:
        return "link-local"
    if addr.is_reserved:
        return "reserved"
    return None
