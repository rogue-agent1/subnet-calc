#!/usr/bin/env python3
"""subnet_calc - IPv4 subnet calculator."""
import sys

def ip_to_int(ip):
    parts = [int(x) for x in ip.split(".")]
    return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]

def int_to_ip(n):
    return f"{(n>>24)&0xFF}.{(n>>16)&0xFF}.{(n>>8)&0xFF}.{n&0xFF}"

def prefix_to_mask(prefix):
    return (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF

class Subnet:
    def __init__(self, cidr):
        if "/" in cidr:
            ip, prefix = cidr.split("/")
            self.prefix = int(prefix)
        else:
            ip = cidr
            self.prefix = 32
        self.ip = ip_to_int(ip)
        self.mask = prefix_to_mask(self.prefix)
        self.network = self.ip & self.mask
        self.broadcast = self.network | (~self.mask & 0xFFFFFFFF)
    
    def network_addr(self):
        return int_to_ip(self.network)
    
    def broadcast_addr(self):
        return int_to_ip(self.broadcast)
    
    def netmask(self):
        return int_to_ip(self.mask)
    
    def wildcard(self):
        return int_to_ip(~self.mask & 0xFFFFFFFF)
    
    def host_count(self):
        total = self.broadcast - self.network + 1
        return max(0, total - 2) if self.prefix < 31 else total
    
    def first_host(self):
        if self.prefix >= 31:
            return int_to_ip(self.network)
        return int_to_ip(self.network + 1)
    
    def last_host(self):
        if self.prefix >= 31:
            return int_to_ip(self.broadcast)
        return int_to_ip(self.broadcast - 1)
    
    def contains(self, ip):
        return (ip_to_int(ip) & self.mask) == self.network
    
    def hosts(self):
        if self.prefix >= 31:
            for i in range(self.network, self.broadcast + 1):
                yield int_to_ip(i)
        else:
            for i in range(self.network + 1, self.broadcast):
                yield int_to_ip(i)
    
    def split(self, new_prefix=None):
        if new_prefix is None:
            new_prefix = self.prefix + 1
        if new_prefix <= self.prefix or new_prefix > 32:
            return [self]
        count = 1 << (new_prefix - self.prefix)
        size = 1 << (32 - new_prefix)
        return [Subnet(f"{int_to_ip(self.network + i * size)}/{new_prefix}") for i in range(count)]
    
    def is_private(self):
        return (self.network >> 24 == 10 or
                (self.network >> 20) == 0xAC1 or  # 172.16-31
                (self.network >> 16) == 0xC0A8)    # 192.168
    
    def info(self):
        return {
            "cidr": f"{self.network_addr()}/{self.prefix}",
            "network": self.network_addr(),
            "broadcast": self.broadcast_addr(),
            "netmask": self.netmask(),
            "wildcard": self.wildcard(),
            "first_host": self.first_host(),
            "last_host": self.last_host(),
            "host_count": self.host_count(),
            "private": self.is_private()
        }

def supernet(subnets):
    """Find smallest CIDR covering all subnets."""
    lo = min(s.network for s in subnets)
    hi = max(s.broadcast for s in subnets)
    prefix = 0
    while prefix < 32:
        mask = prefix_to_mask(prefix)
        if (lo & mask) == (hi & mask):
            break
        prefix -= 1
        if prefix < 0:
            prefix = 0
            break
    # Actually find it properly
    for p in range(32, -1, -1):
        mask = prefix_to_mask(p)
        net = lo & mask
        bcast = net | (~mask & 0xFFFFFFFF)
        if bcast >= hi:
            return Subnet(f"{int_to_ip(net)}/{p}")
    return Subnet(f"0.0.0.0/0")

def test():
    s = Subnet("192.168.1.0/24")
    assert s.network_addr() == "192.168.1.0"
    assert s.broadcast_addr() == "192.168.1.255"
    assert s.netmask() == "255.255.255.0"
    assert s.wildcard() == "0.0.0.255"
    assert s.host_count() == 254
    assert s.first_host() == "192.168.1.1"
    assert s.last_host() == "192.168.1.254"
    assert s.contains("192.168.1.100")
    assert not s.contains("192.168.2.1")
    assert s.is_private()
    
    # /32
    s32 = Subnet("10.0.0.1/32")
    assert s32.host_count() == 1
    
    # Split
    subs = Subnet("10.0.0.0/24").split(26)
    assert len(subs) == 4
    assert subs[0].network_addr() == "10.0.0.0"
    assert subs[1].network_addr() == "10.0.0.64"
    
    # Supernet
    sn = supernet([Subnet("192.168.0.0/24"), Subnet("192.168.1.0/24")])
    assert sn.prefix == 23
    
    print("All tests passed!")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        test()
    elif len(sys.argv) > 1:
        s = Subnet(sys.argv[1])
        info = s.info()
        for k, v in info.items():
            print(f"  {k}: {v}")
    else:
        print("Usage: subnet_calc.py <ip/cidr>")
