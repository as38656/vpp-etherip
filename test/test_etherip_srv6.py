#!/usr/bin/env python3
"""EtherIP tunnels whose outer packets are carried by SRv6."""

import unittest
from re import search

from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrSegmentRouting
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from asfframework import VppTestRunner
from framework import VppTestCase
from test_etherip import (
    ETHERIP_HEADER_BYTES,
    IP_PROTO_ETHERIP,
    VppEtherIPTunnel,
)
from vpp_ip_route import VppIpRoute, VppIpTable, VppRoutePath
from vpp_l2 import L2_PORT_TYPE, VppBridgeDomain, VppBridgeDomainPort
from vpp_neighbor import VppNeighbor
from vpp_srv6 import (
    SRv6LocalSIDBehaviors,
    SRv6PolicySteeringTypes,
    SRv6PolicyType,
    VppSRv6LocalSID,
    VppSRv6PolicyV2,
    VppSRv6Steering,
)

N_PKTS = 5


class TestEtherIPOverSRv6(VppTestCase):
    """EtherIP over SRv6 Test Case"""

    underlay_table = 10
    overlay_table = 20
    local_sid4 = "a3::4"
    local_sid6 = "a3::6"
    remote_sid = "a4::1"
    encap_src = "a3::1"
    bsid = "a5::1"
    endpoint4 = "10.99.0.2"
    endpoint6 = "2001:db8:99::2"
    bd_id = 5

    def setUp(self):
        super().setUp()
        self.saved_allow = self.vapi.etherip_get_allow().enable
        self.vapi.etherip_set_allow(enable=True)
        self.create_pg_interfaces(range(3))
        self.bvi = None

        VppIpTable(self, 30, is_ip6=1).add_vpp_config()
        for table_id in (self.underlay_table, self.overlay_table):
            VppIpTable(self, table_id).add_vpp_config()
            VppIpTable(self, table_id, is_ip6=1).add_vpp_config()
            self.assertNotEqual(
                self.fib_index(table_id, "ip"), self.fib_index(table_id, "ip6")
            )

        for i, table_id in zip(
            self.pg_interfaces, (0, self.underlay_table, self.overlay_table)
        ):
            i.set_table_ip4(table_id)
            i.set_table_ip6(table_id)
            i.admin_up()
            i.config_ip4()
            i.config_ip6()
            i.resolve_arp()
            i.resolve_ndp()

        VppIpRoute(
            self,
            self.remote_sid,
            64,
            [VppRoutePath(self.pg0.remote_ip6, self.pg0.sw_if_index)],
        ).add_vpp_config()

        self.sr_objects = []
        for sid, behavior in (
            (self.local_sid4, SRv6LocalSIDBehaviors.SR_BEHAVIOR_DT4),
            (self.local_sid6, SRv6LocalSIDBehaviors.SR_BEHAVIOR_DT6),
        ):
            self.add_sr_object(
                VppSRv6LocalSID(
                    self,
                    localsid=sid,
                    behavior=behavior,
                    nh_addr=0,
                    end_psp=0,
                    sw_if_index=self.underlay_table,
                    fib_table=0,
                )
            )
        self.add_sr_object(
            VppSRv6PolicyV2(
                self,
                bsid=self.bsid,
                is_encap=1,
                sr_type=SRv6PolicyType.SR_POLICY_TYPE_DEFAULT,
                weight=1,
                fib_table=0,
                source=self.encap_src,
                encap_src=self.encap_src,
            ),
            segments=[self.remote_sid],
        )
        for prefix, length, traffic_type in (
            ("10.99.0.0", 24, SRv6PolicySteeringTypes.SR_STEER_IPV4),
            ("2001:db8:99::", 64, SRv6PolicySteeringTypes.SR_STEER_IPV6),
        ):
            self.add_sr_object(
                VppSRv6Steering(
                    self,
                    bsid=self.bsid,
                    prefix=prefix,
                    mask_width=length,
                    traffic_type=traffic_type,
                    sr_policy_index=0,
                    table_id=self.underlay_table,
                    sw_if_index=0,
                )
            )

    def tearDown(self):
        for o in reversed(self.sr_objects):
            o.remove_vpp_config()
        for i in self.pg_interfaces + ([self.bvi] if self.bvi else []):
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.set_table_ip4(0)
            i.set_table_ip6(0)
            i.admin_down()
        self.vapi.etherip_set_allow(enable=self.saved_allow)
        super().tearDown()

    def add_sr_object(self, o, **kwargs):
        o.add_vpp_config(**kwargs)
        self.sr_objects.append(o)

    def fib_index(self, table_id, ip):
        out = self.vapi.cli(f"show {ip} fib table {table_id} summary")
        return int(search(r"fib_index:(\d+)", out).group(1))

    def add_tunnel(self, outer6, overlay_table):
        tunnel = VppEtherIPTunnel(
            self,
            self.pg1.local_ip6 if outer6 else self.pg1.local_ip4,
            self.endpoint6 if outer6 else self.endpoint4,
            outer_table_id=self.underlay_table,
        ).add_vpp_config()
        tunnel.admin_up()

        self.create_loopback_interfaces(1)
        self.bvi = self.lo_interfaces[0]
        self.bvi.set_table_ip4(overlay_table)
        self.bvi.set_table_ip6(overlay_table)
        self.bvi.admin_up()
        self.bvi.config_ip4()
        self.bvi.config_ip6()

        bd = VppBridgeDomain(self, self.bd_id).add_vpp_config()
        VppBridgeDomainPort(self, bd, tunnel).add_vpp_config()
        VppBridgeDomainPort(
            self, bd, self.bvi, port_type=L2_PORT_TYPE.BVI
        ).add_vpp_config()
        for address in (self.bvi.remote_ip4, self.bvi.remote_ip6):
            VppNeighbor(
                self, self.bvi.sw_if_index, self.bvi.remote_mac, address
            ).add_vpp_config()
        return tunnel

    def verify_decap(self, tunnel, outer6, itf, inner6):
        L3 = IPv6 if inner6 else IP
        src = self.bvi.remote_ip6 if inner6 else self.bvi.remote_ip4
        dst = itf.remote_ip6 if inner6 else itf.remote_ip4
        if outer6:
            sid = self.local_sid6
            outer = IPv6(src=tunnel.dst, dst=tunnel.src, nh=IP_PROTO_ETHERIP)
        else:
            sid = self.local_sid4
            outer = IP(src=tunnel.dst, dst=tunnel.src, proto=IP_PROTO_ETHERIP)
        frame = (
            Ether(src=self.bvi.remote_mac, dst=self.bvi.local_mac)
            / L3(src=src, dst=dst)
            / UDP(sport=1000, dport=2000)
            / Raw(b"\xa5" * 64)
        )
        p = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IPv6(src=self.remote_sid, dst=sid)
            / outer
            / Raw(ETHERIP_HEADER_BYTES + bytes(frame))
        )
        for rx in self.send_and_expect(self.pg0, [p] * N_PKTS, itf):
            self.assertEqual(rx[L3].src, src)
            self.assertEqual(rx[L3].dst, dst)

    def verify_encap(self, tunnel, outer6, itf, inner6):
        L3 = IPv6 if inner6 else IP
        src = itf.remote_ip6 if inner6 else itf.remote_ip4
        dst = self.bvi.remote_ip6 if inner6 else self.bvi.remote_ip4
        p = (
            Ether(src=itf.remote_mac, dst=itf.local_mac)
            / L3(src=src, dst=dst)
            / UDP(sport=1000, dport=2000)
            / Raw(b"\xa5" * 64)
        )
        for rx in self.send_and_expect(itf, [p] * N_PKTS, self.pg0):
            self.assertEqual(rx[IPv6].src, self.encap_src)
            self.assertEqual(rx[IPv6].dst, self.remote_sid)
            srv6 = (
                rx[IPv6ExtHdrSegmentRouting]
                if rx.haslayer(IPv6ExtHdrSegmentRouting)
                else rx[IPv6]
            )
            outer = (IPv6 if outer6 else IP)(bytes(srv6.payload))
            self.assertEqual(outer.src, tunnel.src)
            self.assertEqual(outer.dst, tunnel.dst)
            payload = bytes(outer.payload)
            self.assertEqual(payload[:2], ETHERIP_HEADER_BYTES)
            inner = Ether(payload[2:])
            self.assertEqual(inner[L3].src, src)
            self.assertEqual(inner[L3].dst, dst)

    def _test_tunnel(self, outer6, overlay_table):
        itf = self.pg2 if overlay_table == self.overlay_table else self.pg1
        tunnel = self.add_tunnel(outer6, overlay_table)
        for inner6 in (False, True):
            with self.subTest(inner="ip6" if inner6 else "ip4"):
                self.verify_encap(tunnel, outer6, itf, inner6)
                self.verify_decap(tunnel, outer6, itf, inner6)

    def test_outer_v4(self):
        """EtherIP over IPv4 over SRv6"""
        self._test_tunnel(False, self.underlay_table)

    def test_outer_v6(self):
        """EtherIP over IPv6 over SRv6"""
        self._test_tunnel(True, self.underlay_table)

    def test_outer_v4_other_overlay(self):
        """EtherIP over IPv4 over SRv6 with the overlay in another table"""
        self._test_tunnel(False, self.overlay_table)

    def test_outer_v6_other_overlay(self):
        """EtherIP over IPv6 over SRv6 with the overlay in another table"""
        self._test_tunnel(True, self.overlay_table)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
