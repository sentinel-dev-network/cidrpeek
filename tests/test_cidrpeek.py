"""Tests for cidrpeek: library (peek/contains/overlaps) and CLI."""
import json

import pytest

from cidrpeek import CidrError, contains, overlaps, peek
from cidrpeek.cli import main


class TestPeekIPv4:
    def test_slash24_full_facts(self):
        info = peek("192.168.1.0/24")
        assert info["version"] == 4
        assert info["network"] == "192.168.1.0/24"
        assert info["network_address"] == "192.168.1.0"
        assert info["netmask"] == "255.255.255.0"
        assert info["hostmask"] == "0.0.0.255"
        assert info["broadcast_address"] == "192.168.1.255"
        assert info["first_host"] == "192.168.1.1"
        assert info["last_host"] == "192.168.1.254"
        assert info["total_addresses"] == 256
        assert info["usable_hosts"] == 254
        assert info["is_private"] is True
        assert info["is_global"] is False

    def test_slash31_rfc3021_pair(self):
        info = peek("10.0.0.0/31")
        assert info["usable_hosts"] == 2
        assert info["first_host"] == "10.0.0.0"
        assert info["last_host"] == "10.0.0.1"

    def test_slash32_single_host(self):
        info = peek("10.0.0.7/32")
        assert info["usable_hosts"] == 1
        assert info["first_host"] == "10.0.0.7"
        assert info["last_host"] == "10.0.0.7"
        assert info["host_bits_set"] is False

    def test_slash30_two_usable(self):
        info = peek("10.0.0.0/30")
        assert info["total_addresses"] == 4
        assert info["usable_hosts"] == 2
        assert info["first_host"] == "10.0.0.1"
        assert info["last_host"] == "10.0.0.2"

    def test_host_bits_nonstrict_resolves(self):
        info = peek("10.0.0.5/24")
        assert info["network"] == "10.0.0.0/24"
        assert info["host_bits_set"] is True
        assert info["given_address"] == "10.0.0.5"

    def test_host_bits_strict_raises(self):
        with pytest.raises(CidrError):
            peek("10.0.0.5/24", strict=True)

    def test_bare_ip_is_slash32(self):
        info = peek("8.8.8.8")
        assert info["network"] == "8.8.8.8/32"
        assert info["is_global"] is True
        assert info["host_bits_set"] is False

    def test_whitespace_tolerated(self):
        assert peek("  10.0.0.0/24  ")["network"] == "10.0.0.0/24"

    @pytest.mark.parametrize("bad", ["banana", "10.0.0.0/33", "", "10.0.0.256/24"])
    def test_invalid_raises(self, bad):
        with pytest.raises(CidrError):
            peek(bad)


class TestPeekIPv6:
    def test_slash64(self):
        info = peek("2001:db8::/64")
        assert info["version"] == 6
        assert info["broadcast_address"] is None
        assert info["total_addresses"] == 2 ** 64
        assert info["usable_hosts"] == 2 ** 64
        assert info["first_host"] == "2001:db8::"
        assert info["last_host"] == "2001:db8::ffff:ffff:ffff:ffff"

    def test_loopback_bare(self):
        info = peek("::1")
        assert info["network"] == "::1/128"
        assert info["is_loopback"] is True
        assert info["usable_hosts"] == 1

    def test_link_local(self):
        assert peek("fe80::/10")["is_link_local"] is True


class TestContains:
    def test_inside(self):
        assert contains("10.0.0.0/8", "10.255.255.255") is True

    def test_outside(self):
        assert contains("10.0.0.0/8", "11.0.0.0") is False

    def test_version_mismatch_is_false_not_error(self):
        assert contains("10.0.0.0/8", "2001:db8::1") is False
        assert contains("2001:db8::/32", "10.0.0.1") is False

    def test_bad_ip_raises(self):
        with pytest.raises(CidrError):
            contains("10.0.0.0/8", "not-an-ip")

    def test_bad_cidr_raises(self):
        with pytest.raises(CidrError):
            contains("nope/8", "10.0.0.1")


class TestOverlaps:
    def test_overlapping_subset(self):
        assert overlaps("10.0.0.0/24", "10.0.0.128/25") is True

    def test_disjoint(self):
        assert overlaps("10.0.0.0/24", "10.0.1.0/24") is False

    def test_version_mismatch(self):
        assert overlaps("10.0.0.0/24", "2001:db8::/64") is False


class TestCli:
    def test_human_output(self, capsys):
        rc = main(["192.168.1.0/24"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "192.168.1.255" in out
        assert "254 of 256" in out
        assert "private" in out

    def test_json_output(self, capsys):
        rc = main(["10.0.0.0/29", "--json"])
        data = json.loads(capsys.readouterr().out)
        assert rc == 0
        assert data["usable_hosts"] == 6
        assert data["network"] == "10.0.0.0/29"

    def test_contains_exit_codes(self, capsys):
        assert main(["10.0.0.0/24", "--contains", "10.0.0.9"]) == 0
        assert main(["10.0.0.0/24", "--contains", "10.0.1.9"]) == 1

    def test_overlaps_exit_codes(self, capsys):
        assert main(["10.0.0.0/24", "--overlaps", "10.0.0.192/26"]) == 0
        assert main(["10.0.0.0/24", "--overlaps", "192.168.0.0/16"]) == 1

    def test_invalid_input_exit_2(self, capsys):
        rc = main(["10.0.0.0/40"])
        assert rc == 2
        assert "error" in capsys.readouterr().err

    def test_strict_flag_rejects_host_bits(self, capsys):
        assert main(["10.0.0.5/24", "--strict"]) == 2

    def test_nonstrict_host_bits_note(self, capsys):
        rc = main(["10.0.0.5/24"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "host bits set" in out

    def test_json_contains_field(self, capsys):
        rc = main(["10.0.0.0/24", "--json", "--contains", "10.0.0.1"])
        data = json.loads(capsys.readouterr().out)
        assert rc == 0
        assert data["contains"] == {"ip": "10.0.0.1", "result": True}

    def test_json_valid_when_check_fails(self, capsys):
        rc = main(["10.0.0.0/24", "--json", "--contains", "1.2.3.4"])
        data = json.loads(capsys.readouterr().out)
        assert rc == 1
        assert data["contains"]["result"] is False

    def test_ipv6_human(self, capsys):
        rc = main(["2001:db8::/64"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "no broadcast" in out
        assert "18,446,744,073,709,551,616" in out

    def test_bad_contains_ip_exit_2(self, capsys):
        assert main(["10.0.0.0/24", "--contains", "zzz"]) == 2
