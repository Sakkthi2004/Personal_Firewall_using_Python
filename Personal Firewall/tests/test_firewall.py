import json
import os
import logging
import subprocess
from unittest.mock import patch, MagicMock, call

import pytest
from scapy.all import IP, TCP, UDP, Ether

import Firewall


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def tmp_rules_file(tmp_path, monkeypatch):
    """Change the working directory to a temp dir so load_rules/save_rules
    operate on an isolated rules.json."""
    monkeypatch.chdir(tmp_path)
    return tmp_path / "rules.json"


@pytest.fixture
def sample_rules():
    return {
        "block_ips": ["10.0.0.1", "192.168.1.100"],
        "block_ports": [23, 445],
        "allow_protocols": ["TCP", "UDP"],
        "custom_rules": ["iptables -A INPUT -s 10.0.0.1 -j DROP"],
    }


# ---------------------------------------------------------------------------
# Tests for load_rules()
# ---------------------------------------------------------------------------

class TestLoadRules:
    def test_returns_defaults_when_no_file(self, tmp_rules_file):
        """When rules.json does not exist, return the default structure."""
        rules = Firewall.load_rules()
        assert rules == {
            "block_ips": [],
            "block_ports": [],
            "allow_protocols": [],
            "custom_rules": [],
        }

    def test_loads_existing_file(self, tmp_rules_file, sample_rules):
        """When rules.json exists, its contents are returned."""
        tmp_rules_file.write_text(json.dumps(sample_rules))
        rules = Firewall.load_rules()
        assert rules == sample_rules

    def test_fills_missing_keys(self, tmp_rules_file):
        """Missing keys in the JSON file are filled with empty-list defaults."""
        partial = {"block_ips": ["1.2.3.4"]}
        tmp_rules_file.write_text(json.dumps(partial))
        rules = Firewall.load_rules()
        assert rules["block_ips"] == ["1.2.3.4"]
        assert rules["block_ports"] == []
        assert rules["allow_protocols"] == []
        assert rules["custom_rules"] == []

    def test_preserves_extra_keys(self, tmp_rules_file):
        """Extra keys already in the file are preserved."""
        data = {
            "block_ips": [],
            "block_ports": [],
            "allow_protocols": [],
            "custom_rules": [],
            "extra_key": "should_remain",
        }
        tmp_rules_file.write_text(json.dumps(data))
        rules = Firewall.load_rules()
        assert rules["extra_key"] == "should_remain"


# ---------------------------------------------------------------------------
# Tests for save_rules()
# ---------------------------------------------------------------------------

class TestSaveRules:
    def test_creates_file(self, tmp_rules_file, sample_rules):
        """save_rules creates rules.json with proper JSON content."""
        Firewall.save_rules(sample_rules)
        assert tmp_rules_file.exists()
        saved = json.loads(tmp_rules_file.read_text())
        assert saved == sample_rules

    def test_overwrites_existing(self, tmp_rules_file, sample_rules):
        """Calling save_rules twice overwrites the previous content."""
        Firewall.save_rules({"block_ips": ["old"]})
        Firewall.save_rules(sample_rules)
        saved = json.loads(tmp_rules_file.read_text())
        assert saved == sample_rules

    def test_roundtrip(self, tmp_rules_file, sample_rules):
        """Data survives a save → load roundtrip."""
        Firewall.save_rules(sample_rules)
        loaded = Firewall.load_rules()
        assert loaded == sample_rules


# ---------------------------------------------------------------------------
# Tests for is_blocked()
# ---------------------------------------------------------------------------

class TestIsBlocked:
    @pytest.fixture
    def rules(self):
        return {
            "block_ips": ["10.0.0.1"],
            "block_ports": [8080],
            "allow_protocols": ["TCP", "UDP"],
            "custom_rules": [],
        }

    def _make_tcp_packet(self, src_ip="192.168.1.1", dst_ip="192.168.1.2",
                         sport=12345, dport=80):
        return IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport)

    def _make_udp_packet(self, src_ip="192.168.1.1", dst_ip="192.168.1.2",
                         sport=12345, dport=53):
        return IP(src=src_ip, dst=dst_ip) / UDP(sport=sport, dport=dport)

    # --- IP blocking ---

    def test_blocks_ip(self, rules):
        pkt = self._make_tcp_packet(src_ip="10.0.0.1")
        result = Firewall.is_blocked(pkt, rules)
        assert result is not None
        assert "Blocked IP" in result
        assert "10.0.0.1" in result

    def test_allows_unlisted_ip(self, rules):
        pkt = self._make_tcp_packet(src_ip="10.0.0.2")
        result = Firewall.is_blocked(pkt, rules)
        assert result is None

    # --- Port blocking ---

    def test_blocks_tcp_src_port(self, rules):
        pkt = self._make_tcp_packet(sport=8080, dport=80)
        result = Firewall.is_blocked(pkt, rules)
        assert result is not None
        assert "Blocked Port" in result

    def test_blocks_tcp_dst_port(self, rules):
        pkt = self._make_tcp_packet(sport=12345, dport=8080)
        result = Firewall.is_blocked(pkt, rules)
        assert result is not None
        assert "Blocked Port" in result

    def test_blocks_udp_src_port(self, rules):
        pkt = self._make_udp_packet(sport=8080, dport=53)
        result = Firewall.is_blocked(pkt, rules)
        assert result is not None
        assert "Blocked Port" in result

    def test_blocks_udp_dst_port(self, rules):
        pkt = self._make_udp_packet(sport=12345, dport=8080)
        result = Firewall.is_blocked(pkt, rules)
        assert result is not None
        assert "Blocked Port" in result

    def test_allows_unlisted_port(self, rules):
        pkt = self._make_tcp_packet(sport=12345, dport=80)
        result = Firewall.is_blocked(pkt, rules)
        assert result is None

    # --- Protocol filtering ---

    def test_blocks_tcp_when_not_allowed(self):
        rules = {
            "block_ips": [],
            "block_ports": [],
            "allow_protocols": ["UDP"],  # TCP not allowed
            "custom_rules": [],
        }
        pkt = self._make_tcp_packet()
        result = Firewall.is_blocked(pkt, rules)
        assert result == "TCP is not allowed"

    def test_blocks_udp_when_not_allowed(self):
        rules = {
            "block_ips": [],
            "block_ports": [],
            "allow_protocols": ["TCP"],  # UDP not allowed
            "custom_rules": [],
        }
        pkt = self._make_udp_packet()
        result = Firewall.is_blocked(pkt, rules)
        assert result == "UDP is not allowed"

    def test_allows_tcp_when_allowed(self, rules):
        pkt = self._make_tcp_packet()
        result = Firewall.is_blocked(pkt, rules)
        assert result is None

    def test_allows_udp_when_allowed(self, rules):
        pkt = self._make_udp_packet()
        result = Firewall.is_blocked(pkt, rules)
        assert result is None

    # --- IP-only packet (no TCP/UDP layer) ---

    def test_ip_only_packet_no_port_block(self):
        rules = {
            "block_ips": [],
            "block_ports": [80],
            "allow_protocols": [],
            "custom_rules": [],
        }
        pkt = IP(src="1.2.3.4", dst="5.6.7.8")
        result = Firewall.is_blocked(pkt, rules)
        assert result is None

    def test_ip_only_packet_blocked_ip(self):
        rules = {
            "block_ips": ["1.2.3.4"],
            "block_ports": [],
            "allow_protocols": [],
            "custom_rules": [],
        }
        pkt = IP(src="1.2.3.4", dst="5.6.7.8")
        result = Firewall.is_blocked(pkt, rules)
        assert result is not None
        assert "Blocked IP" in result

    # --- Non-IP packet ---

    def test_non_ip_packet_returns_none(self, rules):
        pkt = Ether()
        result = Firewall.is_blocked(pkt, rules)
        assert result is None

    # --- Priority: IP block checked before port block ---

    def test_ip_block_takes_priority_over_port(self):
        rules = {
            "block_ips": ["10.0.0.1"],
            "block_ports": [80],
            "allow_protocols": ["TCP"],
            "custom_rules": [],
        }
        pkt = IP(src="10.0.0.1", dst="5.6.7.8") / TCP(sport=80, dport=80)
        result = Firewall.is_blocked(pkt, rules)
        assert "Blocked IP" in result


# ---------------------------------------------------------------------------
# Tests for apply_rule()
# ---------------------------------------------------------------------------

class TestApplyRule:
    @patch("Firewall.messagebox")
    @patch("Firewall.subprocess.run")
    def test_success(self, mock_run, mock_msgbox):
        Firewall.apply_rule("iptables -A INPUT -s 10.0.0.1 -j DROP")
        mock_run.assert_called_once_with(
            ["sudo", "iptables", "-A", "INPUT", "-s", "10.0.0.1", "-j", "DROP"],
            check=True,
        )
        mock_msgbox.showinfo.assert_called_once()

    @patch("Firewall.messagebox")
    @patch("Firewall.subprocess.run", side_effect=subprocess.CalledProcessError(1, "cmd"))
    def test_failure(self, mock_run, mock_msgbox):
        Firewall.apply_rule("iptables -A INVALID")
        mock_msgbox.showerror.assert_called_once()


# ---------------------------------------------------------------------------
# Tests for log_block()
# ---------------------------------------------------------------------------

class TestLogBlock:
    def test_logs_reason_and_summary(self, caplog):
        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP()
        reason = "Blocked IP : 10.0.0.1"
        with caplog.at_level(logging.INFO):
            Firewall.log_block(reason, pkt)
        assert any("Blocked IP" in r.message for r in caplog.records)


# ---------------------------------------------------------------------------
# Tests for enforce_iptables_block()
# ---------------------------------------------------------------------------

class TestEnforceIptablesBlock:
    @patch("Firewall.subprocess.call")
    def test_calls_iptables(self, mock_call):
        Firewall.enforce_iptables_block("10.0.0.1")
        mock_call.assert_called_once_with(
            ["sudo", "iptables", "-A", "INPUT", "-s", "10.0.0.1", "-j", "DROP"]
        )


# ---------------------------------------------------------------------------
# Tests for packet_handler()
# ---------------------------------------------------------------------------

class TestPacketHandler:
    @patch("Firewall.load_rules")
    @patch("Firewall.log_block")
    def test_blocked_packet_is_logged(self, mock_log, mock_load):
        mock_load.return_value = {
            "block_ips": ["10.0.0.1"],
            "block_ports": [],
            "allow_protocols": ["TCP"],
            "custom_rules": [],
        }
        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP()
        Firewall.packet_handler(pkt)
        mock_log.assert_called_once()
        reason_arg = mock_log.call_args[0][0]
        assert "Blocked IP" in reason_arg

    @patch("Firewall.load_rules")
    @patch("Firewall.log_block")
    def test_allowed_packet_not_logged(self, mock_log, mock_load):
        mock_load.return_value = {
            "block_ips": [],
            "block_ports": [],
            "allow_protocols": ["TCP"],
            "custom_rules": [],
        }
        pkt = IP(src="1.2.3.4", dst="5.6.7.8") / TCP()
        Firewall.packet_handler(pkt)
        mock_log.assert_not_called()


# ---------------------------------------------------------------------------
# Tests for start_sniffing() – only test the PermissionError path
# ---------------------------------------------------------------------------

class TestStartSniffing:
    @patch("Firewall.sniff", side_effect=PermissionError)
    def test_exits_on_permission_error(self, mock_sniff):
        with pytest.raises(SystemExit):
            Firewall.start_sniffing()
