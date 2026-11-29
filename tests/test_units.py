"""Checks on the systemd unit files that unit tests can make without systemd."""

from __future__ import annotations

from pathlib import Path

import pytest

from netwatch import config, telegram

UNITS = Path(__file__).resolve().parent.parent / "deploy" / "systemd"


def _settings(unit: str) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    for line in (UNITS / unit).read_text().splitlines():
        if "=" in line and not line.lstrip().startswith(("#", ";")):
            key, _, value = line.partition("=")
            values.setdefault(key.strip(), []).append(value.strip())
    return values


# Services that run journalctl to follow a log.
JOURNAL_READERS = ("netwatch-dns.service", "netwatch-auth.service")


@pytest.mark.parametrize("unit", JOURNAL_READERS)
def test_journal_readers_can_read_the_boot_id(unit: str) -> None:
    # Regression: with ProcSubset=pid, /proc/sys is hidden and journalctl fails at start with
    # "Failed to get boot ID: No such file or directory", so netwatch-dns never ran on the VM.
    assert "ProcSubset" not in _settings(unit)


@pytest.mark.parametrize("unit", JOURNAL_READERS)
def test_journal_readers_are_in_the_journal_group_and_offline(unit: str) -> None:
    settings = _settings(unit)
    assert settings["SupplementaryGroups"] == ["systemd-journal"]
    assert settings["PrivateNetwork"] == ["yes"]
    assert settings["User"] == ["netwatch"]


# The only capability any service gets.
CAPABILITIES = {"netwatch-discovery.service": "CAP_NET_RAW"}


def test_every_service_runs_as_netwatch_with_only_the_capability_it_needs() -> None:
    units = sorted(UNITS.glob("netwatch-*.service"))
    assert len(units) == 6
    for unit in units:
        settings = _settings(unit.name)
        expected = CAPABILITIES.get(unit.name, "")
        assert settings["User"] == ["netwatch"], unit.name
        assert settings["CapabilityBoundingSet"] == [expected], unit.name
        assert settings["AmbientCapabilities"] == [expected], unit.name
        assert settings["NoNewPrivileges"] == ["yes"], unit.name


def test_scanner_reaches_the_lan_with_raw_frames_only() -> None:
    settings = _settings("netwatch-discovery.service")
    # PrivateNetwork would hide the LAN interface; PrivateUsers would void CAP_NET_RAW on it.
    assert "PrivateNetwork" not in settings
    assert "PrivateUsers" not in settings
    assert settings["RestrictAddressFamilies"] == ["AF_PACKET AF_INET AF_UNIX"]
    assert settings["IPAddressDeny"] == ["any"]
    assert "IPAddressAllow" not in settings


def test_scan_timer_runs_every_five_minutes() -> None:
    settings = _settings("netwatch-discovery.timer")
    assert settings["OnCalendar"] == ["*:0/5"]
    assert settings["WantedBy"] == ["timers.target"]


def test_blocklist_catches_up_soon_after_a_boot() -> None:
    # Regression: with RandomizedDelaySec=1h the catch-up run after a boot waited up to an hour
    # (on 29 Nov 2026 it was due 15 minutes after the VM started), so a host that runs for less
    # than that at a time never updated its blocklist.
    settings = _settings("netwatch-blocklist.timer")
    assert settings["OnCalendar"] == ["daily"]
    assert settings["Persistent"] == ["true"]
    assert settings["RandomizedDelaySec"] == ["10min"]


def test_metrics_writer_has_no_network_and_writes_where_node_exporter_reads() -> None:
    settings = _settings("netwatch-metrics.service")
    assert settings["PrivateNetwork"] == ["yes"]
    assert settings["RestrictAddressFamilies"] == ["AF_UNIX"]
    output = settings["ExecStart"][0].split("--output ")[1]
    assert Path(output).parent.as_posix() == settings["ReadWritePaths"][0]
    dropin = (UNITS / "prometheus-node-exporter.service.d" / "netwatch.conf.in").read_text()
    assert f"--collector.textfile.directory={settings['ReadWritePaths'][0]} " in dropin


def test_node_exporter_dropin_replaces_the_command_and_listens_on_one_address() -> None:
    dropin = (UNITS / "prometheus-node-exporter.service.d" / "netwatch.conf.in").read_text()
    lines = [line for line in dropin.splitlines() if not line.startswith("#")]
    # An empty ExecStart= first: a drop-in adds to a service's commands unless it resets them.
    assert lines[lines.index("[Service]") + 1] == "ExecStart="
    assert "--web.listen-address=@LISTEN@:9100" in dropin
    # Backslash escapes in ExecStart are unescaped by systemd; the regex must not rely on them.
    unit_include = next(line for line in lines if "unit-include" in line)
    assert "\\" not in unit_include.rstrip(" \\")


def test_node_exporter_can_read_the_clock_sync_state() -> None:
    # Regression: ProtectClock=yes made the timex collector fail silently (EPERM on adjtimex),
    # so node_timex_sync_status and the clock offset were missing.
    dropin = (UNITS / "prometheus-node-exporter.service.d" / "netwatch.conf.in").read_text()
    settings = [line.split("=")[0] for line in dropin.splitlines() if not line.startswith("#")]
    assert "ProtectClock" not in settings
    assert "CapabilityBoundingSet=" in dropin.splitlines()


def test_node_exporter_waits_for_its_address_and_keeps_retrying() -> None:
    # Regression: after a reboot of the VM, node_exporter started at 11:05:13, four seconds before
    # DHCP gave eth0 its address. Binding the LAN address failed five times in under half a second
    # ("cannot assign requested address"), systemd's start limit stopped the restarts, and the
    # host's metrics stayed down until someone restarted it by hand. NetwatchDown caught it.
    dropin = (UNITS / "prometheus-node-exporter.service.d" / "netwatch.conf.in").read_text()
    lines = [line.strip() for line in dropin.splitlines() if not line.startswith("#")]
    assert "Wants=network-online.target" in lines
    assert "After=network-online.target" in lines
    restart = next(line for line in lines if line.startswith("RestartSec="))
    # Five restarts must take longer than the default 10 s start-limit window.
    assert 5 * int(restart.removeprefix("RestartSec=").removesuffix("s")) > 10


def test_notifier_gets_the_token_as_a_credential_and_only_web_sockets() -> None:
    settings = _settings("netwatch-notify.service")
    # The token comes from a root-only file through systemd, not from netwatch.env (which every
    # service reads) or an environment variable (which child processes inherit).
    assert settings["LoadCredential"] == ["telegram-bot-token:/etc/netwatch/telegram-bot-token"]
    assert settings["RestrictAddressFamilies"] == ["AF_UNIX AF_INET AF_INET6"]
    assert "SupplementaryGroups" not in settings  # no journal access
    assert settings["Wants"] == ["network-online.target"]
    assert settings["After"] == ["network-online.target"]


def test_the_token_file_name_matches_the_code() -> None:
    credential, _, path = _settings("netwatch-notify.service")["LoadCredential"][0].partition(":")
    assert credential == telegram.CREDENTIAL_NAME
    assert path == config.DEFAULT_TELEGRAM_TOKEN_FILE
    install = (UNITS.parent / "install.sh").read_text()
    assert "TOKEN_FILE=$CONF_DIR/telegram-bot-token" in install


def test_dnsmasq_dropin_skips_the_resolvconf_hooks_both_ways() -> None:
    # Found in the v0.6.0 audit: DNSMASQ_EXCEPT=lo makes Ubuntu's start hook skip registering
    # 127.0.0.1 as the host's resolver, but the stop hook ignores it and runs
    # `resolvconf -d lo.dnsmasq` anyway, which systemd-resolved answers with a warning in the
    # journal ("Failed to revert interface configuration: Link lo is loopback device").
    settings = _settings("dnsmasq.service.d/netwatch.conf")
    assert settings["Environment"] == ["DNSMASQ_EXCEPT=lo"]
    assert settings["ExecStop"] == [""]  # reset: no stop hook; systemd still sends SIGTERM
