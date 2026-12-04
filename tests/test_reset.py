"""`fw-agent reset`: switch off, then delete the records, as a new install leaves the gateway."""
import os
import shutil
import stat
from pathlib import Path

import pytest
import yaml

from fwagent import cli
from fwagent.config import load_config, parse_config
from fwagent.engine import Engine, EngineError, System
from fwagent.policy import Store
from fwagent.web import render_overview

YT = {"op": "add_rule", "rule": {"id": "youtube", "title": "YouTube", "service": "youtube"}}
NTP = {"op": "add_rule", "rule": {"id": "ntp-global", "title": "NTP to ntp.global.net",
                                   "domains": ["ntp.global.net"], "protocol": "udp", "ports": [123]}}
CLEAN = [".lock", "backups", "proposals"]  # what a records folder holds on a new install


def raw_config(tmp_path):
    return {
        "network": {"wan_interface": "eth0", "lan_interface": "eth1", "lan_address": "192.168.10.1/24",
                    "dhcp_range": {"start": "192.168.10.100", "end": "192.168.10.200"}},
        "paths": {"state_dir": str(tmp_path / "state"), "nft_file": str(tmp_path / "fw.nft"),
                  "dnsmasq_file": str(tmp_path / "dnsmasq.d" / "fwagent.conf")},
    }


@pytest.fixture
def cfg(tmp_path):
    return parse_config(raw_config(tmp_path))


@pytest.fixture
def cfg_file(tmp_path):
    f = tmp_path / "etc" / "config.yaml"
    f.parent.mkdir()
    f.write_text(yaml.safe_dump(raw_config(tmp_path)))
    return f


def own_log(engine, tmp_path):
    """Never let a test near the real DNS log."""
    (tmp_path / "log").mkdir(exist_ok=True)
    engine.dns_log = tmp_path / "log" / "fwagent-dns.log"
    return engine


@pytest.fixture
def engine(cfg, tmp_path):
    return own_log(Engine(cfg, Store(cfg.state_dir), System(dry_run=True)), tmp_path)


def real_engine(cfg_file, tmp_path):
    config = load_config(cfg_file)
    return own_log(Engine(config, Store(config.state_dir), System(dry_run=True), config_path=cfg_file), tmp_path)


def switched_on(engine):
    _, nonce = engine.activate_initial()
    assert engine.confirm_initial(nonce)


def with_a_rule(engine):
    p = engine.propose([NTP], "allow time sync")
    engine.apply(p["id"], "tester", rollback=False)


def left_in(folder):
    return sorted(p.name for p in Path(folder).iterdir())


# ---------------------------------------------------------------- what a reset leaves
def test_reset_leaves_the_gateway_as_installed(engine, cfg):
    switched_on(engine); with_a_rule(engine)
    nft = Path(cfg.nft_path)
    nft.with_name(nft.name + ".new").write_text("left over from a check")
    nft.with_name(".dnsmasq-staged.conf").write_text("left over from a check")
    engine.reset()
    state = Path(cfg.state_dir)
    assert left_in(state) == CLEAN
    assert left_in(state / "backups") == [] and left_in(state / "proposals") == []
    assert not nft.exists() and not Path(cfg.dnsmasq_path).exists()
    assert not nft.with_name(nft.name + ".new").exists() and not nft.with_name(".dnsmasq-staged.conf").exists()
    assert not engine.is_activated() and not engine.reset_unfinished()
    assert engine.store.history() == [] and engine.policy().rules == []
    assert ["systemctl", "disable", "--now", "dnsmasq"] in engine.sys.log
    assert engine.status()["reset_unfinished"] is False


def test_after_a_reset_the_gateway_switches_on_and_takes_changes(engine):
    switched_on(engine); with_a_rule(engine); engine.reset()
    switched_on(engine)
    assert engine.is_activated() and engine.policy().rules == []
    with_a_rule(engine)
    assert [r.id for r in engine.policy().rules] == ["ntp-global"] and len(engine.store.history()) == 1


def test_reset_keeps_the_two_folders_running_programs_write_into(engine, cfg):
    """The status page and a connected assistant hold the folder open: it must never vanish."""
    switched_on(engine); with_a_rule(engine)
    state = Path(cfg.state_dir)
    before = {n: (state / n).stat().st_ino for n in ("proposals", "backups")}
    engine.reset()
    assert {n: (state / n).stat().st_ino for n in ("proposals", "backups")} == before


def test_reset_on_a_gateway_never_switched_on_is_quiet(engine, cfg):
    engine.reset()
    assert left_in(cfg.state_dir) == CLEAN
    engine.reset()  # and again, with nothing there at all
    assert left_in(cfg.state_dir) == CLEAN


def test_reset_removes_a_link_without_touching_what_it_points_at(engine, cfg, tmp_path):
    switched_on(engine)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("mine")
    (Path(cfg.state_dir) / "backups" / "link-to-folder").symlink_to(outside, target_is_directory=True)
    (Path(cfg.state_dir) / "proposals" / "link-to-file").symlink_to(outside / "keep.txt")
    engine.reset()
    assert (outside / "keep.txt").read_text() == "mine"
    assert left_in(cfg.state_dir) == CLEAN


def test_reset_empties_the_dns_log_and_deletes_its_older_copies(engine):
    switched_on(engine)
    log = engine.dns_log
    log.write_text("query example.com\n")
    os.chmod(log, 0o640)
    (log.parent / "fwagent-dns.log.1").write_text("old")
    (log.parent / "fwagent-dns.log.2.gz").write_text("older")
    (log.parent / "fwagent-dns.logbook").write_text("not ours")
    engine.reset()
    assert log.exists() and log.stat().st_size == 0 and stat.S_IMODE(log.stat().st_mode) == 0o640
    assert left_in(log.parent) == ["fwagent-dns.log", "fwagent-dns.logbook"]


def test_a_dry_run_engine_never_empties_the_real_dns_log(cfg, tmp_path, monkeypatch):
    """Even an engine nobody pointed elsewhere: a dry run leaves the real log alone."""
    real = tmp_path / "real.log"
    real.write_text("keep me")
    monkeypatch.setattr(Engine, "dns_log", real)
    eng = Engine(cfg, Store(cfg.state_dir), System(dry_run=True))
    eng.reset()
    assert real.read_text() == "keep me"


def test_reset_uses_the_recorded_file_locations_not_the_current_config(engine, cfg, tmp_path):
    switched_on(engine)
    old_nft, old_dns = Path(cfg.nft_path), Path(cfg.dnsmasq_path)
    assert old_nft.exists() and old_dns.exists()
    engine.config.nft_path = tmp_path / "elsewhere.nft"   # config.yaml edited after the switch-on
    engine.config.dnsmasq_path = tmp_path / "elsewhere.d" / "fwagent.conf"
    engine.reset()
    assert not old_nft.exists() and not old_dns.exists()


def test_a_gateway_that_needs_repair_can_be_reset(engine, cfg):
    switched_on(engine); with_a_rule(engine)
    engine.store.update_history(engine.store.history()[0]["id"], status="needs_repair")
    assert engine.needs_repair()
    engine.reset()
    assert engine.needs_repair() == [] and left_in(cfg.state_dir) == CLEAN


# ---------------------------------------------------------------- refusals
@pytest.mark.parametrize("waiting", ["change", "switch-on"])
def test_reset_refuses_while_something_waits_for_confirmation(engine, cfg, waiting):
    if waiting == "switch-on":
        engine.activate_initial()
    else:
        switched_on(engine)
        p = engine.propose([NTP], "ntp")
        engine.apply(p["id"], "tester", rollback=True)
    before = left_in(cfg.state_dir)
    with pytest.raises(EngineError, match="waiting for confirmation"):
        engine.reset()
    assert left_in(cfg.state_dir) == before and not engine.reset_unfinished()


def test_reset_deletes_nothing_when_routing_cannot_be_stopped(engine, cfg, monkeypatch):
    switched_on(engine); with_a_rule(engine)
    before = left_in(cfg.state_dir)

    def boom(on):
        raise EngineError("sysctl failed")
    monkeypatch.setattr(engine, "_forwarding", boom)
    with pytest.raises(EngineError, match="left ON"):
        engine.reset()
    assert left_in(cfg.state_dir) == before and Path(cfg.nft_path).exists()
    assert engine.is_activated() and not engine.reset_unfinished()


@pytest.mark.parametrize("kept", ["config", "env", "cert", "key"])
def test_reset_refuses_a_records_folder_that_holds_something_it_must_keep(cfg, tmp_path, kept):
    state = Path(cfg.state_dir)
    state.mkdir(parents=True)
    inside = state / "keep-me"
    inside.write_text("x")
    config_path = tmp_path / "etc" / "config.yaml"
    if kept == "config":
        config_path = inside
    elif kept == "env":  # config.yaml is outside, but the API key file beside it lives in the folder
        config_path.parent.mkdir()
        (state / "the-key").write_text("KEY=1")
        (config_path.parent / "env").symlink_to(state / "the-key")
        inside = state / "the-key"
    elif kept == "cert":
        cfg.tls_cert_path = inside
    else:
        cfg.tls_key_path = state / "tls" / "key.pem"
    eng = own_log(Engine(cfg, Store(cfg.state_dir), System(dry_run=True), config_path=config_path), tmp_path)
    switched_on(eng)
    with pytest.raises(EngineError, match="records folder"):
        eng.reset()
    assert eng.is_activated() and inside.exists() and not eng.reset_unfinished()


def test_reset_refuses_a_kept_file_reached_through_a_link_in_the_records_folder(cfg, tmp_path):
    state = Path(cfg.state_dir)
    state.mkdir(parents=True)
    real_tls = tmp_path / "etc" / "tls"
    real_tls.mkdir(parents=True)
    (real_tls / "cert.pem").write_text("cert")
    (state / "tls").symlink_to(real_tls, target_is_directory=True)
    cfg.tls_cert_path = state / "tls" / "cert.pem"   # deleting the link would lose the certificate's address
    eng = own_log(Engine(cfg, Store(cfg.state_dir), System(dry_run=True)), tmp_path)
    switched_on(eng)
    with pytest.raises(EngineError, match="records folder"):
        eng.reset()
    assert eng.is_activated() and (state / "tls" / "cert.pem").read_text() == "cert"


def test_reset_refuses_a_records_folder_that_holds_the_lease_list(cfg, tmp_path):
    state = Path(cfg.state_dir)
    state.mkdir(parents=True)
    eng = own_log(Engine(cfg, Store(cfg.state_dir), System(dry_run=True)), tmp_path)
    eng.lease_file = state / "dnsmasq.leases"
    eng.lease_file.write_text("a lease")
    switched_on(eng)
    with pytest.raises(EngineError, match="records folder"):
        eng.reset()
    assert eng.is_activated() and eng.lease_file.read_text() == "a lease"


def test_reset_refuses_a_records_folder_shared_with_something_else(engine, cfg):
    """A records folder pointed at a shared place: a reset would delete the neighbours."""
    switched_on(engine); with_a_rule(engine)
    state = Path(cfg.state_dir)
    (state / "someone-elses.db").write_text("not ours")
    (state / "another-program").mkdir()
    before = left_in(state)
    with pytest.raises(EngineError, match="another-program.*someone-elses.db"):
        engine.reset()
    assert left_in(state) == before and engine.is_activated() and not engine.reset_unfinished()
    (state / "someone-elses.db").unlink()
    (state / "another-program").rmdir()
    (state / ".policy.json.tmp4242").write_text("left by a write that was cut off")   # ours: goes with the rest
    engine.reset()
    assert left_in(state) == CLEAN


@pytest.mark.parametrize("which", ["proposals", "backups"])
def test_reset_never_empties_a_folder_that_proposals_or_backups_link_to(engine, cfg, tmp_path, which):
    switched_on(engine); with_a_rule(engine)
    outside = tmp_path / "outside"
    (outside / "sub").mkdir(parents=True)
    (outside / "a.txt").write_text("mine")
    (outside / "sub" / "b").write_text("mine too")
    folder = Path(cfg.state_dir) / which
    shutil.rmtree(folder)
    folder.symlink_to(outside, target_is_directory=True)
    engine.reset()
    assert (outside / "a.txt").read_text() == "mine" and (outside / "sub" / "b").read_text() == "mine too"
    assert folder.is_dir() and not folder.is_symlink() and left_in(cfg.state_dir) == CLEAN


def test_reset_gets_past_a_backups_entry_that_is_not_a_folder(engine, cfg, tmp_path):
    switched_on(engine)
    target = tmp_path / "a-file"
    target.write_text("mine")
    folder = Path(cfg.state_dir) / "backups"
    shutil.rmtree(folder)
    folder.symlink_to(target)
    engine.reset()
    assert target.read_text() == "mine" and folder.is_dir() and not folder.is_symlink()
    assert not engine.reset_unfinished()


def test_a_reset_that_cannot_record_itself_says_so_plainly(engine, cfg, monkeypatch):
    switched_on(engine); with_a_rule(engine)
    from fwagent import engine as engine_module
    real = engine_module.atomic_write

    def full_disk(path, text):
        if Path(path).name == "reset-pending":
            raise OSError(28, "No space left on device", str(path))
        return real(path, text)
    monkeypatch.setattr(engine_module, "atomic_write", full_disk)
    with pytest.raises(EngineError, match="fw-agent reset"):
        engine.reset()
    assert (Path(cfg.state_dir) / "history.jsonl").exists()   # nothing was deleted


# ---------------------------------------------------------------- a reset that is cut short
def cut_short(engine, monkeypatch):
    """A reset that dies while deleting: the disk goes away under it."""
    def gone(*a, **k):
        raise OSError("disk went away")
    with monkeypatch.context() as m:
        m.setattr(shutil, "rmtree", gone)
        with pytest.raises(EngineError, match="fw-agent reset"):
            engine.reset()


def test_a_reset_cut_short_blocks_switching_on_until_it_is_finished(engine, cfg, monkeypatch):
    switched_on(engine); with_a_rule(engine)
    proposal = engine.propose([YT], "another")
    cut_short(engine, monkeypatch)
    state = Path(cfg.state_dir)
    assert engine.reset_unfinished() and engine.status()["reset_unfinished"] is True
    assert not (state / "policy.json").exists()  # settings go first
    assert not engine.is_activated()
    with pytest.raises(EngineError, match="reset"):
        engine.activate_initial()
    with pytest.raises(EngineError, match="reset"):
        engine.apply(proposal["id"], "tester", rollback=False)
    engine.reset()  # running it again finishes the job
    assert left_in(state) == CLEAN and not engine.reset_unfinished()
    switched_on(engine)


def test_a_finished_reset_remembers_where_the_files_were(engine, cfg, tmp_path, monkeypatch):
    """Cut short after the record of file locations is gone: the marker still knows them."""
    switched_on(engine); with_a_rule(engine)
    old_nft, old_dns = Path(cfg.nft_path), Path(cfg.dnsmasq_path)
    real_unlink = Path.unlink

    def no_rules_file_delete(self, *a, **k):
        if self == old_nft:
            raise OSError("read-only for a moment")
        return real_unlink(self, *a, **k)
    with monkeypatch.context() as m:
        m.setattr(Path, "unlink", no_rules_file_delete)
        with pytest.raises(EngineError, match="fw-agent reset"):
            engine.reset()
    assert engine.reset_unfinished() and old_nft.exists()
    (Path(cfg.state_dir) / "active-paths.json").unlink(missing_ok=True)
    engine.config.nft_path = tmp_path / "elsewhere.nft"
    engine.reset()
    assert not old_nft.exists() and not old_dns.exists() and not engine.reset_unfinished()


def test_recovery_and_boot_leave_an_unfinished_reset_alone(engine, cfg, monkeypatch):
    switched_on(engine); with_a_rule(engine)
    cut_short(engine, monkeypatch)
    seen = len(engine.sys.log)
    engine.recover_expired()
    engine.boot_recover()
    later = engine.sys.log[seen:]
    assert not any(c[:2] == ["nft", "-f"] for c in later)
    assert not any("net.ipv4.ip_forward=1" in " ".join(c) for c in later)
    assert engine.reset_unfinished() and not engine.is_activated()


# ---------------------------------------------------------------- the DNS and DHCP service
class Answers(System):
    """A machine that only answers questions about the DNS and DHCP service."""

    def __init__(self, active, enabled):
        super().__init__(dry_run=False)
        self.answers = {"is-active": active, "is-enabled": enabled}

    def run(self, cmd, check=True, input=None, mutating=True):
        self.log.append(cmd)
        return self.answers.get(cmd[1], "") + "\n" if cmd[0] == "systemctl" else ""


@pytest.mark.parametrize("active,enabled,problem", [
    ("inactive", "disabled", False), ("failed", "masked", False), ("inactive", "not-found", False),
    ("active", "disabled", True), ("inactive", "enabled", True), ("activating", "disabled", True),
    ("", "", True),  # no answer at all is not "off"
])
def test_the_dns_service_must_be_seen_to_be_off(cfg, active, enabled, problem):
    eng = Engine(cfg, Store(cfg.state_dir), Answers(active, enabled))
    said = eng._dns_service_problem()
    assert bool(said) is problem
    if enabled == "enabled":
        assert "systemctl mask dnsmasq" in said   # a way out when it cannot be disabled


def test_reset_keeps_the_dns_settings_file_while_the_service_is_still_on(engine, cfg, monkeypatch):
    """Without its settings file the service would start with defaults that answer on the WAN port."""
    switched_on(engine); with_a_rule(engine)
    monkeypatch.setattr(engine, "_dns_service_problem", lambda: "it is still running")
    with pytest.raises(EngineError, match="still running"):
        engine.reset()
    assert Path(cfg.dnsmasq_path).exists() and engine.reset_unfinished() and not engine.is_activated()
    monkeypatch.undo()
    engine.reset()
    assert not Path(cfg.dnsmasq_path).exists() and not engine.reset_unfinished()


# ---------------------------------------------------------------- the command
def test_the_reset_command_needs_the_whole_word(cfg_file, tmp_path, monkeypatch, capsys):
    eng = real_engine(cfg_file, tmp_path)
    switched_on(eng); with_a_rule(eng)
    monkeypatch.setattr(cli, "make_engine", lambda args: eng)
    for answer in ("", "yes", "y"):
        monkeypatch.setattr("builtins.input", lambda *_, a=answer: a)
        assert cli.main(["--config", str(cfg_file), "reset"]) == 1
        assert eng.is_activated() and len(eng.store.history()) == 1
    assert "Nothing was changed." in capsys.readouterr().out
    monkeypatch.setattr("builtins.input", lambda *_: "reset")
    assert cli.main(["--config", str(cfg_file), "reset"]) == 0
    out = capsys.readouterr().out
    assert "API key" in out and "cannot be undone" in out  # (the stand-in machine is a dry run, so it ends with the dry-run line)
    assert not eng.is_activated() and eng.store.history() == []


def test_the_reset_command_with_no_keyboard_changes_nothing(cfg_file, tmp_path, monkeypatch):
    eng = real_engine(cfg_file, tmp_path)
    switched_on(eng)
    monkeypatch.setattr(cli, "make_engine", lambda args: eng)

    def eof(*_):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    assert cli.main(["--config", str(cfg_file), "reset"]) == 1 and eng.is_activated()


def test_the_reset_command_says_why_before_asking(cfg_file, tmp_path, monkeypatch, capsys):
    eng = real_engine(cfg_file, tmp_path)
    eng.activate_initial()  # a switch-on waiting for its answer
    monkeypatch.setattr(cli, "make_engine", lambda args: eng)

    def asked(*_):
        raise AssertionError("the question must not be asked")
    monkeypatch.setattr("builtins.input", asked)
    assert cli.main(["--config", str(cfg_file), "reset"]) == 1
    captured = capsys.readouterr()
    assert "waiting for confirmation" in captured.out + captured.err


def test_a_dry_run_reset_touches_nothing_real(cfg_file, tmp_path, monkeypatch, capsys):
    eng = real_engine(cfg_file, tmp_path)
    switched_on(eng); with_a_rule(eng)
    built = {}
    real_make = cli.make_engine
    monkeypatch.setattr(cli, "make_engine", lambda args: built.setdefault("e", real_make(args)))
    monkeypatch.setattr("builtins.input", lambda *_: "reset")
    assert cli.main(["--config", str(cfg_file), "--dry-run", "reset"]) == 0
    sandbox = built["e"]
    assert sandbox.dns_log != Engine.dns_log and sandbox.dns_log.parent == Path(sandbox.config.state_dir)
    assert eng.is_activated() and len(eng.store.history()) == 1 and Path(eng.config.nft_path).exists()
    assert "nothing on this gateway was changed" in capsys.readouterr().out


def test_status_and_the_page_say_when_a_reset_is_unfinished(engine, cfg, monkeypatch, capsys):
    switched_on(engine); with_a_rule(engine)
    cut_short(engine, monkeypatch)
    cli.cmd_status(engine, False)
    assert "Reset NOT finished" in capsys.readouterr().out
    page = render_overview(engine.status())
    assert "Reset not finished." in page and "fw-agent reset" in page
