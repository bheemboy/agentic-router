"""The admin.tunnel_account setting."""
from __future__ import annotations

import pytest

from fwagent.config import ConfigError

from test_review_fixes import make_cfg


def cfg_with(tmp_path, **admin):
    return make_cfg(tmp_path, admin=admin)[0]


def test_tunnel_account_is_off_unless_set(tmp_path):
    cfg = cfg_with(tmp_path)
    assert cfg.tunnel_account is None and cfg.tunnel_uid is None


def test_tunnel_account_is_read(tmp_path):
    assert cfg_with(tmp_path, tunnel_account="admin").tunnel_account == "admin"


@pytest.mark.parametrize("bad", ["root", "", "bad,name", "-x", "a b", 1001, ["admin"], True])
def test_bad_tunnel_account_is_refused(tmp_path, bad):
    with pytest.raises(ConfigError, match="admin.tunnel_account"):
        cfg_with(tmp_path, tunnel_account=bad)


def test_tunnel_uid_cannot_come_from_config_yaml(tmp_path):
    assert cfg_with(tmp_path, tunnel_account="admin", tunnel_uid=0).tunnel_uid is None
