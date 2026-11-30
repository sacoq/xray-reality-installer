# Weekly project audit — 2026-11-30

- **HEAD:** `6a22e16e2cd069e7188aa1d0395ecfbd2f988de3`
- **Baseline:** `ef43665b506e33e54c4844fee5fb75a0cd88cc9f`
- **AI provider:** `deterministic-only`
- **Tests exit code:** `1`

## Week-over-week change summary

```text
agent/agent.py                            | 148 ++++++++++++++++-
 agent/managed_egress.py                   |  61 +++++++
 agent/ru_block_history.py                 | 260 ++++++++++++++++++++++++++++++
 panel/agent_client.py                     |  12 ++
 panel/app.py                              |  38 +++++
 panel/static/app.js                       |  23 +++
 panel/templates/app.html                  |   3 +
 tests/test_managed_egress_preservation.py |  40 +++++
 tests/test_reality_port_firewall.py       | 120 ++++++++++++++
 tests/test_ru_block_history.py            | 153 ++++++++++++++++++
 10 files changed, 851 insertions(+), 7 deletions(-)
```

## Automated tests

```text
 line 9, in <module>
    from fastapi import HTTPException
ModuleNotFoundError: No module named 'fastapi'


======================================================================
ERROR: test_backups (unittest.loader._FailedTest.test_backups)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_backups
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_backups.py", line 13, in <module>
    from panel import backups
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/panel/backups.py", line 36, in <module>
    import httpx
ModuleNotFoundError: No module named 'httpx'


======================================================================
ERROR: test_bulk_provision (unittest.loader._FailedTest.test_bulk_provision)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_bulk_provision
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_bulk_provision.py", line 5, in <module>
    from sqlalchemy import create_engine, func, select
ModuleNotFoundError: No module named 'sqlalchemy'


======================================================================
ERROR: test_hysteria_hot_auth (unittest.loader._FailedTest.test_hysteria_hot_auth)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_hysteria_hot_auth
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_hysteria_hot_auth.py", line 9, in <module>
    from agent import agent
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/agent/agent.py", line 73, in <module>
    from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
ModuleNotFoundError: No module named 'fastapi'


======================================================================
ERROR: test_ip_region_routing (unittest.loader._FailedTest.test_ip_region_routing)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_ip_region_routing
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_ip_region_routing.py", line 1, in <module>
    from panel.ip_region import routing_capabilities
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/panel/ip_region.py", line 17, in <module>
    from sqlalchemy import select
ModuleNotFoundError: No module named 'sqlalchemy'


======================================================================
ERROR: test_live_accuracy (unittest.loader._FailedTest.test_live_accuracy)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_live_accuracy
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_live_accuracy.py", line 3, in <module>
    from agent import agent
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/agent/agent.py", line 73, in <module>
    from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
ModuleNotFoundError: No module named 'fastapi'


======================================================================
ERROR: test_node_alerts (unittest.loader._FailedTest.test_node_alerts)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_node_alerts
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_node_alerts.py", line 2, in <module>
    from panel.node_alerts import evaluate
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/panel/node_alerts.py", line 4, in <module>
    from . import audit
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/panel/audit.py", line 14, in <module>
    import httpx
ModuleNotFoundError: No module named 'httpx'


======================================================================
ERROR: test_node_wizard (unittest.loader._FailedTest.test_node_wizard)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_node_wizard
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_node_wizard.py", line 8, in <module>
    from sqlalchemy import create_engine, select
ModuleNotFoundError: No module named 'sqlalchemy'


======================================================================
ERROR: test_notification_preferences (unittest.loader._FailedTest.test_notification_preferences)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_notification_preferences
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_notification_preferences.py", line 2, in <module>
    from sqlalchemy import create_engine
ModuleNotFoundError: No module named 'sqlalchemy'


======================================================================
ERROR: test_origin_site (unittest.loader._FailedTest.test_origin_site)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_origin_site
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_origin_site.py", line 4, in <module>
    import pytest
ModuleNotFoundError: No module named 'pytest'


======================================================================
ERROR: test_protocol_subscriptions (unittest.loader._FailedTest.test_protocol_subscriptions)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_protocol_subscriptions
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_protocol_subscriptions.py", line 9, in <module>
    from panel.app import (
    ...<5 lines>...
    )
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/panel/app.py", line 59, in <module>
    import pyotp
ModuleNotFoundError: No module named 'pyotp'


======================================================================
ERROR: test_proxy_protocol_bridge (unittest.loader._FailedTest.test_proxy_protocol_bridge)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_proxy_protocol_bridge
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_proxy_protocol_bridge.py", line 5, in <module>
    from agent import agent
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/agent/agent.py", line 73, in <module>
    from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
ModuleNotFoundError: No module named 'fastapi'


======================================================================
ERROR: test_reality_port_firewall (unittest.loader._FailedTest.test_reality_port_firewall)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_reality_port_firewall
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_reality_port_firewall.py", line 9, in <module>
    from fastapi import HTTPException
ModuleNotFoundError: No module named 'fastapi'


======================================================================
ERROR: test_session_security (unittest.loader._FailedTest.test_session_security)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_session_security
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_session_security.py", line 8, in <module>
    from agent import agent
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/agent/agent.py", line 73, in <module>
    from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
ModuleNotFoundError: No module named 'fastapi'


======================================================================
ERROR: test_sni_endpoint_local_only (unittest.loader._FailedTest.test_sni_endpoint_local_only)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_sni_endpoint_local_only
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_sni_endpoint_local_only.py", line 9, in <module>
    from agent import agent
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/agent/agent.py", line 73, in <module>
    from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
ModuleNotFoundError: No module named 'fastapi'


======================================================================
ERROR: test_ssh_enrollment (unittest.loader._FailedTest.test_ssh_enrollment)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_ssh_enrollment
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_ssh_enrollment.py", line 4, in <module>
    from panel.ssh_enrollment import install_over_ssh
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/panel/ssh_enrollment.py", line 8, in <module>
    import paramiko
ModuleNotFoundError: No module named 'paramiko'


======================================================================
ERROR: test_sync_db_pool (unittest.loader._FailedTest.test_sync_db_pool)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_sync_db_pool
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_sync_db_pool.py", line 9, in <module>
    from sqlalchemy import create_engine, func, select
ModuleNotFoundError: No module named 'sqlalchemy'


======================================================================
ERROR: test_traffic_lifetime (unittest.loader._FailedTest.test_traffic_lifetime)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_traffic_lifetime
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_traffic_lifetime.py", line 2, in <module>
    from sqlalchemy import create_engine, event
ModuleNotFoundError: No module named 'sqlalchemy'


======================================================================
ERROR: test_tspu_check_contract (unittest.loader._FailedTest.test_tspu_check_contract)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_tspu_check_contract
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_tspu_check_contract.py", line 7, in <module>
    from panel import tspu_check
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/panel/tspu_check.py", line 16, in <module>
    import httpx
ModuleNotFoundError: No module named 'httpx'


======================================================================
ERROR: test_upgrade_queue_rounds (unittest.loader._FailedTest.test_upgrade_queue_rounds)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_upgrade_queue_rounds
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_upgrade_queue_rounds.py", line 6, in <module>
    from panel import app as panel_app
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/panel/app.py", line 59, in <module>
    import pyotp
ModuleNotFoundError: No module named 'pyotp'


======================================================================
ERROR: test_upgrade_status (unittest.loader._FailedTest.test_upgrade_status)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_upgrade_status
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_upgrade_status.py", line 6, in <module>
    from agent import agent
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/agent/agent.py", line 73, in <module>
    from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
ModuleNotFoundError: No module named 'fastapi'


======================================================================
ERROR: test_uptime_history (unittest.loader._FailedTest.test_uptime_history)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_uptime_history
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_uptime_history.py", line 7, in <module>
    from panel import app as panel_app
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/panel/app.py", line 59, in <module>
    import pyotp
ModuleNotFoundError: No module named 'pyotp'


======================================================================
ERROR: test_vless_ws_tls (unittest.loader._FailedTest.test_vless_ws_tls)
----------------------------------------------------------------------
ImportError: Failed to import test module: test_vless_ws_tls
Traceback (most recent call last):
  File "/usr/lib/python3.14/unittest/loader.py", line 426, in _find_test_path
    module = self._get_module_from_name(name)
  File "/usr/lib/python3.14/unittest/loader.py", line 367, in _get_module_from_name
    __import__(name)
    ~~~~~~~~~~^^^^^^
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/tests/test_vless_ws_tls.py", line 9, in <module>
    from panel.app import _client_connection_link, _render_clash, _render_singbox
  File "/home/runner/work/xray-reality-installer/xray-reality-installer/panel/app.py", line 59, in <module>
    import pyotp
ModuleNotFoundError: No module named 'pyotp'


----------------------------------------------------------------------
Ran 49 tests in 0.080s

FAILED (errors=24)
```

## AI review

AI review failed (JSONDecodeError); deterministic report retained.

> Credentials and raw API responses are never stored in this report.
