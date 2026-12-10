[![Download latest](https://img.shields.io/badge/⏬-Download_latest-green)](https://github.com/openwrt-xiaomi/xmir-patcher/archive/refs/heads/main.zip)
[![dowloads](https://raw.githubusercontent.com/openwrt-xiaomi/xmir-patcher/gh-pages/traffic/clones.svg)](https://github.com/openwrt-xiaomi/xmir-patcher/archive/refs/heads/main.zip)
[![GitHub Stars](https://img.shields.io/github/stars/openwrt-xiaomi/xmir-patcher?style=flat)](https://github.com/openwrt-xiaomi/xmir-patcher/stargazers)
[![ViewCount](https://views.whatilearened.today/views/github/openwrt-xiaomi/xmir-patcher.svg)](https://github.com/openwrt-xiaomi/xmir-patcher)
[![Donations Page](https://github.com/andry81-cache/gh-content-static-cache/raw/master/common/badges/donate/donate.svg)](https://github.com/remittor/donate)

# XMiR-Patcher
Firmware patcher for Xiaomi routers


## Usage

### Windows

* Run `run.bat`

### Linux / Mac OS

* Install python 3.8+ and openssl
* Run `run.sh`

## Known limitations

### Xiaomi BE6500 (RN02), stock firmware 1.0.64

All four `connect6` exploits and both fallbacks are blocked on this firmware.
No web API route was removed; the firmware only added per-parameter validation:

| Chain | Endpoint | Result on 1.0.64 |
|---|---|---|
| connect6 | `API/misystem/arn_switch` | HTTP 200, `{"code":0}`, but the injected command is not executed |
| connect6 | `API/xqsystem/start_binding` | HTTP 200, `{"code":1523}` |
| connect6 | `API/xqsystem/set_mac_filter` | HTTP 200, `{"code":0}`, but the injected command is not executed |
| connect6 | `API/xqdatacenter/request` | HTTP 200, `{"msg":"ParameterError","code":6}` |
| connect5 | `API/xqsmarthome/request_smartcontroller` | `ExploitFixed (hackCheck:3)` |
| connect7 | `API/xqsystem/get_icon` | HTTP 404 (route not available) |

The hardening, seen in the firmware's Lua controllers:

* `xqdatacenter.tunnelRequest` gained `chk_param(payload)` which rejects
  `api == 7` / `api == 63` requests whose `vendor` / `dev` / `type` / `path`
  fields contain shell metacharacters (returns `code 6`, `ParameterError`).
* `xqsystem.startBinding` now validates `key` with `?engXnumstr` (`^[a-zA-Z0-9]+$`).
* `xqsystem.setMacFilter` now validates `name` with `?commonstr`.
* The shared blacklist grew from ``[`;|$&\n]`` to ``[`;<>|$&\n]``, which also
  breaks `connect5` payloads that relied on `>` redirection.

`connect6.py` now prints the per-exploit server response before raising, so on a
patched firmware the failure mode is visible instead of a bare "not working".

As long as `nvram get ssh_en` alone is not enough (the `dropbear` init script also
requires the `release` channel marker to be gone), and `telnet_en` is enforced by
`busybox telnetd` against the read-only `bdata` partition, there is no known
software-only path to enable SSH on 1.0.64.

## Donations

[![Donations Page](https://github.com/andry81-cache/gh-content-static-cache/raw/master/common/badges/donate/donate.svg)](https://github.com/remittor/donate)
