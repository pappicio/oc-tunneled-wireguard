# OC Tunneled WireGuard

The WireGuard VPN of the printer, on the SBC (Raspberry Pi, Orange Pi, Radxa...). It is the twin of
[oc-wireguard](https://github.com/pappicio/oc-wireguard), the one that runs on the Creator 5: same pages, users, roles, QR codes and page
on HappyScreen. In Python, nothing to compile. Page on port **8792**: `http://<SBC IP>:8792/`

![The page: status, users and roles](docs/page.png)

> **Disclaimer**
>
> This plugin is provided "as is", without warranty of any kind, express or implied. Whoever installs or uses it does so entirely at
> their own risk and under their own full responsibility. To the maximum extent permitted by law, the author accepts no
> liability of any kind for any damage, loss or injury, direct or indirect, to the printer, to prints, to property, to data or
> to people, arising from installing it, using it or not being able to use it. By installing it you accept these terms.

Install, on the SBC (as the normal user): `oc-plugin install https://github.com/pappicio/oc-tunneled-wireguard`

## Which one of the two?

| | here, on the SBC | [oc-wireguard](https://github.com/pappicio/oc-wireguard), on the Creator 5 |
|---|---|---|
| With the printer off | **works** (so you can switch it on from outside, with the Power Manager) | does not |
| On the printer | nothing runs, no route is needed | about 0.6 MB of memory |
| Memory here | about 20-30 MB | - |
| Kernel | the one of the SBC, or `wireguard-go` | only 5.10.186 of the Creator 5 |

Only one is installed: each of the two stops if the other machine has it.

## Moving here from the printer, with the same QR codes

1. On the SBC, install this one: it asks if the users, keys and login of the printer have to be copied (over SSH). Then it stops, because
   the other one is still there.
2. On the printer: `oc-plugin remove oc-wireguard`
3. On the SBC, install it again, and on the router send the UDP port to the SBC.

To copy them later: `sh ~/printer_data/plugins/oc-tunneled-wireguard/scripts/copy-users.sh` (`--replace` if there are users already).
The files `config` and `peers` are the same on both machines.

## Use

1. Static IP (or DHCP reservation) for the SBC and for the Creator 5.
2. Router: forward the UDP port (51820) to the SBC.
3. In the page: create the admin, set the public IP or a DDNS name as Endpoint, add a user and scan the QR code with the WireGuard app.

The VPN network is `10.87.92.0/24`, the SBC is `10.87.92.1`. From the VPN the Creator 5 and the SBC are opened with the addresses they
have at home: towards the LAN the VPN goes out with the address of the SBC (NAT), so the Creator
needs no route. If the kernel of the SBC has no NAT, the API Server of the Creator (1.30.1 or newer) puts the route there by itself.

Roles: **Viewer**, live page only; **Operator**, also pause, resume, cancel and reprint, from the live page; **Full control**, also
Mainsail and Moonraker (SBC and Creator) and the screen of the Creator; **Admin**, everything, management page included. They are enforced
with iptables, only on what comes from the VPN.

**Enabled**: without this tick a user stays in the list but cannot connect. **HappyScreen**: with
[HappyScreen](https://opencreatorcfw.github.io/happyscreen/) 0.8.0 and API Server 1.30.0 or newer, the ticked users are on the printer's
touchscreen, with who is connected and a switch for each one. Who can touch the screen, or reach Moonraker, can use those switches.

It works in tunneled and in SoC mode.

## What it installs or checks

- `wireguard-tools` and `iptables`, with apt, only if they are missing. WireGuard in the kernel is tried for real: without it, `wireguard-go`.
- A rule in `/etc/sudoers.d/oc-tunneled-wireguard-vpn`: the service runs as the normal user, and only its own commands run as root
- The interface is `ocwg0`: a `wg0` of yours is not touched (but the UDP port has to be another one).
- The menu entry in Mainsail

The OpenCreator plugins work together, so installing or updating any of them checks that these are present on both
machines, and installs the missing ones:

| Machine | Plugin | What it is for |
|---|---|---|
| Creator 5 (SoC) | [api-server](https://github.com/pappicio/api-server) | dashboard of the Creator, SoC / tunneled switch, sync with the SBC |
| SBC | [oc-plugin manager for SBC](https://github.com/pappicio/oc-plugin-manager-for-SBC-) | `oc-plugin` on the SBC: installs and starts its plugins |
| SBC | [oc-tunneled-mode-monitor](https://github.com/pappicio/oc-tunneled-mode-monitor) | dashboard of the SBC, SoC / tunneled switch, sync with the Creator |

The two machines find each other with OpenCreator's own link ([oc-plugin link](https://opencreatorcfw.github.io/cfw/rpi-klipper/link/)): mDNS is not needed any more. The plugins opencreator-mdns and oc-tunneled-mdns are removed when all the plugins on both machines are up to date.

- **At install** it asks for the IP address, user and password of the printer only if something is missing there. The password goes to `ssh`
  only and is not stored.
- **Uninstalling** removes interface, firewall rules, sudo rule, menu entry and the page on the touchscreen. Users and keys stay in
  `~/printer_data/oc_wireguard_data`, and so do the packages.

## Tests

`sudo python3 -I tests/test_vpn.py USER`: a true VPN between network namespaces (a phone outside, the Creator on the LAN), on a machine for tests.

QR codes: [QR Code generator](https://www.nayuki.io/page/qr-code-generator-library) by Project Nayuki (MIT), in `app/qrcodegen.py`.
