# Valet Homepage: QNAP NAS health via SNMP

> **These are cards for [Valet](https://github.com/askvalet/valet)**, the self-hosted homelab homepage. You need a running Valet to use them; this repo is a community plugin, not part of Valet itself.

A plugin for [Valet](https://github.com/askvalet/valet), the self-hosted homelab homepage, that adds a card for a QNAP NAS:

- **% full** for each volume, amber at 80% and red at 90%
- **RAID group status**, which flags a degraded mirror
- **Each disk**: model, size, temperature and SMART status
- **CPU and memory** use, and the system temperature

It reads the NAS over **SNMP v3** and only asks questions (GET and GETBULK); it never sends SET. It's a single file with no dependencies: the SNMP v3 client (USM with SHA/MD5 authentication and DES/AES-128 privacy) is written in plain Node.

The card also comes with a read-only assistant tool, `nas_storage`, so Valet's assistant can answer "how full is the NAS?".

Companion: [valet-cisco-snmp](https://github.com/Dubb65623/valet-cisco-snmp) does the same for a Cisco switch.

## Why SNMP

The QTS web API answers system and disk questions only for administrator accounts, so it would need an admin password stored in the dashboard. SNMP v3 gets a read-only user of its own.

## Why it has its own DES

QTS offers only **CBC-DES** for SNMP v3 privacy, and Node 17+ (OpenSSL 3) refuses `des-cbc`. The plugin carries a small pure-JS DES (FIPS 46-3), checked against the standard test vector and against OpenSSL's DES on random data. DES is weak by modern standards, but it's what QTS offers; keep SNMP on your LAN.

## Set it up

1. **On the NAS** (QTS: Control Panel → Network & File Services → SNMP): turn on the SNMP service, pick **SNMP V3**, and set a user name, an authentication protocol and password, and a privacy protocol and password. Untick the trap levels; the card doesn't use traps. Click **Apply**.
2. **In Valet's `.env`**, or your stack's environment variables: set `QNAP_SNMP_USER`, `QNAP_SNMP_AUTH_PASS` and `QNAP_SNMP_PRIV_PASS`, and pass them to the container.
3. **Copy `qnap-snmp.mjs`** into Valet's `data/integrations/` folder (`/app/data/integrations/` in the container).
4. **Add the block** from [`config.example.yaml`](config.example.yaml) to `config.yaml`, then place `nas.storage` in a layout.
5. **Restart Valet** (`docker restart valet`); plugins load at startup. Then run `docker exec valet node dist/server.js doctor` to check the card.

The Valet container must reach the NAS on **UDP 161**. If they're on different VLANs, allow it in your firewall.

## Options

| Key | Default | Meaning |
|---|---|---|
| `host` | (required) | The NAS address, as reached from the Valet container |
| `port` | `161` | SNMP port |
| `user`, `authPass`, `privPass` | (required, except `privPass`) | The SNMP v3 user; leave `privPass` out for auth-only |
| `authProto` | `SHA` | `SHA` or `MD5` |
| `privProto` | `DES` | `DES` or `AES` (AES-128) |
| `href` | (none) | Where the card links |
| `title` | `NAS` | Card title |
| `warnPct`, `badPct` | `80`, `90` | Volume % full for amber and red |
| `hotDiskC` | `50` | Disk temperature (°C) that turns a disk amber |
| `interval` | `120000` | Refresh, in milliseconds |

## Notes

- If the login fails, the card says why: unknown user name, wrong authentication password or protocol, or failed decryption (wrong privacy password or protocol).
- The OIDs come from QNAP's `NAS.mib` (enterprise 55062), which QTS ships at `/usr/local/etc/snmp/mib/NAS.mib`. Volume sizes in that table are in KB; disk and RAID sizes are in bytes.
- Memory % is what the NAS reports as used, which may include cache.
- Tested on a TS-451+ running QTS 5.2.11 with SHA + CBC-DES. Other models and QuTS hero haven't been tested.
- Like every Valet plugin, it runs unsandboxed inside Valet. Read it before you install it; it's one file.

## License

MIT
