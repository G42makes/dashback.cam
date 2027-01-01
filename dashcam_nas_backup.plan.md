---
name: Dashcam NAS backup
overview: Build a small Python service for the Raspberry Pi 4 that joins the Fitcamx Wi-Fi when it appears, streams new clips to the Synology over NFS, manages retention, and reports through a web UI and MQTT. A read-only probe of the real camera comes first and decides which camera driver we write.
todos:
  - id: probe-tool
    content: Write the read-only tools/probe.py and run it from the Pi against the real camera
    status: pending
  - id: probe-gate
    content: "Review probe results: protocol, locked clips, recording impact, resume, speed and power window"
    status: pending
  - id: pi-nas-setup
    content: Create the installer, systemd service, NetworkManager permissions and guarded NFS mount
    status: pending
  - id: core-sync
    content: Build the confirmed camera driver, Wi-Fi watcher, SQLite state and resumable sync engine
    status: pending
  - id: retention
    content: Implement the archive layout, protected clips and NAS-only cleanup
    status: pending
  - id: web-ui
    content: Build the status, clip list and settings pages with admin login
    status: pending
  - id: mqtt
    content: Add MQTT publishing with Home Assistant discovery
    status: pending
  - id: verify
    content: Run fake-camera tests, Pi failure tests, checksum comparison and the one-week unattended trial
    status: pending
isProject: false
---

# Dashcam NAS backup

## Decisions

- Build our own service. Borrow design ideas, not code, from `ha-dashcam-sync` (Apache-2.0), `viofosync` (MIT) and `fitcamx-gen5w` (AGPL-3.0).
- Download locked clips first, then normal clips newest first. Older clips may be lost if the power window is short.
- Keep clips locked on the camera, and clips marked in the web UI, indefinitely.
- Automatic cleanup runs on the NAS only. The service never deletes from the camera.
- The web UI has status, settings and a simple clip list. Thumbnails and playback are out of scope.

## Architecture

```mermaid
flowchart LR
    Camera["Fitcamx camera"] -->|"Wi-Fi, HTTP"| Driver
    subgraph pi [Raspberry Pi service]
        Watcher["Wi-Fi watcher"] --> Engine["Sync engine"]
        Driver["Camera driver"] --> Engine
        Engine --> State["SQLite state"]
        Retention --> State
        Web["Web UI"] --> State
        Mqtt["MQTT publisher"] --> State
    end
    Engine -->|"Ethernet, NFS"| NAS["Synology NAS"]
    Retention --> NAS
    Mqtt --> Broker["MQTT broker"]
```

One Python asyncio process run by systemd, in a virtual environment without Docker. Libraries: FastAPI with Jinja templates, `httpx`, `aiomqtt`, `defusedxml`, and standard-library `sqlite3`. NetworkManager is controlled through `nmcli`.

## Phase 1: Probe the camera (gate)

Create `tools/probe.py`, using only the Python standard library, and run it on the Pi with the car parked nearby. Join the camera Wi-Fi with a NetworkManager profile that has `ipv4.never-default yes`, `ipv4.ignore-auto-dns yes`, IPv6 disabled and autoconnect off.

The default run sends only read requests, one at a time:

- Record SSID, band, signal, and the address and gateway from DHCP.
- Try Novatek: `cmd=3012` (version), `3014` (settings), `3016` (heartbeat), `3015` (file list).
- Try the other app API: `/app/getproductinfo`, `/app/getdeviceattr`, `/app/getfilelist`.
- Download part of one clip to measure speed and test HTTP Range resume.
- Poll until the camera disappears, logging how long Wi-Fi lasts after parking. Repeat over several arrivals.

If listing fails without playback mode, run a separate, explicit `--test-playback` step while parked. It enters playback mode, lists files, restores recording, and confirms recording resumed.

Save redacted responses as test fixtures. Do not commit SSIDs, passwords, or device identifiers.

**Gate:** before writing the driver, confirm the protocol, how locked clips are identified, whether downloads work while recording, Range support, real speed, and the power window. If neither API answers, stop and capture the phone app's traffic. If downloads require recording to stay off, stop and agree on that tradeoff: driving away mid-sync could leave the camera not recording.

## Phase 2: Pi and NAS setup

- Add `deploy/install.sh`, `deploy/dashback.service`, and a polkit rule so an unprivileged `dashback` user can control NetworkManager.
- Confirm the OS version, Python version, NetworkManager, and Wi-Fi country code on the Pi. The country code matters if the camera uses 5 GHz.
- Create a dedicated Synology share with NFS limited to the Pi's reserved IP. Mount at `/mnt/dashcam` using NFSv4.1, `softerr`, and `x-systemd.automount`.
- Before each session, check that the path is really an NFS mount, contains a sentinel file, and is writable. This prevents filling the Pi's SD card when the NAS is offline.
- Keep the database and settings on the Pi in `/var/lib/dashback`, with settings readable only by the service user.

## Phase 3: Core sync

Package layout under `src/dashback/`:

- `cameras/base.py`: driver interface with `detect`, `list_clips`, `open_clip(offset)`, `keepalive`, and `restore`.
- `cameras/novatek.py` or `cameras/viidure.py`: only the driver the probe confirms.
- `wifi.py`, `engine.py`, `storage.py`, `retention.py`, `db.py`, `config.py`, `mqtt.py`, `web/`.

Session behaviour:

1. Scan every 15 seconds. Connect when the configured SSID exceeds the minimum signal for 10 seconds.
2. Check the NAS, connect, detect the camera, and list clips.
3. If listing needs playback mode, write a restore flag to disk first, list, then restore recording immediately, before downloading. After a crash or lost connection, restore on the next contact.
4. Skip clips still being recorded: the newest clip per lens while recording, and any clip whose size is changing.
5. Download one clip at a time in 1 MB chunks to `.partial` on the NAS. Resume with Range when supported; otherwise restart that clip.
6. Call `fsync`, verify size against the camera's listing and `Content-Length`, then rename and record success.
7. Disconnect when finished, or after 60 minutes. After a completed session, wait 30 minutes before checking again. After an interrupted session, retry when the camera is next visible.

A driver may send only commands on an explicit allow-list. Format, delete, reset, and firmware commands are never implemented. Camera-supplied names are sanitised before use as paths.

## Phase 4: Archive and retention

- Store clips in `clips/YYYY-MM-DD/` and `protected/YYYY-MM-DD/`. Marking or unmarking moves a clip between them, so protection survives loss of the Pi and the database can be rebuilt from the NAS.
- Settings: maximum archive size (default 500 GB), minimum NAS free space (default 50 GB), and optional maximum age (default off).
- Clean up after each session and daily, deleting the oldest normal clips first. Never delete protected clips; if they alone exceed the limit, raise a warning.
- Remember deleted clips so they are not downloaded again while still on the camera.

## Phase 5: Web UI and MQTT

- **Status:** camera visibility and signal, current clip, speed, queue, last successful sync, NAS health, space used, recent sessions and errors.
- **Clips:** filter by date and protection, with Keep and Unkeep buttons.
- **Settings:** SSID and password, signal and timing, retention, and MQTT. Include Sync now and Pause. The NAS mount stays in the installer because it needs root.
- Serve on port 8080, reachable from Ethernet only, with one admin password set during installation. Stored secrets are never displayed.
- MQTT is optional, with Home Assistant discovery, retained state, and an availability message. Publish sync state, progress, queue size, last success, last error, archive size, NAS status, and camera presence.

## Verification

- `pytest` against a fake camera built from the captured fixtures: disconnect mid-file, ignored Range, wrong size, growing file, restart mid-session, and recording restored after failure.
- Retention tests proving protected clips are never selected, and storage tests with the NAS missing or full.
- On the Pi: the default route stays on Ethernet while connected to the camera; stopping NFS writes nothing under the local mount point; cutting camera power mid-download recovers on the next visit.
- On the car: compare several archived clips with the SD card by checksum, play them, and confirm the camera is recording after each session.
- Run unattended for one week and compare completed sessions with actual arrivals before relying on it.

## Needed at implementation time

- SSH access to the Pi.
- Camera SSID and password. The default is usually `12345678`.
- NAS address and NFS share path.
- MQTT broker address and credentials, needed only for Phase 5.

Work goes on feature branches, and any pull requests are opened as drafts.
