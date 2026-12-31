#!/usr/bin/env python3
"""Find out how a Wi-Fi dashcam behaves, before writing a driver for it.

Runs on a Raspberry Pi with NetworkManager. Standard library only.

    sudo python3 probe.py scan                      list nearby Wi-Fi networks
    sudo python3 probe.py probe --ssid CAR-1234     join the camera and test it
    sudo python3 probe.py watch --ssid CAR-1234     log when its Wi-Fi comes and goes

`probe` only sends read requests unless --test-playback or --restore-recording
is given. Nothing here can format, delete, reset or update the camera.
"""

import argparse
import getpass
import html
import http.client
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections import namedtuple
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

PROFILE = "dashback-probe"
COMMON_HOSTS = ("192.168.1.254", "192.168.169.1", "192.168.0.1", "192.168.100.1")
DIAGNOSTIC_PORTS = (80, 554, 5000, 7878, 8080, 8081, 8192)
VIDEO_SUFFIXES = (".mp4", ".mov", ".ts", ".avi")
MAX_TEXT = 20 * 1024 * 1024
MIB = 1024 * 1024
NET_ERRORS = (OSError, http.client.HTTPException)

NOVATEK = "/?custom=1&cmd="
VIIDURE_FOLDERS = ("loop", "event", "emr", "park")

# Every fixed request this tool can send is listed here. Clip downloads are the
# only other requests, and their paths are quoted so they cannot carry a query.
READ_REQUESTS = frozenset(
    [NOVATEK + c for c in ("2016", "3012", "3014", "3015", "3016", "3017", "3024")]
    + ["/", "/app/getproductinfo", "/app/getdeviceattr", "/app/getparamvalue?param=rec"]
    + ["/app/getfilelist?folder=%s&start=0&end=99" % f for f in VIIDURE_FOLDERS]
)
CONTROL_REQUESTS = frozenset([
    NOVATEK + "3001&par=2",  # playback mode
    NOVATEK + "3001&par=1",  # movie mode
    NOVATEK + "2001&par=1",  # start recording
    "/app/playback?param=enter",
    "/app/playback?param=exit",
    "/app/setparamvalue?param=rec&value=1",
])

Clip = namedtuple("Clip", "path size exact_size time attr group")


class ProbeError(Exception):
    """A problem the user can act on."""


def log(message):
    try:
        print(datetime.now().strftime("%H:%M:%S"), message, flush=True)
    except OSError:
        pass  # The SSH session went away; cleanup must still finish.


# --- Results -----------------------------------------------------------------

SECRET_KEYS = r"ssid|bssid|uuid|mac|sn|serial|deviceid|devid|password|passphrase|passwd|pwd|psk"


def redact(text, secrets=()):
    for secret in secrets:
        if secret:
            text = text.replace(secret, "REDACTED")
    text = re.sub(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b", "REDACTED", text)
    text = re.sub(r'(?i)("(?:%s)"\s*:\s*)("[^"]*"|[\w.]+)' % SECRET_KEYS, r'\1"REDACTED"', text)
    return re.sub(r"(?is)<(%s)>.*?</\1>" % SECRET_KEYS, r"<\1>REDACTED</\1>", text)


class Results:
    """Saves after every step, because the camera can lose power at any time."""

    def __init__(self, base, secrets=()):
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.dir = Path(base) / stamp
        self.dir.mkdir(parents=True)
        self.secrets = [s for s in secrets if s]
        self.data = {"started": datetime.now().isoformat(timespec="seconds")}
        self._own(Path(base))
        self._own(self.dir)

    @staticmethod
    def _own(path):
        """Give files back to the user who ran sudo."""
        if hasattr(os, "chown") and os.environ.get("SUDO_UID"):
            os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))

    def set(self, key, value):
        self.data[key] = value
        self._write("report.json", json.dumps(self.data, indent=2))

    def raw(self, name, text):
        self._write(name + ".txt", text)

    def _write(self, name, text):
        path = self.dir / name
        path.write_text(redact(text, self.secrets), encoding="utf-8")
        self._own(path)


# --- Wi-Fi -------------------------------------------------------------------

def run(*command, timeout=60):
    try:
        return subprocess.run(command, capture_output=True, text=True,
                              errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(command, 124, "", "timed out")


def parse_scan(text):
    networks = []
    for block in re.split(r"(?m)^BSS ", text)[1:]:
        def find(pattern, block=block):
            match = re.search(pattern, block, re.M)
            return match.group(1) if match else None
        age = find(r"^\s*last seen: (\d+) ms ago")
        if age and int(age) > 10000:
            continue
        freq = int(float(find(r"^\s*freq: ([\d.]+)") or 0))
        networks.append({
            "ssid": (find(r"^\tSSID: (.*)$") or "").strip(),
            "freq_mhz": freq,
            "band": "2.4 GHz" if freq < 3000 else "5 GHz" if freq < 5925 else "6 GHz",
            "signal_dbm": float(find(r"^\s*signal: (-?[\d.]+)") or -100),
            "secured": bool(re.search(r"^\t(RSN|WPA):", block, re.M)),
        })
    return sorted(networks, key=lambda n: -n["signal_dbm"])


class Wifi:
    def __init__(self, iface):
        self.iface = iface

    def preflight(self):
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise ProbeError("Run this on the Pi with sudo.")
        missing = [t for t in ("nmcli", "iw", "ip") if not shutil.which(t)]
        if missing:
            raise ProbeError("Missing tools: %s. Install packages network-manager, iw, iproute2."
                             % ", ".join(missing))
        if run("ip", "link", "show", self.iface).returncode:
            raise ProbeError("No interface called %s. Use --iface." % self.iface)
        if self.has_default_route():
            raise ProbeError("%s carries the default route. Connect Ethernet and disconnect Wi-Fi "
                             "first, or this could cut off your SSH session." % self.iface)

    def has_default_route(self):
        return bool(run("ip", "route", "show", "default", "dev", self.iface).stdout.strip())

    def scan(self):
        """Returns networks, or None when the scan itself failed."""
        error = ""
        for _ in range(4):
            result = run("iw", "dev", self.iface, "scan", "flush")
            if result.returncode == 0:
                return parse_scan(result.stdout)
            error = result.stderr.strip()
            if "down" in error.lower() or "rf-kill" in error.lower():
                raise ProbeError("Wi-Fi is off (%s). Set the country with raspi-config "
                                 "(Localisation Options, WLAN Country), then retry." % error)
            time.sleep(2)
        log("Scan failed: " + error)
        return None

    def find(self, ssid):
        """Returns the network, False when absent, or None when the scan failed."""
        networks = self.scan()
        if networks is None:
            return None
        return next((n for n in networks if n["ssid"] == ssid), False)

    def connect(self, ssid, password):
        self.disconnect()
        command = [
            "nmcli", "connection", "add", "save", "no", "type", "wifi",
            "con-name", PROFILE, "ifname", self.iface, "ssid", ssid,
            "connection.autoconnect", "no", "802-11-wireless.powersave", "2",
            "ipv4.method", "auto", "ipv4.never-default", "yes",
            "ipv4.ignore-auto-dns", "yes", "ipv4.ignore-auto-routes", "yes",
            "ipv6.method", "disabled",
        ]
        if password:
            command += ["wifi-sec.key-mgmt", "wpa-psk", "wifi-sec.psk-flags", "2"]
        added = run(*command)
        if added.returncode:
            raise ProbeError("Could not create the Wi-Fi profile: " + added.stderr.strip())

        # A private temporary file keeps the password out of the process list.
        fd, secret_file = tempfile.mkstemp(prefix="dashback-")
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write("802-11-wireless-security.psk:%s\n" % password)
            error = ""
            for _ in range(3):
                run("nmcli", "device", "wifi", "rescan", "ifname", self.iface, "ssid", ssid)
                time.sleep(3)
                command = ["nmcli", "--wait", "45", "connection", "up", PROFILE]
                if password:
                    command += ["passwd-file", secret_file]
                result = run(*command)
                if result.returncode == 0:
                    return self.network_info()
                error = result.stderr.strip()
                log("Connection attempt failed: " + error)
            raise ProbeError("Could not join %s: %s" % (ssid, error))
        finally:
            os.unlink(secret_file)

    def network_info(self):
        def addresses(*args):
            output = run("ip", "-4", "-o", "addr", "show", *args).stdout
            return re.findall(r"^\d+: (\S+)\s+inet (\S+)", output, re.M)

        mine = addresses("dev", self.iface)
        if not mine:
            raise ProbeError("Joined the camera but got no IPv4 address.")
        address = ipaddress.ip_interface(mine[0][1])
        for name, other in addresses():
            if name not in (self.iface, "lo") and \
                    ipaddress.ip_interface(other).network.overlaps(address.network):
                raise ProbeError("The camera network %s overlaps %s on %s."
                                 % (address.network, other, name))
        if self.has_default_route():
            raise ProbeError("The camera connection took over the default route.")
        dhcp = run("nmcli", "-f", "DHCP4", "device", "show", self.iface).stdout
        offered = re.findall(r"\b(?:routers|dhcp_server_identifier) = ([\d.]+)", dhcp)
        return {"address": str(address), "dhcp_hosts": list(dict.fromkeys(offered))}

    @staticmethod
    def disconnect():
        run("nmcli", "connection", "delete", PROFILE)


def candidate_hosts(info):
    """Only addresses on the camera's own network, so LAN devices are never probed."""
    me = ipaddress.ip_interface(info["address"])
    hosts = dict.fromkeys(list(info["dhcp_hosts"]) + list(COMMON_HOSTS))
    return [h for h in hosts if ipaddress.ip_address(h) in me.network and h != str(me.ip)]


# --- Camera ------------------------------------------------------------------

class Camera:
    """HTTP access to one camera, one request at a time."""

    kind = None

    def __init__(self, host, port=80, source=None, results=None, pause=0.3):
        self.host, self.port, self.source = host, port, source
        self.results, self.pause = results, pause

    def open(self, path, headers=None, timeout=15):
        time.sleep(self.pause)  # These cameras can hang under rapid requests.
        source = (self.source, 0) if self.source else None
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout,
                                          source_address=source)
        try:
            conn.request("GET", path, headers=dict(headers or {}, Connection="close"))
            return conn, conn.getresponse()
        except BaseException:
            conn.close()
            raise

    def _text(self, path, save, timeout):
        conn, response = self.open(path, timeout=timeout)
        try:
            text = response.read(MAX_TEXT).decode("utf-8", "replace")
        finally:
            conn.close()
        if save and self.results:
            self.results.raw(save, "GET %s\nHTTP %s\n%s\n\n%s"
                             % (path, response.status, response.headers.as_string().strip(), text))
        return text if response.status == 200 else ""

    def read(self, path, save=None, timeout=15):
        if path not in READ_REQUESTS:
            raise ValueError("Not a read request: " + path)
        return self._text(path, save, timeout)

    def control(self, path, save=None):
        if path not in CONTROL_REQUESTS:
            raise ValueError("Not an allowed control request: " + path)
        return self._text(path, save, 15)

    def recording(self):
        """True, False, or None when the camera does not say."""
        return None

    def restore(self, start=True):
        """Leave playback mode, then start recording if asked. True if confirmed."""
        for attempt in range(5):
            try:
                self.leave_playback()
                time.sleep(self.pause * 5)
                state = self.recording()
                if start and not state:
                    self.start_recording()
                    time.sleep(self.pause * 10)
                    state = self.recording()
                if state or (not start and state is False):
                    return True
            except NET_ERRORS as error:
                log("Restore attempt %d failed: %s" % (attempt + 1, error))
            time.sleep(self.pause * 5)
        return False


def tag(text, name):
    match = re.search(r"<%s>\s*(.*?)\s*</%s>" % (name, name), text, re.I | re.S)
    return html.unescape(match.group(1)) if match else ""


def to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


class Novatek(Camera):
    kind = "novatek"

    def detect(self):
        return "<cmd>3012</cmd>" in self.read(NOVATEK + "3012", "novatek-3012-version").lower()

    def describe(self):
        for command, name in (("3024", "card"), ("3017", "free-space"), ("3014", "settings")):
            try:
                self.read(NOVATEK + command, "novatek-%s-%s" % (command, name))
            except NET_ERRORS as error:
                log("cmd=%s failed: %s" % (command, error))

    def ping(self):
        return "<cmd>3016</cmd>" in self.read(NOVATEK + "3016").lower()

    def recording(self):
        # Seconds into the current clip. It is briefly 0 between clips, so recheck.
        for _ in range(3):
            value = tag(self.read(NOVATEK + "2016"), "Value")
            if not value.isdigit():
                return None
            if int(value):
                return True
            time.sleep(self.pause * 5)
        return False

    def list_clips(self, label=""):
        text = self.read(NOVATEK + "3015", "novatek-3015-files" + label, timeout=90)
        clips = []
        # Regular expressions, because some firmware sends malformed XML.
        for item in re.findall(r"<File>(.*?)</File>", text, re.I | re.S):
            path = re.sub(r"^[A-Za-z]:", "", tag(item, "FPATH")).replace("\\", "/")
            if path:
                clips.append(Clip(path, to_int(tag(item, "SIZE")), True, tag(item, "TIME"),
                                  to_int(tag(item, "ATTR")), path.rsplit("/", 1)[0] or "/"))
        return clips

    def enter_playback(self):
        self.control(NOVATEK + "3001&par=2", "novatek-3001-enter-playback")

    def leave_playback(self):
        self.control(NOVATEK + "3001&par=1", "novatek-3001-movie-mode")

    def start_recording(self):
        self.control(NOVATEK + "2001&par=1", "novatek-2001-start-recording")


class Viidure(Camera):
    kind = "viidure"

    @staticmethod
    def parse(text):
        try:
            data = json.loads(text)
        except ValueError:
            return None
        return data if isinstance(data, dict) and "result" in data else None

    def detect(self):
        product = self.read("/app/getproductinfo", "viidure-product")
        return bool(self.parse(product)) or self.ping()

    def describe(self):
        self.read("/app/getdeviceattr", "viidure-device")

    def ping(self):
        return bool(self.parse(self.read("/app/getdeviceattr")))

    def recording(self):
        data = self.parse(self.read("/app/getparamvalue?param=rec", "viidure-recording")) or {}
        info = data.get("info")
        value = info.get("value") if isinstance(info, dict) else None
        return None if value is None else str(value) == "1"

    def list_clips(self, label=""):
        clips = []
        for folder in VIIDURE_FOLDERS:
            path = "/app/getfilelist?folder=%s&start=0&end=99" % folder
            data = self.parse(self.read(path, "viidure-files-%s%s" % (folder, label), 60)) or {}
            groups = data.get("info")
            for group in groups if isinstance(groups, list) else []:
                for item in group.get("files") or []:
                    if item.get("name"):
                        clips.append(Clip(item["name"], to_int(item.get("size")) * 1024, False,
                                          str(item.get("createtimestr", "")), 0, folder))
        return clips

    def enter_playback(self):
        self.control("/app/playback?param=enter", "viidure-enter-playback")

    def leave_playback(self):
        self.control("/app/playback?param=exit", "viidure-exit-playback")

    def start_recording(self):
        self.control("/app/setparamvalue?param=rec&value=1", "viidure-start-recording")


def detect_camera(hosts, source, results, port=80, pause=0.3):
    for host in hosts:
        for driver in (Novatek, Viidure):
            camera = driver(host, port, source, results, pause)
            try:
                if camera.detect():
                    return camera
            except NET_ERRORS as error:
                log("%s does not answer as %s: %s" % (host, driver.kind, error))
    return None


def diagnose_unknown(hosts, source, results):
    """Neither known API answered, so note what is listening."""
    ports = {}
    for host in hosts:
        ports[host] = []
        for port in DIAGNOSTIC_PORTS:
            try:
                socket.create_connection((host, port), 2, (source, 0)).close()
                ports[host].append(port)
            except OSError:
                pass
        if 80 in ports[host]:
            try:
                Camera(host, source=source, results=results).read("/", "root-" + host)
            except NET_ERRORS:
                pass
    results.set("open_ports", ports)
    return ports


# --- Tests -------------------------------------------------------------------

def looks_locked(clip):
    parts = clip.path.upper().split("/")
    return bool(clip.attr & 1) or clip.group in ("event", "emr") or \
        any(p in ("RO", "EMR", "EVENT", "LOCK") for p in parts)


def summarise(clips):
    groups = {}
    for clip in clips:
        group = groups.setdefault("%s attr=%d" % (clip.group, clip.attr), {
            "clips": 0, "bytes": 0, "oldest": clip.time, "newest": clip.time,
            "maybe_locked": looks_locked(clip), "example": clip.path})
        group["clips"] += 1
        group["bytes"] += clip.size
        group["oldest"] = min(group["oldest"], clip.time)
        group["newest"] = max(group["newest"], clip.time)
    return groups


def pick_sample(clips):
    """A recent clip, avoiding the newest few, which may still be recording."""
    videos = sorted((c for c in clips if c.path.lower().endswith(VIDEO_SUFFIXES)),
                    key=lambda c: c.time, reverse=True)
    settled = videos[3:] or videos[-1:]
    return next((c for c in settled if c.size >= 4 * MIB), settled[0] if settled else None)


def test_download(camera, clip, limit=64 * MIB, seconds=30):
    path = quote(clip.path if clip.path.startswith("/") else "/" + clip.path)
    result = {"path": clip.path, "listed_size": clip.size, "listed_size_exact": clip.exact_size}
    conn, response = camera.open(path)
    try:
        result["status"] = response.status
        result["content_length"] = response.getheader("Content-Length")
        result["accept_ranges"] = response.getheader("Accept-Ranges")
        if response.status != 200:
            return result
        head, received, start = bytearray(), 0, time.monotonic()
        while received < limit and time.monotonic() - start < seconds:
            chunk = response.read(65536)
            if not chunk:
                break
            received += len(chunk)
            if len(head) < 2 * MIB:
                head += chunk
        elapsed = max(time.monotonic() - start, 0.001)
    finally:
        conn.close()
    result.update(bytes=received, seconds=round(elapsed, 2),
                  mb_per_second=round(received / elapsed / 1e6, 2))

    # Resume check: the same bytes must come back when asked for by position.
    first = min(MIB, len(head) // 2)
    last = min(2 * MIB, len(head)) - 1
    if last <= first:
        result["resume"] = "not tested, sample too small"
        return result
    time.sleep(camera.pause * 3)
    try:
        conn, response = camera.open(path, {"Range": "bytes=%d-%d" % (first, last)})
        try:
            if response.status == 206:
                same = response.read(last - first + 1) == bytes(head[first:last + 1])
                result["resume"] = "works" if same else "returns wrong data"
            else:
                result["resume"] = "not supported (HTTP %d)" % response.status
        finally:
            conn.close()
    except NET_ERRORS as error:
        result["resume"] = "failed: %s" % error
    return result


def test_playback(camera, results, need_download):
    """Enter playback mode, list, and always put the camera back."""
    outcome = {}
    before = camera.recording()
    log("Entering playback mode. Recording may stop until this test ends.")
    try:
        camera.enter_playback()
        time.sleep(camera.pause * 5)
        clips = camera.list_clips("-playback")
        outcome.update(clips=len(clips), groups=summarise(clips))
        sample = pick_sample(clips)
        if need_download and sample:
            outcome["download"] = test_download(camera, sample)
    except NET_ERRORS as error:
        outcome["error"] = str(error)
    finally:
        outcome["recording_before"] = before
        outcome["restored"] = camera.restore(start=before is not False)
        results.set("playback_test", outcome)
        if outcome["restored"]:
            log("Playback test finished; camera is back in its earlier state.")
        else:
            warn_recording()
    return outcome


def warn_recording():
    log("WARNING: could not confirm that the camera is recording. Check it before driving, "
        "or run this again with --restore-recording.")


def run_tests(camera, results, playback=False):
    results.set("protocol", camera.kind)
    results.set("camera_host", camera.host)
    log("Camera speaks %s at %s" % (camera.kind, camera.host))
    camera.describe()

    before = camera.recording()
    clips = []
    try:
        clips = camera.list_clips()
    except NET_ERRORS as error:
        results.set("list_error", str(error))
        log("Listing failed: %s" % error)
    after_list = camera.recording()
    results.set("clips", len(clips))
    results.set("groups", summarise(clips))
    log("Found %d clips" % len(clips))
    for name, group in summarise(clips).items():
        log("  %s: %d clips, %.1f GB%s" % (name, group["clips"], group["bytes"] / 1e9,
                                           ", possibly locked" if group["maybe_locked"] else ""))

    download, sample = None, pick_sample(clips)
    if sample:
        log("Downloading part of one clip to measure speed")
        try:
            download = test_download(camera, sample)
            log("  HTTP %s, %s MB/s, resume: %s" % (
                download["status"], download.get("mb_per_second", "?"),
                download.get("resume", "not tested")))
        except NET_ERRORS as error:
            download = {"error": str(error)}
            log("  Download failed: %s" % error)
        results.set("download", download)

    after_download = camera.recording()
    results.set("recording", {"before": before, "after_list": after_list,
                              "after_download": after_download})
    log("Recording: before=%s, after listing=%s, after download=%s"
        % (before, after_list, after_download))
    if before and after_download is False:
        log("Recording stopped during the test. Either the camera stops when asked for its "
            "list, or it stopped because the car was switched off.")
        warn_recording()

    if playback:
        test_playback(camera, results, not (download and download.get("bytes")))
    elif not clips:
        log("No clips listed. If the card is not empty, try --test-playback while parked.")


# --- Commands ----------------------------------------------------------------

def wait_for(wifi, ssid):
    log("Waiting for %s (Ctrl+C to stop)" % ssid)
    while True:
        network = wifi.find(ssid)
        if network:
            log("Found %s: %s, %.0f dBm" % (ssid, network["band"], network["signal_dbm"]))
            return network
        time.sleep(5)


def hold_until_gone(wifi, camera, results, ssid, password, first_seen, max_minutes):
    """Stay connected and time how long the camera remains available."""
    log("Tests done. Staying connected to time how long the camera stays on. "
        "Note when you switch off and lock the car. Ctrl+C to stop.")
    start = last_reply = last_visible = time.monotonic()
    next_check, state, missed, events = 0, None, 0, []
    outcome = "stopped early"
    try:
        while time.monotonic() - start < max_minutes * 60:
            try:
                alive = camera.ping()
                if alive and time.monotonic() >= next_check:
                    new = camera.recording()
                    if new != state:
                        events.append({"time": datetime.now().isoformat(timespec="seconds"),
                                       "recording": new})
                        log("Recording: %s" % new)
                        state = new
                    next_check = time.monotonic() + 30
            except NET_ERRORS:
                alive = False
            if alive:
                last_reply = last_visible = time.monotonic()
                missed = 0
                time.sleep(10)
                continue
            network = wifi.find(ssid)
            if network:
                last_visible, missed = time.monotonic(), 0
                log("Camera stopped answering but its Wi-Fi is still there; reconnecting")
                try:
                    camera.source = wifi.connect(ssid, password)["address"].split("/")[0]
                except ProbeError as error:
                    log(str(error))
            elif network is False:
                missed += 1
                if missed >= 3:
                    outcome = "camera went away"
                    break
            time.sleep(3)
        else:
            outcome = "still on at the time limit"
    finally:
        window = {"outcome": outcome,
                  "minutes_answering": round((last_reply - first_seen) / 60, 1),
                  "minutes_visible": round((last_visible - first_seen) / 60, 1),
                  "recording_changes": events}
        results.set("window", window)
        log("%s. Answering for %.1f min and visible for %.1f min since first seen."
            % (outcome.capitalize(), window["minutes_answering"], window["minutes_visible"]))


def read_password(args):
    if args.password_file:
        return Path(args.password_file).read_text(encoding="utf-8").strip()
    if args.open:
        return ""
    return getpass.getpass("Camera Wi-Fi password [12345678]: ") or "12345678"


def command_scan(args, wifi):
    for network in wifi.scan() or []:
        print("%-32s %-8s %4.0f dBm  %s" % (network["ssid"] or "(hidden)", network["band"],
              network["signal_dbm"], "secured" if network["secured"] else "open"))


def command_probe(args, wifi):
    password = read_password(args)
    results = Results(args.output, (args.ssid, password))
    log("Saving results in %s" % results.dir)
    results.set("system", {"python": sys.version.split()[0],
                           "regulatory": run("iw", "reg", "get").stdout.strip()})
    network = wait_for(wifi, args.ssid)
    first_seen = time.monotonic()
    results.set("wifi", {k: v for k, v in network.items() if k != "ssid"})
    try:
        info = wifi.connect(args.ssid, password)
        results.set("network", info)
        log("Connected as %s; default route is still on Ethernet" % info["address"])
        source, hosts = info["address"].split("/")[0], candidate_hosts(info)
        camera = detect_camera(hosts, source, results)
        if not camera:
            ports = diagnose_unknown(hosts, source, results)
            raise ProbeError("No known camera API answered. Open ports: %s" % ports)
        if args.restore_recording:
            if camera.restore():
                log("Camera is recording.")
            else:
                warn_recording()
            return
        run_tests(camera, results, args.test_playback)
        if not args.no_hold:
            hold_until_gone(wifi, camera, results, args.ssid, password, first_seen,
                            args.max_minutes)
    except ProbeError as error:
        results.set("error", str(error))
        raise
    finally:
        wifi.disconnect()
        log("Disconnected. Results: %s" % results.dir)


def command_watch(args, wifi):
    """Log each visit without connecting, to see the camera's own behaviour."""
    results = Results(args.output, (args.ssid,))
    log("Watching for %s without connecting. Saving in %s. Ctrl+C to stop."
        % (args.ssid, results.dir))
    visits, visit, missed, last = [], None, 0, 0
    while True:
        network = wifi.find(args.ssid)
        now = datetime.now().isoformat(timespec="seconds")
        if network:
            if visit is None:
                visit = {"first_seen": now, "best_dbm": -200}
                visits.append(visit)
                start = time.monotonic()
                log("Appeared at %.0f dBm" % network["signal_dbm"])
            last, missed = time.monotonic(), 0
            visit.update(last_seen=now, minutes=round((last - start) / 60, 1),
                         best_dbm=max(visit["best_dbm"], network["signal_dbm"]))
            results.set("visits", visits)
        elif network is False and visit is not None:
            missed += 1
            if missed >= 3:
                log("Gone after %.1f minutes" % visit["minutes"])
                visit = None
        time.sleep(10)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--iface", default="wlan0", help="Wi-Fi interface (default: wlan0)")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("scan", help="list nearby networks").set_defaults(run=command_scan)

    probe = commands.add_parser("probe", help="join the camera and test it")
    probe.set_defaults(run=command_probe)
    secret = probe.add_mutually_exclusive_group()
    secret.add_argument("--password-file", help="read the Wi-Fi password from a file")
    secret.add_argument("--open", action="store_true", help="the camera has no password")
    probe.add_argument("--no-hold", action="store_true",
                       help="disconnect after the tests instead of timing the camera")
    probe.add_argument("--max-minutes", type=float, default=90,
                       help="longest time to stay connected (default: 90)")
    action = probe.add_mutually_exclusive_group()
    action.add_argument("--test-playback", action="store_true",
                        help="also test playback mode; this can pause recording, so park first")
    action.add_argument("--restore-recording", action="store_true",
                        help="only put the camera back into recording, then exit")

    watch = commands.add_parser("watch", help="log when the camera's Wi-Fi comes and goes")
    watch.set_defaults(run=command_watch)
    for command in (probe, watch):
        command.add_argument("--ssid", required=True, help="exact camera network name")
        command.add_argument("--output", default="probe-results", help="results folder")
    return parser.parse_args(argv)


def interrupt(*_):
    raise KeyboardInterrupt


def main():
    args = parse_args()
    # A dropped SSH session must still restore the camera and disconnect.
    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), interrupt)
    wifi = Wifi(args.iface)
    try:
        wifi.preflight()
        args.run(args, wifi)
    except KeyboardInterrupt:
        log("Stopped")
        return 130
    except (ProbeError, *NET_ERRORS) as error:
        log("ERROR: %s" % error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
