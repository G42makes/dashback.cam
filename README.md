# dashback.cam
Tools to backup your Dashcam automatically

## Camera probe

`tools/probe.py` finds out how a Wi-Fi dashcam behaves so a driver can be written for it. It runs on a Raspberry Pi with NetworkManager and needs only Python 3.

Connect the Pi by Ethernet, set its Wi-Fi country in `raspi-config`, and copy the script over. Run it inside `tmux` if your SSH connection may drop.

```bash
sudo python3 probe.py scan                    # find the camera's network name
sudo python3 probe.py probe --ssid CAR-1234   # join it, test it, then time how long it stays on
sudo python3 probe.py watch --ssid CAR-1234   # log each visit without connecting
```

`probe` asks for the Wi-Fi password, waits for the camera, then checks its protocol, clip list, download speed and resume support. It sends only read requests. Some cameras stop recording when asked for their clip list; the probe checks for this and warns you.

If no clips are listed, park and add `--test-playback`. This can pause recording briefly, and the probe then restores it. If it warns that it could not, run `probe` with `--restore-recording`, or check the camera before driving.

Results go in `probe-results/`, which git ignores. Network names, passwords and device IDs are redacted, but clip names still show when you drove, so review files before sharing them.

Run the tests with `python3 -m unittest discover tests`.
