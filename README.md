# flipper

Pocket One: an unofficial phone app in the style of the Flipper Zero. Not made by or linked to Flipper Devices.

- `pocket_one.py`: the full app. Python standard library only; serves http://localhost:8765 on the phone itself.
- `pocket_one.html`: the same screen on its own, without the network tools.
- `termux.sh`: installs what is missing, gets the latest version and starts it.

## Run it on Android

1. Install Termux and Termux:API, both from F-Droid.
2. In Termux, run `termux.sh`. Run it again to update and start.

The Wi-Fi tools need Location turned on and the location permission for Termux:API.
Press Ctrl+C in Termux to stop the app.
