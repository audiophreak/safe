#!/bin/sh
# SAFE golden-image provisioning, run ONCE inside the macOS guest by the owner:
#   sudo sh "/Volumes/My Shared Files/safe-provision/install-in-guest.sh"
# Installs only the Tart guest agent in RPC mode (for `tart exec` over vsock: no clipboard sharing, no network
# use), turns off sleep, screen lock, automatic updates and Spotlight indexing so assessment runs are
# deterministic, enables automatic login for this account (the password prompt appears here, in the guest), and
# shuts the VM down. It changes nothing on the host.
set -eu
SRC="$(cd "$(dirname "$0")" && pwd)"
USER_NAME="${SUDO_USER:?run with sudo from the account that will run assessments}"
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 2; }
expected="$(cat "$SRC/tart-guest-agent.sha256")"
actual="$(shasum -a 256 "$SRC/tart-guest-agent" | cut -d' ' -f1)"
[ "$expected" = "$actual" ] || { echo "guest agent hash mismatch: refusing"; exit 3; }
codesign --verify --strict "$SRC/tart-guest-agent"
install -d -o root -g wheel -m 755 /usr/local/bin
install -o root -g wheel -m 755 "$SRC/tart-guest-agent" /usr/local/bin/tart-guest-agent
install -o root -g wheel -m 644 "$SRC/com.safe.tart-guest-agent.plist" /Library/LaunchAgents/com.safe.tart-guest-agent.plist
pmset -a sleep 0 displaysleep 0 disksleep 0
softwareupdate --schedule off || true
defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload -bool false
defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates -bool false
mdutil -a -i off || true
sudo -u "$USER_NAME" defaults -currentHost write com.apple.screensaver idleTime 0
echo "Automatic login for $USER_NAME (enter this guest account's password when asked):"
sysadminctl -autologin set -userName "$USER_NAME" -password -
install -d -o root -g wheel -m 755 /Library/SAFE
printf '{"provisioned_at":"%s","agent_sha256":"%s","user":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$actual" "$USER_NAME" > /Library/SAFE/provisioned.json
echo "Provisioning complete. Only if you want SAFE's GUI test to run: in System Settings > Privacy & Security, add"
echo "/usr/local/bin/tart-guest-agent under 'Device Control and Data Access' (called 'Accessibility' before macOS 27)"
echo "and under 'Screen & System Audio Recording'. Otherwise SAFE reports WAITING with the reason."
echo "Shut down the VM when done (Apple menu > Shut Down)."
