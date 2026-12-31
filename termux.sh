#!/data/data/com.termux/files/usr/bin/bash
# Pocket One in Termux: installs what is missing, gets the latest version, starts it.
# Run it again any time to update and start. It contains no password or token.
set -euo pipefail

REPO=wjmit/flipper
URL="https://github.com/$REPO.git"
BRANCH=claude/project-thread-7urwpo   # used only until the app is merged into main
DIR="$HOME/flipper"
PORT=8765
export GIT_TERMINAL_PROMPT=0          # never ask for a GitHub password; gh signs in instead

say() { printf '\n== %s\n' "$*"; }

# 1. Packages, only when something is missing
if ! command -v git >/dev/null || ! command -v gh >/dev/null ||
   ! command -v python >/dev/null || ! command -v termux-wifi-scaninfo >/dev/null; then
  say "Installing packages. The first time takes a few minutes."
  pkg upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold
  pkg install -y git gh python termux-api
fi

# 2. GitHub sign-in, only when the repo cannot be read without it
if ! git ls-remote "$URL" >/dev/null 2>&1; then
  if ! gh auth status --hostname github.com >/dev/null 2>&1; then
    say "Sign in to GitHub: copy the code shown, press Enter, paste it in the browser."
    gh auth login --hostname github.com --git-protocol https --web
  fi
  gh auth setup-git --hostname github.com
fi

# 3. Get the latest version. If that fails, use the copy already here.
if [ ! -d "$DIR/.git" ]; then
  say "Downloading"
  git clone "$URL" "$DIR"
else
  say "Updating"
  git -C "$DIR" fetch --prune origin || echo "Could not reach GitHub. Starting the copy already on this phone."
fi
REF=origin/main
git -C "$DIR" cat-file -e "$REF:pocket_one.py" 2>/dev/null || REF="origin/$BRANCH"
if [ -n "$(git -C "$DIR" status --porcelain --untracked-files=no)" ]; then
  echo "You changed files in $DIR, so they were left alone and not updated."
else
  git -C "$DIR" checkout -q --detach "$REF"
fi

# 4. Start it, replacing a copy that is still running
pkill -f "$DIR/pocket_one.py" 2>/dev/null && sleep 1 || true
termux-wake-lock 2>/dev/null || true
trap 'termux-wake-unlock 2>/dev/null || true' EXIT
( sleep 2
  am start -a android.intent.action.VIEW -d "http://localhost:$PORT" -p com.android.chrome >/dev/null 2>&1 ) &
say "Starting. If Chrome does not open, go to http://localhost:$PORT in Chrome."
python "$DIR/pocket_one.py" --port "$PORT"
