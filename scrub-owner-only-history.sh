#!/usr/bin/env bash
# Remove every non-owner name from the commit history of `main`.
# Run this ONCE from a fresh clone with owner credentials (it force-pushes main).
#
#   git clone https://github.com/surena-prog/arena-vpn2.git /tmp/arena-scrub
#   cd /tmp/arena-scrub && bash scrub-owner-only-history.sh
#
# What it strips (messages only — file contents are already clean):
#   - any line containing "Co-Authored-By:" / "Co-authored-by:" (Claude …, arena-agent …)
#   - any other AI/assistant attribution line (Gemini, OpenAI, Copilot …)
# Author/committer identities are normalized to the repo owner (surena-prog).
# Tags are recreated afterwards; releases are re-published by re-pushing v1.0.0.
set -euo pipefail

pip3 install --user --break-system-packages --quiet git-filter-repo || true
export PATH="$HOME/.local/bin:$PATH"

git filter-repo --force \
  --name-callback 'return b"surena-prog" if (b"Claude" in old or b"arena-agent" in old or b"gemini" in old.lower() or b"openai" in old.lower()) else old' \
  --email-callback 'return b"361450304+surena-prog@users.noreply.github.com" if (b"Claude" in old or b"arena-agent" in old or b"anthropic" in old.lower() or b"gemini" in old.lower() or b"openai" in old.lower()) else old' \
  --message-callback '
import re
lines = [l for l in old.split(b"\n")
         if not re.search(rb"(?i)co-?authored-by:|claude|anthropic|arena-agent|gemini|openai|copilot|chatgpt", l)]
return b"\n".join(lines)
'

git remote add origin https://github.com/surena-prog/arena-vpn2.git
git push --force origin main

# Recreate the stable tag on the rewritten tip (CI rebuilds v1.0.0 assets).
TIP=$(git rev-parse main)
git tag -d v1.0.0 2>/dev/null || true
git tag -a v1.0.0 -m "Arena VPN v1.0.0 — first stable release" main

# Push EVERY rewritten tag: filter-repo rewrote all49 refs locally
# (arena-build-* point at pre-rewrite hashes on origin otherwise, keeping
# the stripped trailers reachable and the scrub incomplete).
git push --force origin --tags

echo "DONE. Verify: git log --format=%B main | grep -iE 'co-authored|claude|anthropic|arena-agent' (must be empty)"
