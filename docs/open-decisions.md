# Open decisions

| Question | Choice for 0.1.0 | Revisit when |
| --- | --- | --- |
| License | Apache-2.0 (kept from the repo) | - |
| Language | Go 1.24, stdlib + `x/crypto` + `x/sys` | Never, ideally |
| Widget window on Windows | Paddock's own borderless window through WebView2, which adds one dependency (`wailsapp/go-webview2`, pure Go, Windows only). A Chromium app window is the fallback and the only mode elsewhere | The dependency becomes a burden; then go back to the browser window |
| macOS detection | `eslogger` first, poll fallback | Apple entitlement is worth the paperwork |
| Windows detection | SACL + Security event 4663, poll fallback | Real-machine testing finds gaps |
| Code signing | No certificate yet; SmartScreen/Gatekeeper will warn | Enough users to justify SignPath/EV |
| Fake-world brain | Scripted improviser by default; LLM is opt-in with the user's own key | Never default-on |
| Hosted endpoint (shared honeypot / alert relay) | Deferred to v3; v1 and v2 are strictly local | After v2 feedback |
| State location | `~/.paddock`, hardened (no symlinks, caps, hash chain). Root-owned state in `/var/lib` or `%ProgramData%` was declined as a large redesign | A threat model demands it |
| Repo naming | The old attack-surface project is retired; the `Paddock` repo now hosts this tool | - |
| Fast-exiting readers | Reported as UNRATED; `FAN_OPEN_PERM` not implemented | A Linux test matrix exists |
