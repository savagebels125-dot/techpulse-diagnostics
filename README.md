# TechPulse Diagnostics

Smart hardware, malware, software-blocker, dead-device companion (laptops, desktops & phones), and network troubleshooting workbench for personal users, company workers, and verified IT personnel.

## Quick Local Run (Windows / macOS / Linux)
Requires **Node.js 18+** (zero external `npm` packages needed).

1. Open a terminal inside this folder (or double-click `start.bat` on Windows).
2. Run:
   ```bash
   node server.js
   ```
3. Open **http://127.0.0.1:3456** in your browser.

## Share on Local Wi-Fi (Android / iPhone / Another PC)
Run with `HOST=0.0.0.0`:
- PowerShell: `$env:HOST="0.0.0.0"; node server.js`
- Bash: `HOST=0.0.0.0 node server.js`

Then open `http://<YOUR_PC_LOCAL_IP>:3456` on your phone or another laptop. On Android/iOS, tap **Add to Home Screen** to install TechPulse as a standalone app.

## Host Free in the Cloud (Render / Railway / Fly.io / VPS)
Because `package.json` has `"start": "node server.js"` and `server.js` automatically binds to `0.0.0.0` when `PORT` is provided:
1. Push this folder to a GitHub repository.
2. Create a new **Web Service** on [Render.com](https://render.com) or [Railway.app](https://railway.app) connected to that repo.
3. Build Command: *(leave blank / `echo ready`)*
4. Start Command: `node server.js`
5. Send the generated `https://...` URL to anyone!
