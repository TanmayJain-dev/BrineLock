# DEPLOYMENT GUIDE: Agent-Sentinel 🚀
> How to get a live, public, shareable URL for users and investors in under 5 minutes.

---

## ⚡ Option 1: Instant 30-Second Public URL (Zero Cloud Setup Needed)

If you are running the server on your local machine and want an immediate HTTPS link to send on WhatsApp or Twitter right now:

### Using Cloudflare Tunnel (Free, no account needed):
```bash
# Terminal 1: Start the Agent-Sentinel platform
python3 -m agent_sentinel dashboard --port 8000

# Terminal 2: Expose to the world via Cloudflare
npx cloudflared tunnel --url http://localhost:8000
```
Cloudflare will print an immediate public URL:
`https://random-subdomain.trycloudflare.com`  
Anyone in the world can open this link on their phone or laptop.

### Using Ngrok (Alternative):
```bash
ngrok http 8000
```

---

## 🌐 Option 2: Deploy to Render (Free 24/7 Cloud Hosting)

Render offers free web service hosting and auto-deploys from GitHub:

1. **Push your code to GitHub:**
   ```bash
   git add .
   git commit -m "feat: release commercial platform v1.3"
   git push origin main
   ```
2. **Go to [render.com](https://render.com) and click New + → Web Service.**
3. **Connect your GitHub repository:**
   * **Name:** `agent-sentinel`
   * **Environment:** `Python`
   * **Build Command:** `pip install -e .`
   * **Start Command:** `python -m agent_sentinel dashboard`
   * **Plan:** Free
4. **Click "Deploy Web Service."**
5. In 2 minutes, Render gives you a live permanent URL:  
   `https://agent-sentinel.onrender.com`

*(Note: The repository already includes `render.yaml` and `Procfile` configured for Render).*

---

## 🚂 Option 3: Deploy to Railway (1-Click Deployment)

1. Go to [railway.app](https://railway.app) and click **"New Project"**.
2. Select **"Deploy from GitHub repo"** and choose `agent-sentinel`.
3. Railway automatically detects `railway.json` and deploys your service.
4. Click **"Settings" → "Generate Domain"** to get your public link:  
   `https://agent-sentinel-production.up.railway.app`

---

## 🐳 Option 4: Deploy Anywhere via Docker

The repository includes a production `Dockerfile`:
```bash
# Build the container
docker build -t agent-sentinel .

# Run the container
docker run -p 8000:8000 -e PORT=8000 agent-sentinel
```

---

## 📱 What Users Can Test When They Open the Public Link

When you send someone your deployed link tomorrow, here is what they will be able to do:

1. **The Marketing Landing Page (`/`):**
   * **Live Attack Simulator:** Users can click four live scenario buttons (*Prompt Injection*, *.env SecretShield Exfiltration*, *Rogue Code Overwrite + 1-Click Undo*, *Class C Approval Gate*) and watch Sentinel intercept them in real time.
   * **MCP Setup Guide:** Copy-paste Cursor and Claude Code configurations.
   * **Pricing & Stripe Checkout:** Test the simulated checkout flow for the $19/mo Pro tier.
2. **The Cloud Control Plane (`/dashboard`):**
   * **API Key Generation:** Click "Generate New Key" to mint custom `sentinel_live_...` tokens.
   * **Human Approvals:** Review pending Class C actions and click "Approve" (minting cryptographic tokens) or "Deny".
   * **1-Click Time Machine:** Click "⏮️ Undo Last Action" to trigger automated Saga project rollbacks.
