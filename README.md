<div align="center"><img width="3080" height="1080" alt="Flowbin banner" src="https://github.com/user-attachments/assets/a7da554c-bdfa-48b3-8d94-cdc60ab616b3" /></div>
<br/>
<div align="center"><img alt="Static Badge" src="https://img.shields.io/badge/license-Unlicense_%26_CC0-blue">
</div>

# Flowbin

A calm workspace for **pages, tasks, databases and workflows**, written in Keydown. It runs in your browser (and offline), and a Cloudflare Worker adds accounts, shared workspaces, live collaboration and a small API for agents.

- `app/` is the whole client: plain JavaScript, no build step. Open `app/app.html` through any static server.
- `cloud/` is the Cloudflare Worker (Hono-free, plain JS) with D1 for storage and a Durable Object for the live room. `cloud/sync.sh` copies the client into `cloud/public/` before `npm run deploy`.
- `app/brand/` is the brand kit (Froggy, Bun and Lib the mascots, logos, colors). The mascots are CC0.
- Ask Lib (Ctrl J) is a small bear who knows Keydown and writes documents with a tiny model (`app/libwrite.js`, `app/libwrite-model.json`), no large language model.

Live: https://flowbin.radii-office.com

## Run it

```
cd cloud
npm install
bash sync.sh        # copies ../app into public/ (the layout used in this repo needs the path in sync.sh pointed at ../app)
npx wrangler dev
```

## License

Unlicense / CC0, see `cloud/UNLICENSE`. Keydown and the shared Radii Office styles come from https://github.com/patientduck394/Radii-Office.
