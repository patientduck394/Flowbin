/* Flowbin live room (Unlicense / CC0): one Durable Object per shared workspace. It keeps every open tab of every person connected, tells them
   about each accepted change the moment it happens, and shows who is looking at which page. It never stores workspace data itself. */
export class Room {
  constructor(state, env) { this.state = state; this.env = env; }

  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === '/live') {
      if (req.headers.get('upgrade') !== 'websocket') return new Response('Expected a WebSocket', { status: 426 });
      let user = null; try { user = JSON.parse(req.headers.get('x-user') || 'null'); } catch (e) { /* none */ }
      if (!user) return new Response('No user', { status: 401 });
      const pair = new WebSocketPair(); const [client, server] = Object.values(pair);
      this.state.acceptWebSocket(server);
      server.serializeAttachment({ user, tab: url.searchParams.get('tab') || String(Math.random()), page: null, editing: false, agent: null, at: Date.now() });
      this.sendTo(server, { t: 'hello', presence: this.presence() }); this.broadcastPresence();
      return new Response(null, { status: 101, webSocket: client });
    }
    if (url.pathname === '/pub' && req.method === 'POST') {   // the Worker tells us about a change that was just saved
      const msg = await req.json(); this.broadcast(Object.assign({ t: 'changes' }, msg)); return new Response('ok');
    }
    return new Response('Not found', { status: 404 });
  }

  presence() {
    const seen = new Map();
    for (const ws of this.state.getWebSockets()) {
      const a = ws.deserializeAttachment(); if (!a) continue;
      const key = a.user.id + ':' + a.tab; seen.set(key, { id: a.user.id, name: a.user.name, username: a.user.username, tab: a.tab, page: a.page, editing: !!a.editing, agent: a.agent || null });
    }
    return [...seen.values()];
  }
  sendTo(ws, msg) { try { ws.send(JSON.stringify(msg)); } catch (e) { /* closed */ } }
  broadcast(msg) { const s = JSON.stringify(msg); for (const ws of this.state.getWebSockets()) { try { ws.send(s); } catch (e) { /* closed */ } } }
  broadcastPresence() { this.broadcast({ t: 'presence', list: this.presence() }); }

  async webSocketMessage(ws, data) {
    let m; try { m = JSON.parse(data); } catch (e) { return; }
    const a = ws.deserializeAttachment() || {};
    if (m.t === 'presence') {
      a.page = typeof m.page === 'string' ? m.page.slice(0, 40) : null; a.editing = !!m.editing;
      a.agent = m.agent && typeof m.agent === 'object' ? { name: String(m.agent.name || '').slice(0, 40), busy: !!m.agent.busy } : null;
      ws.serializeAttachment(a); this.broadcastPresence();
    } else if (m.t === 'ping') this.sendTo(ws, { t: 'pong' });
  }
  async webSocketClose(ws) { try { ws.close(); } catch (e) { /* done */ } this.broadcastPresence(); }
  async webSocketError(ws) { this.broadcastPresence(); }
}
