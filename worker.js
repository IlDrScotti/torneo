// Torneo Commander: API minima per classifica pubblica + serate protette da password.
// KV binding: DB.  Secret: ADMIN_PASSWORD.
const SEED = [{
  id: 'seed-1', ts: 1, date: '2026-12-03', name: 'Serata a due turni', noFinal: true, rounds: 2, champion: 'Billy',
  standings: [
    {name: 'Billy', pts: 8, wins: 0, bonus: 0, rank: 1, finalist: false, finalPos: 1},
    {name: 'Andy', pts: 7, wins: 0, bonus: 0, rank: 2, finalist: false, finalPos: null},
    {name: 'Luca', pts: 7, wins: 0, bonus: 0, rank: 2, finalist: false, finalPos: null},
    {name: 'Mazzu', pts: 7, wins: 0, bonus: 0, rank: 2, finalist: false, finalPos: null},
    {name: 'Rizz', pts: 7, wins: 0, bonus: 0, rank: 2, finalist: false, finalPos: null},
    {name: 'Maestro', pts: 6, wins: 0, bonus: 0, rank: 6, finalist: false, finalPos: null},
    {name: 'Matte', pts: 4, wins: 0, bonus: 0, rank: 7, finalist: false, finalPos: null}
  ]
}];

const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status, headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'}
});

const digest = async t => new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t)));

async function isAdmin(req, env) {
  if (!env.ADMIN_PASSWORD) return false;
  // spazi e a-capo ai bordi (tipici del copia-incolla) non contano, da nessuna delle due parti
  const [a, b] = await Promise.all([digest((req.headers.get('x-pass') || '').trim()), digest(String(env.ADMIN_PASSWORD).trim())]);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function load(env) {
  return (await env.DB.get('state', 'json')) || {rev: 0, history: SEED, tour: null, roster: []};
}

export default {
  async fetch(req, env) {
    const {pathname} = new URL(req.url);
    try {
      // pubblico: solo lo storico delle serate
      if (pathname === '/api/state' && req.method === 'GET') {
        const s = await load(env);
        return json({history: s.history});
      }
      // protetto: lettura e scrittura dello stato completo
      if (pathname === '/api/admin') {
        if (!env.ADMIN_PASSWORD) return json({error: 'nopass'}, 503);   // il Secret non esiste sul Worker
        if (!(await isAdmin(req, env))) {
          await new Promise(r => setTimeout(r, 700));   // rallenta i tentativi a vuoto
          return json({error: 'password'}, 401);
        }
        if (req.method === 'GET') return json(await load(env));
        if (req.method === 'PUT') {
          const body = await req.json();
          const cur = await load(env);
          if (typeof body.rev !== 'number' || body.rev !== cur.rev) return json({error: 'conflict', ...cur}, 409);
          if (!Array.isArray(body.history) || !body.tour || typeof body.tour !== 'object') return json({error: 'bad'}, 400);
          const roster = Array.isArray(body.roster) ? body.roster.filter(x => typeof x === 'string').slice(0, 200) : (cur.roster || []);
          const next = {rev: cur.rev + 1, history: body.history, tour: body.tour, roster};
          const text = JSON.stringify(next);
          if (text.length > 2_000_000) return json({error: 'too big'}, 413);
          await env.DB.put('state', text);
          return json({rev: next.rev});
        }
      }
      return json({error: 'not found'}, 404);
    } catch (e) {
      return json({error: 'server'}, 500);
    }
  }
};
