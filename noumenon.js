// NOUMENON II client. PBKDF2-SHA256 -> AES-256-GCM, payload = zlib(JSON). No answers live in this file.
(function () {
  // Normalisation: NFKC, lowercase, every run of non-[a-z0-9] becomes one space, trim.
  // Case, punctuation and repeated spaces are ignored; word breaks are not.
  const norm = s => s.normalize("NFKC").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const hex = u8 => Array.from(u8, b => b.toString(16).padStart(2, "0")).join("");
  const subtle = (globalThis.crypto || {}).subtle;

  async function derive(phrase, salt, iter) {
    const base = await subtle.importKey("raw", new TextEncoder().encode(phrase), "PBKDF2", false, ["deriveBits"]);
    return new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" }, base, 256));
  }
  async function verify(phrase, game) { return hex(await derive(norm(phrase), b64(game.vsalt), game.iter)); }
  async function inflate(u8) {
    const ds = new DecompressionStream("deflate"), w = ds.writable.getWriter();
    w.write(u8); w.close();
    return new Uint8Array(await new Response(ds.readable).arrayBuffer());
  }
  async function openBlob(blob, phrases, iter) {
    const raw = await derive(phrases.map(norm).join("\n"), b64(blob.s), iter);
    try {
      const key = await subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
      const pt = await subtle.decrypt({ name: "AES-GCM", iv: b64(blob.i) }, key, b64(blob.c));
      return JSON.parse(new TextDecoder().decode(await inflate(new Uint8Array(pt))));
    } catch (e) { return null; }
  }

  if (typeof module !== "undefined") { module.exports = { norm, verify, openBlob }; return; }

  const G = window.NOUMENON, $ = id => document.getElementById(id);
  const stages = $("stages"), form = $("gate"), input = $("phrase"), msg = $("msg");
  const KEYS = "noumenon2.keys", HINTS = "noumenon2.hints";
  const held = {}, opened = new Set();
  let busy = false;
  const load = (k, d) => { try { return JSON.parse(localStorage.getItem(k) || d); } catch (e) { return JSON.parse(d); } };
  const save = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} };

  function hintBox(id, hints) {
    const box = document.createElement("div"); box.className = "hints";
    const list = document.createElement("ol"); const btn = document.createElement("button");
    btn.type = "button"; btn.className = "hintbtn";
    const state = () => load(HINTS, "{}");
    const draw = () => {
      const n = Math.min(state()[id] || 0, hints.length); list.innerHTML = "";
      for (let i = 0; i < n; i++) { const li = document.createElement("li"); li.textContent = hints[i]; list.appendChild(li); }
      btn.textContent = n >= hints.length ? "no more hints" : "hint " + (n + 1) + " of " + hints.length;
      btn.disabled = n >= hints.length;
    };
    btn.addEventListener("click", () => { const s = state(); s[id] = (s[id] || 0) + 1; save(HINTS, s); draw(); });
    box.appendChild(list); box.appendChild(btn); draw(); return box;
  }


  // ---- the Clerk's seal: T sequential squarings mod n in a Web Worker, with checkpoints
  const SEALK = "noumenon2.seal";
  const WORKER_SRC = `onmessage = e => { const d = e.data; const n = BigInt(d.n); let x = BigInt(d.x0), i = d.i0; const T = d.t, CH = 1 << 18;
    while (i < T) { const end = Math.min(T, i + CH); for (; i < end; i++) x = x * x % n; postMessage({ i: i, x: x.toString() }); }
    postMessage({ done: true, i: i, x: x.toString() }); };`;
  async function sha256hex16(str) {
    const h = new Uint8Array(await subtle.digest("SHA-256", new TextEncoder().encode(str)));
    return hex(h).slice(0, 16);
  }
  function sealWidget(box) {
    const n = box.dataset.n, a = box.dataset.a, T = parseInt(box.dataset.t, 10), tag = n.slice(0, 24) + ":" + T;
    const btn = document.createElement("button"); btn.type = "button"; btn.className = "sealbtn";
    const bar = document.createElement("progress"); bar.max = T; bar.value = 0;
    const note = document.createElement("div"); note.className = "sealnote dim";
    box.appendChild(btn); box.appendChild(bar); box.appendChild(note);
    let worker = null, t0 = 0, i0 = 0;
    const cp = () => { const c = load(SEALK, "{}"); return c.tag === tag ? c : null; };
    const label = () => { const c = cp(); btn.textContent = c && c.i ? "resume the seal (" + Math.floor(100 * c.i / T) + "%)" : "run the seal here"; };
    const draw = (i, x) => {
      bar.value = i; const dt = (Date.now() - t0) / 1000, rate = (i - i0) / Math.max(dt, 0.001);
      note.textContent = Math.floor(100 * i / T) + "%  \u00b7  " + (rate > 0 ? "about " + Math.ceil((T - i) / rate / 60) + " min left" : "");
    };
    label();
    btn.addEventListener("click", () => {
      if (worker) { worker.terminate(); worker = null; label(); note.textContent = "paused. progress is kept."; return; }
      if (typeof Worker === "undefined") { note.textContent = "this browser has no workers; do the procedure above by other means."; return; }
      const c = cp() || { i: 0, x: a };
      worker = new Worker(URL.createObjectURL(new Blob([WORKER_SRC], { type: "text/javascript" })));
      t0 = Date.now(); i0 = c.i; btn.textContent = "pause (progress is kept)";
      worker.onmessage = async ev => {
        const m = ev.data; draw(m.i, m.x); save(SEALK, { tag: tag, i: m.i, x: m.x });
        if (m.done) {
          worker.terminate(); worker = null; const seal = await sha256hex16(m.x);
          btn.style.display = "none"; note.textContent = "done. the seal is " + seal;
          const r = await attempt(seal, false);
          if (r.startsWith("open")) say("a door opens.", "ok"); else if (r === "half") say("that key turns. the lock wants another.", "ok");
        }
      };
      worker.postMessage({ n: n, x0: c.x, i0: c.i, t: T });
    });
  }

  function render(p, id) {
    const urls = {};
    p.files.forEach(f => { urls[f.name] = URL.createObjectURL(new Blob([b64(f.b64)], { type: f.mime })); });
    const sec = document.createElement("section"); sec.className = "stage"; sec.id = id;
    const h = document.createElement("h2"); h.textContent = p.title; sec.appendChild(h);
    const body = document.createElement("div"); body.className = "body";
    const au = p.files.find(f => f.mime.startsWith("audio/"));
    body.innerHTML = p.html.replace('src="@audio"', au ? 'src="' + urls[au.name] + '"' : "");
    sec.appendChild(body);
    const sb = body.querySelector(".seal"); if (sb) sealWidget(sb);
    if (p.files.length) {
      const dl = document.createElement("div"); dl.className = "files";
      p.files.forEach(f => { const a = document.createElement("a"); a.href = urls[f.name]; a.download = f.name; a.textContent = "\u2193 " + f.name; dl.appendChild(a); });
      sec.appendChild(dl);
    }
    if (p.hints && p.hints.length) sec.appendChild(hintBox(id, p.hints));
    stages.appendChild(sec);
    return sec;
  }

  async function unlockReady() {
    const out = [];
    let progress = true;
    while (progress) {
      progress = false;
      for (const c of G.chambers) {
        if (opened.has(c.id) || !c.needs.every(k => held[k] !== undefined) || !(c.after || []).every(a => opened.has(a))) continue;
        const p = await openBlob(c, c.needs.map(k => held[k]), G.iter);
        if (p) { opened.add(c.id); out.push(render(p, c.id)); progress = true; }
      }
    }
    return out;
  }

  async function attempt(phrase, silent) {
    const v = await verify(phrase, G);
    const id = Object.keys(G.keys).find(k => G.keys[k] === v);
    if (!id) return "none";
    if (held[id] !== undefined) return "held";
    held[id] = norm(phrase);
    const fresh = await unlockReady();
    if (!silent) { const s = load(KEYS, "[]"); s.push(norm(phrase)); save(KEYS, s); }
    if (fresh.length && !silent) fresh[0].scrollIntoView({ behavior: "smooth", block: "start" });
    return fresh.length ? "open:" + fresh.length : "half";
  }

  function say(t, cls) { msg.textContent = t; msg.className = cls || ""; }

  form.addEventListener("submit", async ev => {
    ev.preventDefault();
    if (busy || !input.value.trim()) return;
    busy = true; say("deriving\u2026", "dim"); form.classList.add("wait");
    const r = await attempt(input.value, false);
    busy = false; form.classList.remove("wait");
    if (r.startsWith("open")) { say(r === "open:1" ? "a door opens." : "doors open.", "ok"); input.value = ""; }
    else if (r === "half") { say("that key turns. the lock wants another.", "ok"); input.value = ""; }
    else if (r === "held") { say("you already hold that.", "dim"); }
    else { say("nothing happens.", "bad"); form.classList.add("shake"); setTimeout(() => form.classList.remove("shake"), 400); }
  });

  const pubBtn = $("pubhint"), pubBox = $("pubhints");
  let pubHints = null;
  pubBtn.addEventListener("click", async () => {
    if (!pubHints) {
      pubBtn.disabled = true;
      const p = await openBlob(G.pub, ["the veil"], G.iter);
      pubHints = (p && p.hints) || []; pubBtn.disabled = false;
      pubBox.appendChild(hintBox("c1", pubHints));
      pubBtn.style.display = "none";
      if (!load(HINTS, "{}").c1) pubBox.querySelector(".hints .hintbtn").click();
    }
  });
  if (load(HINTS, "{}").c1) pubBtn.click();

  (async function resume() {
    const saved = load(KEYS, "[]");
    if (!saved.length) return;
    busy = true; say("restoring\u2026", "dim");
    for (const ph of saved) await attempt(ph, true);
    busy = false; say("", ""); window.scrollTo(0, 0);
  })();

  $("reset").addEventListener("click", () => { try { localStorage.removeItem(KEYS); localStorage.removeItem(HINTS); localStorage.removeItem(SEALK); } catch (e) {} location.reload(); });
})();
