/**
 * PROJECT 1 (PART 1): Wildlife Studio Backend API
 * Worker Name: wildlife-studio
 * Bindings: DB (D1: wildlife-db), AI (Workers AI)
 * Secrets: APP_PASSWORD, SESSION_SECRET
 */

const MODEL_ID = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";
const SESSION_COOKIE = "ws_session";
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7;
const RATE_LIMIT_MAX_PER_HOUR = 30;

const ROMAN_HOST_CANON =
  "A Roman naturalist scholar in his late 40s with weathered olive skin, short salt-and-pepper hair, trimmed beard, wearing a draped terracotta-and-cream linen toga over a dark wool tunic, holding a leather-bound wax tablet and bronze stylus.";

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "*";
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Credentials": "true",
    "Vary": "Origin",
  };
}

function json(data, status = 200, request = null, extraHeaders = {}) {
  const base = request ? corsHeaders(request) : { "Access-Control-Allow-Origin": "*" };
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...base, ...extraHeaders },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    try {
      // Health check at root
      if (path === "/" && method === "GET") {
        return json({
          service: "wildlife-studio-api",
          status: "online",
          version: "1.0-part1",
          message: "Backend is live! Connect Part 2 (index.html) to this URL."
        }, 200, request);
      }

      // Public auth routes
      if (path === "/api/auth/login" && method === "POST") {
        return await handleLogin(request, env);
      }
      if (path === "/api/auth/logout" && method === "POST") {
        return await handleLogout(request, env);
      }
      if (path === "/api/auth/check" && method === "GET") {
        const ok = await isAuthenticated(request, env);
        return json({ authenticated: ok }, 200, request);
      }

      // Protected /api/* routes
      if (path.startsWith("/api/")) {
        const ok = await isAuthenticated(request, env);
        if (!ok) return json({ error: "Unauthorized. Please log in." }, 401, request);

        if (path === "/api/stories" && method === "GET") {
          return await handleListStories(url, env, request);
        }
        if (path === "/api/stories/check-duplicate" && method === "POST") {
          return await handleCheckDuplicate(request, env);
        }
        if (path === "/api/research" && method === "POST") {
          return await handleResearch(request);
        }
        if (path === "/api/stories/generate-script" && method === "POST") {
          const allowed = await checkRateLimit(env, "gen");
          if (!allowed) return json({ error: "Rate limit exceeded. Try again later." }, 429, request);
          return await handleGenerateScript(request, env);
        }

        const storyMatch = path.match(/^\/api\/stories\/([^/]+)$/);
        if (storyMatch) {
          const id = storyMatch[1];
          if (method === "GET") return await handleGetStory(id, env, request);
          if (method === "PUT") return await handleUpdateStory(id, request, env);
          if (method === "DELETE") return await handleDeleteStory(id, env, request);
        }

        const promptMatch = path.match(/^\/api\/stories\/([^/]+)\/generate-prompts$/);
        if (promptMatch && method === "POST") {
          const allowed = await checkRateLimit(env, "gen");
          if (!allowed) return json({ error: "Rate limit exceeded. Try again later." }, 429, request);
          return await handleGeneratePrompts(promptMatch[1], env, request);
        }

        const sceneRegenMatch = path.match(/^\/api\/stories\/([^/]+)\/scenes\/([^/]+)\/regenerate$/);
        if (sceneRegenMatch && method === "POST") {
          const allowed = await checkRateLimit(env, "gen");
          if (!allowed) return json({ error: "Rate limit exceeded. Try again later." }, 429, request);
          return await handleRegenerateScene(sceneRegenMatch[1], sceneRegenMatch[2], request, env);
        }

        return json({ error: "API route not found." }, 404, request);
      }

      return json({ error: "Not Found" }, 404, request);
    } catch (err) {
      return json({ error: err?.message || "Internal server error" }, 500, request);
    }
  },
};

/* ---------------- AUTH (Cookie + Bearer Token) ---------------- */

async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function extractToken(request) {
  const auth = request.headers.get("Authorization") || "";
  if (auth.startsWith("Bearer ")) return auth.slice(7).trim();
  const cookieHeader = request.headers.get("Cookie");
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === SESSION_COOKIE) return decodeURIComponent(v.join("="));
  }
  return null;
}

async function handleLogin(request, env) {
  if (!env.APP_PASSWORD || !env.SESSION_SECRET) {
    return json({ error: "Secrets APP_PASSWORD / SESSION_SECRET are missing." }, 500, request);
  }
  const body = await request.json().catch(() => ({}));
  const password = String(body.password || "");
  if (!password) return json({ error: "Password is required." }, 400, request);

  const inputHash = await sha256Hex(password + ":" + env.SESSION_SECRET);
  const expectedHash = await sha256Hex(env.APP_PASSWORD + ":" + env.SESSION_SECRET);
  if (!constantTimeEqual(inputHash, expectedHash)) {
    return json({ error: "Incorrect password." }, 401, request);
  }

  const rawToken = crypto.randomUUID() + "-" + crypto.randomUUID();
  const tokenHash = await sha256Hex(rawToken + ":" + env.SESSION_SECRET);
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)"
  ).bind(tokenHash, now, now + SESSION_TTL_MS).run();

  return json(
    { authenticated: true, token: rawToken },
    200,
    request,
    {
      "Set-Cookie": `${SESSION_COOKIE}=${encodeURIComponent(rawToken)}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
    }
  );
}

async function handleLogout(request, env) {
  const token = extractToken(request);
  if (token && env.SESSION_SECRET) {
    const tokenHash = await sha256Hex(token + ":" + env.SESSION_SECRET);
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
  }
  return json(
    { authenticated: false },
    200,
    request,
    { "Set-Cookie": `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0` }
  );
}

async function isAuthenticated(request, env) {
  const token = extractToken(request);
  if (!token || !env.SESSION_SECRET) return false;
  const tokenHash = await sha256Hex(token + ":" + env.SESSION_SECRET);
  const row = await env.DB.prepare("SELECT expires_at FROM sessions WHERE token_hash = ?").bind(tokenHash).first();
  if (!row) return false;
  if (Date.now() > row.expires_at) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
    return false;
  }
  return true;
}

async function checkRateLimit(env, key) {
  const now = Date.now();
  const windowMs = 60 * 60 * 1000;
  const row = await env.DB.prepare("SELECT count, window_start FROM rate_limits WHERE key = ?").bind(key).first();
  if (!row || now - row.window_start > windowMs) {
    await env.DB.prepare("INSERT OR REPLACE INTO rate_limits (key, count, window_start) VALUES (?, 1, ?)").bind(key, now).run();
    return true;
  }
  if (row.count >= RATE_LIMIT_MAX_PER_HOUR) return false;
  await env.DB.prepare("UPDATE rate_limits SET count = count + 1 WHERE key = ?").bind(key).run();
  return true;
}

/* ---------------- RESEARCH (Wikipedia + Crossref) ---------------- */

async function fetchWildlifeResearch(topic) {
  const sources = [];
  const warnings = [];
  try {
    const wikiUrl = `https://en.wikipedia.org/api/rest_v1/page/summary/${encodeURIComponent(topic.trim().replace(/\s+/g, "_"))}`;
    const res = await fetch(wikiUrl, { headers: { "User-Agent": "WildlifeStudioProject1/1.0" } });
    if (res.ok) {
      const data = await res.json();
      if (data.extract && data.content_urls?.desktop?.page) {
        sources.push({
          title: data.title || topic,
          url: data.content_urls.desktop.page,
          publisher: "Wikipedia",
          source_type: "encyclopedia",
          snippet: data.extract.slice(0, 500),
        });
      }
    }
  } catch (e) { warnings.push("Wikipedia lookup failed: " + e.message); }

  try {
    const crUrl = `https://api.crossref.org/works?query=${encodeURIComponent(topic + " wildlife behavior biology")}&rows=3&select=title,URL,publisher`;
    const res = await fetch(crUrl, { headers: { "User-Agent": "WildlifeStudioProject1/1.0" } });
    if (res.ok) {
      const data = await res.json();
      for (const item of data?.message?.items || []) {
        const title = Array.isArray(item.title) ? item.title[0] : item.title;
        if (title && item.URL) {
          sources.push({
            title: String(title).slice(0, 220),
            url: item.URL,
            publisher: item.publisher || "Academic Journal (Crossref)",
            source_type: "scientific_publication",
            snippet: "Peer-reviewed reference via Crossref metadata.",
          });
        }
      }
    }
  } catch (e) { warnings.push("Crossref lookup failed: " + e.message); }

  return { sources, warnings };
}

async function handleResearch(request) {
  const { topic } = await request.json().catch(() => ({}));
  if (!topic || !topic.trim()) return json({ error: "Topic is required." }, 400, request);
  return json(await fetchWildlifeResearch(topic.trim()), 200, request);
}

/* ---------------- STORY CRUD ---------------- */

function normalizeTopic(t) {
  return String(t || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

async function handleCheckDuplicate(request, env) {
  const { topic } = await request.json().catch(() => ({}));
  const norm = normalizeTopic(topic);
  if (!norm) return json({ duplicate: false, matches: [] }, 200, request);
  const { results } = await env.DB.prepare(
    "SELECT id, title, topic, created_at FROM stories WHERE normalized_topic LIKE ? LIMIT 5"
  ).bind(`%${norm}%`).all();
  return json({ duplicate: results.length > 0, matches: results }, 200, request);
}

async function handleListStories(url, env, request) {
  const q = (url.searchParams.get("q") || "").trim().toLowerCase();
  const res = q
    ? await env.DB.prepare("SELECT id, topic, title, duration, scene_count, style, status, created_at, updated_at FROM stories WHERE lower(title) LIKE ? OR lower(topic) LIKE ? ORDER BY updated_at DESC LIMIT 100").bind(`%${q}%`, `%${q}%`).all()
    : await env.DB.prepare("SELECT id, topic, title, duration, scene_count, style, status, created_at, updated_at FROM stories ORDER BY updated_at DESC LIMIT 100").all();
  return json({ stories: res.results }, 200, request);
}

async function handleGetStory(id, env, request) {
  const story = await env.DB.prepare("SELECT * FROM stories WHERE id = ?").bind(id).first();
  if (!story) return json({ error: "Story not found." }, 404, request);
  const scenes = await env.DB.prepare("SELECT * FROM scenes WHERE story_id = ? ORDER BY scene_number ASC").bind(id).all();
  const sources = await env.DB.prepare("SELECT * FROM sources WHERE story_id = ? ORDER BY created_at ASC").bind(id).all();
  return json({ story, scenes: scenes.results, sources: sources.results }, 200, request);
}

async function handleUpdateStory(id, request, env) {
  const body = await request.json().catch(() => ({}));
  const now = Date.now();
  await env.DB.prepare(
    "UPDATE stories SET title = COALESCE(?, title), script_full = COALESCE(?, script_full), animal_profile = COALESCE(?, animal_profile), updated_at = ? WHERE id = ?"
  ).bind(body.title ?? null, body.script_full ?? null, body.animal_profile ?? null, now, id).run();
  if (Array.isArray(body.scenes)) {
    for (const s of body.scenes) {
      await env.DB.prepare(
        "UPDATE scenes SET heading = ?, narration = ?, visual_direction = ?, image_prompt = ?, updated_at = ? WHERE id = ? AND story_id = ?"
      ).bind(s.heading || "", s.narration || "", s.visual_direction || "", s.image_prompt || "", now, s.id, id).run();
    }
  }
  return await handleGetStory(id, env, request);
}

async function handleDeleteStory(id, env, request) {
  await env.DB.prepare("DELETE FROM scenes WHERE story_id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM sources WHERE story_id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM stories WHERE id = ?").bind(id).run();
  return json({ deleted: true }, 200, request);
}

/* ---------------- WORKERS AI ---------------- */

async function callWorkersAI(env, systemPrompt, userPrompt, maxTokens = 3000) {
  const response = await env.AI.run(MODEL_ID, {
    messages: [{ role: "system", content: systemPrompt }, { role: "user", content: userPrompt }],
    max_tokens: maxTokens,
    temperature: 0.55,
  });
  return response?.response || "";
}

function extractJSON(text) {
  const cleaned = text.replace(/```json\s*/gi, "").replace(/```\s*/g, "").trim();
  const start = cleaned.indexOf("{");
  const end = cleaned.lastIndexOf("}");
  if (start === -1 || end === -1) throw new Error("AI did not return valid JSON. Please try again.");
  return JSON.parse(cleaned.slice(start, end + 1));
}

async function handleGenerateScript(request, env) {
  const body = await request.json().catch(() => ({}));
  const topic = String(body.topic || "").trim();
  const duration = String(body.duration || "3 minutes").trim();
  const sceneCount = Math.min(Math.max(parseInt(body.sceneCount || 6, 10), 2), 14);
  const style = String(body.style || "Wonder & Discovery").trim();
  const audience = String(body.audience || "General audience").trim();
  const extraInstructions = String(body.extraInstructions || "").trim();
  if (!topic) return json({ error: "Please enter an animal or wildlife topic." }, 400, request);

  const research = await fetchWildlifeResearch(topic);
  const researchContext = research.sources.length
    ? research.sources.map((s, i) => `[${i + 1}] ${s.title} (${s.publisher}): ${s.snippet}`).join("\n")
    : "No external sources retrieved automatically.";

  const systemPrompt = `You are a master wildlife documentary writer hosted by a Roman naturalist scholar.
Return ONLY valid JSON:
{"title":"","animal_profile":"","verification_notes":"","scenes":[{"scene_number":1,"heading":"","narration":"","visual_direction":"","needs_verification":true}]}`;

  const userPrompt = `Topic: ${topic}\nDuration: ${duration}\nScenes: ${sceneCount}\nStyle: ${style}\nAudience: ${audience}\nExtra: ${extraInstructions || "None"}\nReferences:\n${researchContext}`;
  const parsed = extractJSON(await callWorkersAI(env, systemPrompt, userPrompt, 3500));

  const storyId = crypto.randomUUID();
  const now = Date.now();
  const scenesArr = Array.isArray(parsed.scenes) ? parsed.scenes : [];
  const scriptFull = scenesArr.map((s) => `SCENE ${s.scene_number}: ${s.heading}\n${s.narration}\n[Visual: ${s.visual_direction}]`).join("\n\n");

  await env.DB.prepare(
    `INSERT INTO stories (id, topic, normalized_topic, title, duration, scene_count, style, audience, extra_instructions, animal_profile, host_profile, script_full, status, verification_notes, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'script_ready', ?, ?, ?)`
  ).bind(storyId, topic, normalizeTopic(topic), parsed.title || topic, duration, scenesArr.length, style, audience, extraInstructions, parsed.animal_profile || topic, ROMAN_HOST_CANON, scriptFull, parsed.verification_notes || "Verify claims against primary sources.", now, now).run();

  for (const s of scenesArr) {
    await env.DB.prepare(
      `INSERT INTO scenes (id, story_id, scene_number, heading, narration, visual_direction, image_prompt, needs_verification, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, '', ?, ?)`
    ).bind(crypto.randomUUID(), storyId, s.scene_number, s.heading || `Scene ${s.scene_number}`, s.narration || "", s.visual_direction || "", s.needs_verification ? 1 : 0, now).run();
  }
  for (const src of research.sources) {
    await env.DB.prepare(
      `INSERT INTO sources (id, story_id, title, url, publisher, source_type, snippet, verified_human, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`
    ).bind(crypto.randomUUID(), storyId, src.title, src.url, src.publisher, src.source_type, src.snippet, now).run();
  }
  return await handleGetStory(storyId, env, request);
}

async function handleGeneratePrompts(storyId, env, request) {
  const story = await env.DB.prepare("SELECT * FROM stories WHERE id = ?").bind(storyId).first();
  if (!story) return json({ error: "Story not found." }, 404, request);
  const { results: scenes } = await env.DB.prepare("SELECT * FROM scenes WHERE story_id = ? ORDER BY scene_number ASC").bind(storyId).all();

  const systemPrompt = `You are a cinematic wildlife art director. Return ONLY valid JSON:
{"prompts":[{"scene_number":1,"image_prompt":""}]}`;
  const scenesText = scenes.map((s) => `Scene ${s.scene_number} (${s.heading})\nNarration: ${s.narration}\nVisual: ${s.visual_direction}`).join("\n\n");
  const userPrompt = `Story: ${story.title}\nAnimal Profile: ${story.animal_profile}\nHost Profile: ${story.host_profile}\n\n${scenesText}`;
  const parsed = extractJSON(await callWorkersAI(env, systemPrompt, userPrompt, 3500));
  const now = Date.now();

  for (const p of parsed.prompts || []) {
    await env.DB.prepare("UPDATE scenes SET image_prompt = ?, updated_at = ? WHERE story_id = ? AND scene_number = ?").bind(p.image_prompt || "", now, storyId, p.scene_number).run();
  }
  await env.DB.prepare("UPDATE stories SET status = 'complete', updated_at = ? WHERE id = ?").bind(now, storyId).run();
  return await handleGetStory(storyId, env, request);
}

async function handleRegenerateScene(storyId, sceneId, request, env) {
  const { mode = "both", instruction = "" } = await request.json().catch(() => ({}));
  const story = await env.DB.prepare("SELECT * FROM stories WHERE id = ?").bind(storyId).first();
  const scene = await env.DB.prepare("SELECT * FROM scenes WHERE id = ? AND story_id = ?").bind(sceneId, storyId).first();
  if (!story || !scene) return json({ error: "Scene not found." }, 404, request);

  const systemPrompt = `Regenerate ONE scene. Return ONLY valid JSON:
{"heading":"","narration":"","visual_direction":"","image_prompt":""}`;
  const userPrompt = `Story: ${story.title}\nAnimal: ${story.animal_profile}\nHost: ${story.host_profile}\nScene ${scene.scene_number}: ${scene.heading}\nNarration: ${scene.narration}\nVisual: ${scene.visual_direction}\nPrompt: ${scene.image_prompt}\nMode: ${mode}\nDirection: ${instruction || "Sharper and scientifically grounded."}`;
  const parsed = extractJSON(await callWorkersAI(env, systemPrompt, userPrompt, 1200));

  await env.DB.prepare("UPDATE scenes SET heading = ?, narration = ?, visual_direction = ?, image_prompt = ?, updated_at = ? WHERE id = ?").bind(
    parsed.heading || scene.heading,
    mode === "prompt" ? scene.narration : (parsed.narration || scene.narration),
    parsed.visual_direction || scene.visual_direction,
    mode === "script" ? scene.image_prompt : (parsed.image_prompt || scene.image_prompt),
    Date.now(),
    sceneId
  ).run();
  return await handleGetStory(storyId, env, request);
}
