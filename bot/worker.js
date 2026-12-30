/**
 * Script Hub bot — Cloudflare Worker edition
 * ==========================================
 *
 * A single-file, dependency-free Worker that serves Discord's **HTTP interactions**
 * (no gateway, no always-on process). `/addscript` opens a modal, the submitted
 * code is committed straight to GitHub with the game name as the file name.
 *
 * Deploy: see SETUP-CLOUDFLARE.md
 */

const API = "https://discord.com/api/v10";
const GH = "https://api.github.com";

const EPHEMERAL = 64;
const MODAL_CODE_LIMIT = 4000;
const ADMIN_PERMISSION_BIT = 8n;

const IT = { PING: 1, COMMAND: 2, COMPONENT: 3, AUTOCOMPLETE: 4, MODAL_SUBMIT: 5 };
const RT = { PONG: 1, MESSAGE: 4, DEFERRED_MESSAGE: 5, UPDATE_MESSAGE: 7, MODAL: 9 };

const ROLE_CACHE = new Map();

// Exported for the local test harness only; harmless in production.
export const __test = { buildFilename, sanitiseGameName, stripCodeFences, verifyDiscordRequest }; // guild_id -> { roles, exp }

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/admin")) {
      return adminRoute(request, env, url);
    }

    if (request.method !== "POST") {
      return new Response(
        "Script Hub bot is running. Put this URL in the Discord app's 'Interactions Endpoint URL'.",
        { status: 200, headers: { "content-type": "text/plain" } },
      );
    }

    const raw = await request.text();
    if (!(await verifyDiscordRequest(request.headers, raw, env.DISCORD_PUBLIC_KEY))) {
      return new Response("Bad request signature.", { status: 401 });
    }

    let interaction;
    try {
      interaction = JSON.parse(raw);
    } catch {
      return new Response("Bad JSON", { status: 400 });
    }

    try {
      return await handleInteraction(interaction, env, ctx);
    } catch (err) {
      console.error("handler error", err);
      return jsonResponse({
        type: RT.MESSAGE,
        data: {
          content:
            "❌ Something went wrong. Check the Worker logs (Cloudflare dashboard → your Worker → Logs).",
          flags: EPHEMERAL,
        },
      });
    }
  },
};

/* ------------------------------------------------------------------ security */

async function verifyDiscordRequest(headers, rawBody, publicKeyHex) {
  const signature = headers.get("x-signature-ed25519");
  const timestamp = headers.get("x-signature-timestamp");
  if (!signature || !timestamp || !publicKeyHex) return false;

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      hexToBytes(publicKeyHex),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const message = new TextEncoder().encode(timestamp + rawBody);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, hexToBytes(signature), message);
  } catch (err) {
    console.error("signature verification failed", err);
    return false;
  }
}

function hexToBytes(hex) {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) throw new Error("invalid hex");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/* --------------------------------------------------------------- interaction */

async function handleInteraction(i, env, ctx) {
  if (i.type === IT.PING) return jsonResponse({ type: RT.PONG });

  if (i.type === IT.COMMAND) {
    const name = i.data?.name;
    if (name === "addscript") return cmdAddScript(i, env, ctx);
    if (name === "scripthub") {
      const sub = (i.data.options || [])[0]?.name;
      if (sub === "status") return cmdStatus(i, env, ctx);
      if (sub === "list") return cmdList(i, env, ctx);
    }
  }

  const modalMatch = String(i.data?.custom_id || "").match(/^addscript_modal(?::(root|tools))?$/);
  if (i.type === IT.MODAL_SUBMIT && modalMatch) {
    return submitModal(i, env, ctx, modalMatch[1] || "root");
  }

  if (i.type === IT.COMPONENT && i.data?.custom_id === "addscript_again") {
    const denied = await accessError(i, env);
    if (denied) return ephemeral(denied);
    return folderPickerResponse();
  }

  if (i.type === IT.COMPONENT && String(i.data?.custom_id || "") === "pick_folder") {
    const denied = await accessError(i, env);
    if (denied) return ephemeral(denied);
    return modalResponse(i.data.values?.[0] || "root");
  }

  return ephemeral("Unknown interaction. Re-register the commands: `/admin/register?key=…`");
}

/* --------------------------------------------------------------- permissions */

function splitList(value) {
  return String(value || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

async function guildRoles(env, guildId) {
  const cached = ROLE_CACHE.get(guildId);
  if (cached && cached.exp > Date.now()) return cached.roles;

  const res = await fetch(`${API}/guilds/${guildId}/roles`, {
    headers: { Authorization: `Bot ${env.DISCORD_TOKEN}` },
  });
  if (!res.ok) {
    console.error("could not fetch guild roles", res.status, await res.text());
    return [];
  }
  const roles = await res.json();
  ROLE_CACHE.set(guildId, { roles, exp: Date.now() + 5 * 60 * 1000 });
  return roles;
}

/** Returns null when the caller may upload, otherwise an error message. */
async function accessError(i, env) {
  const member = i.member;
  if (!member) return "This command only works inside a server.";

  const roleIds = new Set(member.roles || []);
  const allowedIds = splitList(env.ALLOWED_ROLE_IDS);

  if (allowedIds.some((id) => roleIds.has(id))) return null;

  const allowedNamesRaw = splitList(env.ALLOWED_ROLE_NAMES);
  const allowedNames = allowedNamesRaw.map((n) => n.toLowerCase());
  if (allowedNames.length && i.guild_id) {
    const roles = await guildRoles(env, i.guild_id);
    const nameById = new Map(roles.map((r) => [r.id, r.name.toLowerCase()]));
    for (const id of roleIds) {
      const name = nameById.get(id);
      if (name && allowedNames.includes(name)) return null;
    }
  }

  const adminOverride = String(env.ALLOW_ADMIN_OVERRIDE ?? "true").toLowerCase() !== "false";
  if (adminOverride && member.permissions) {
    try {
      if ((BigInt(member.permissions) & ADMIN_PERMISSION_BIT) !== 0n) return null;
    } catch {
      /* ignore */
    }
  }

  const wanted = [...allowedNamesRaw.map((n) => `**${n}**`), ...allowedIds.map((id) => `<@&${id}>`)];
  if (wanted.length) return `🚫 You need the ${wanted.join(" or ")} role to upload scripts.`;
  return "🚫 You don't have an approved role, so you can't upload scripts.";
}

/* ------------------------------------------------------------------ commands */

async function cmdAddScript(i, env, ctx) {
  const denied = await accessError(i, env);
  if (denied) return ephemeral(denied);

  const fileOption = (i.data.options || []).find((o) => o.name === "file");
  if (fileOption) {
    const attachment = i.data.resolved?.attachments?.[fileOption.value];
    if (!attachment) return ephemeral("⚠️ Couldn't read that attachment — try again.");
    if (attachment.size > Number(env.MAX_FILE_BYTES || 1_000_000)) {
      return ephemeral(
        `⚠️ \`${attachment.filename}\` is ${humanSize(attachment.size)}, over the ${humanSize(
          Number(env.MAX_FILE_BYTES || 1_000_000),
        )} limit.`,
      );
    }
    ctx.waitUntil(
      (async () => {
        try {
          const res = await fetch(attachment.url, { signal: AbortSignal.timeout(15000) });
          if (!res.ok) throw new Error(`attachment download failed: ${res.status}`);
          const text = await res.text();
          const dot = attachment.filename.lastIndexOf(".");
          const stem = dot > 0 ? attachment.filename.slice(0, dot) : attachment.filename;
          const ext = dot > 0 ? attachment.filename.slice(dot).toLowerCase() : null;
          await runUpload(env, i, { game: stem, text, note: null, attachmentExt: ext });
        } catch (err) {
          console.error("attachment upload failed", err);
          await patchOriginal(env, i.token, {
            content: `❌ Upload failed. ${err.message}`,
          });
        }
      })(),
    );
    return jsonResponse({ type: RT.DEFERRED_MESSAGE, data: { flags: EPHEMERAL } });
  }

  return folderPickerResponse();
}

function folderPickerResponse() {
  return jsonResponse({
    type: RT.MESSAGE,
    data: {
      flags: EPHEMERAL,
      content: "📁 Where should the script go?",
      components: [
        {
          type: 1,
          components: [
            {
              type: 3, // STRING_SELECT
              custom_id: "pick_folder",
              placeholder: "Choose a folder…",
              min_values: 1,
              max_values: 1,
              options: [
                {
                  label: "Scripts (repo root — visible in the hub)",
                  value: "root",
                  emoji: { name: "🎮" },
                  description: "Commits the file at the repo root (like Fisch).",
                },
                {
                  label: "[TOOLS] folder",
                  value: "tools",
                  emoji: { name: "🛠️" },
                  description: "Commits the file under [TOOLS]/ — hidden from the hub.",
                },
              ],
            },
          ],
        },
      ],
    },
  });
}

function modalResponse(folder) {
  // folder: 'root' | 'tools' (state rides the modal's custom_id so we stay stateless)
  const dest = folder === "tools" ? "tools" : "root";
  return jsonResponse({
    type: RT.MODAL,
    data: {
      custom_id: `addscript_modal:${dest}`,
      title: "Add script to the hub",
      components: [
        inputRow("game", "Game name (becomes the file name)", 1, 80, true, "Adopt Me"),
        inputRow(
          "gameid",
          "Game ID (Roblox place id)",
          1,
          32,
          true,
          "67688363738",
        ),
        inputRow(
          "code",
          `Script code (max ${MODAL_CODE_LIMIT} characters)`,
          2,
          MODAL_CODE_LIMIT,
          true,
          "Paste the whole script here…",
        ),
        inputRow("note", "Commit note (optional)", 1, 200, false, "What changed in this version?"),
      ],
    },
  });
}

function inputRow(customId, label, style, maxLength, required, placeholder) {
  return {
    type: 1,
    components: [
      { type: 4, custom_id: customId, label, style, max_length: maxLength, required, placeholder },
    ],
  };
}

async function submitModal(i, env, ctx, dest = "root") {
  const values = {};
  for (const row of i.data.components || []) {
    for (const component of row.components || []) {
      values[component.custom_id] = component.value;
    }
  }

  ctx.waitUntil(
    (async () => {
      try {
        await runUpload(env, i, { game: values.game, text: values.code, note: values.note, gameId: values.gameid, dest });
      } catch (err) {
        console.error("modal upload failed", err);
        await patchOriginal(env, i.token, { content: `❌ Upload failed. ${err.message}` });
      }
    })(),
  );

  return jsonResponse({ type: RT.DEFERRED_MESSAGE, data: { flags: EPHEMERAL } });
}

async function cmdStatus(i, env, ctx) {
  ctx.waitUntil(statusWork(i, env));
  return jsonResponse({ type: RT.DEFERRED_MESSAGE, data: { flags: EPHEMERAL } });
}

async function statusWork(i, env) {
  const lines = [];
  const repo = await ghGet(env, "");
  if (repo.ok) {
    lines.push(`✅ Connected to **${repo.data.full_name}**${repo.data.private ? " (private)" : ""}`);
  } else {
    lines.push(`❌ Repo check failed: ${repo.error}`);
  }

  const branch = await fetch(
    `${GH}/repos/${slug(env)}/branches/${encodeURIComponent(env.GITHUB_BRANCH || "main")}`,
    { headers: ghHeaders(env) },
  );
  lines.push(
    branch.ok
      ? `✅ Branch \`${env.GITHUB_BRANCH || "main"}\``
      : `❌ Branch \`${env.GITHUB_BRANCH || "main"}\` does not exist or isn't visible to the token`,
  );

  const names = splitList(env.ALLOWED_ROLE_NAMES);
  const ids = splitList(env.ALLOWED_ROLE_IDS);
  lines.push(
    `🎭 Allowed roles: ${[...names.map((n) => `\`${n}\``), ...ids.map((x) => `<@&${x}>`)].join(", ") || "none"}`,
  );
  lines.push(`📁 Folder: \`${env.SCRIPTS_DIR || "(repo root)"}\``);
  lines.push(`📄 Extension: \`${env.FILE_EXTENSION || "(from uploaded file)"}\` (${env.FILENAME_STYLE || "readable"} names)`);
  lines.push(`🛡️ Admin override: ${String(env.ALLOW_ADMIN_OVERRIDE ?? "true")}`);
  lines.push(`📝 Log channel: ${env.LOG_CHANNEL_ID ? `<#${env.LOG_CHANNEL_ID}>` : "off"}`);
  lines.push(`☁️ Runtime: Cloudflare Worker (HTTP interactions)`);

  await patchOriginal(env, i.token, {
    embeds: [
      {
        title: "Script hub status",
        description: lines.join("\n"),
        color: 0x5865f2,
      },
    ],
  });
}

async function cmdList(i, env, ctx) {
  ctx.waitUntil(listWork(i, env));
  return jsonResponse({ type: RT.DEFERRED_MESSAGE, data: { flags: EPHEMERAL } });
}

async function listWork(i, env) {
  const dir = (env.SCRIPTS_DIR || "").replace(/^\/+|\/+$/g, "");
  const url = `${GH}/repos/${slug(env)}/contents${dir ? `/${dir.split("/").map(encodeURIComponent).join("/")}` : ""}?ref=${encodeURIComponent(env.GITHUB_BRANCH || "main")}`;
  const res = await fetch(url, { headers: ghHeaders(env) });

  if (!res.ok) {
    await patchOriginal(env, i.token, { content: `❌ Couldn't list files: HTTP ${res.status}` });
    return;
  }

  const entries = await res.json();
  const search = ((i.data.options || [])[0]?.options || []).find((o) => o.name === "search")?.value;
  let files = (Array.isArray(entries) ? entries : []).filter((e) => e.type === "file");
  if (search) files = files.filter((f) => f.name.toLowerCase().includes(search.toLowerCase()));
  files.sort((a, b) => a.name.localeCompare(b.name));

  if (!files.length) {
    await patchOriginal(env, i.token, {
      content: `No scripts found in \`${dir || "(root)"}\`${search ? ` matching **${search}**` : ""}.`,
    });
    return;
  }

  const shown = files.slice(0, 40);
  const body = shown
    .map((f) => `• [${f.name}](${f.html_url}) — ${humanSize(f.size || 0)}`)
    .join("\n");

  await patchOriginal(env, i.token, {
    embeds: [
      {
        title: `${files.length} script${files.length === 1 ? "" : "s"} in ${dir || "(root)"}`,
        description: body,
        color: 0x5865f2,
        url: `https://github.com/${slug(env)}/tree/${env.GITHUB_BRANCH || "main"}${dir ? `/${dir.split("/").map(encodeURIComponent).join("/")}` : ""}`,
      },
    ],
  });
}

/* ------------------------------------------------------------- upload engine */

async function runUpload(env, i, { game, text, note, gameId, attachmentExt = null, dest }) {
  const settings = readSettings(env);

  // Per-game folder: "<Game Name>-<GameID>" (digits only).
  // Applied only to the interactive /addscript flow (dest set); attachments keep the old layout.
  let perGameDir = null;
  if (dest) {
    const cleanId = String(gameId || "").replace(/\D/g, "").slice(0, 24);
    if (!cleanId) {
      await patchOriginal(env, i.token, { content: "⚠️ Game ID must be the digits from the game's URL, e.g. 67688363738." });
      return;
    }
    let base;
    try {
      base = sanitiseGameName(game, settings.filenameStyle);
    } catch (err) {
      await patchOriginal(env, i.token, { content: `⚠️ ${err.message}` });
      return;
    }
    perGameDir = `${base}-${cleanId}`.slice(0, 100);
    settings.scriptsDir = dest === "tools" ? `[TOOLS]/${perGameDir}` : perGameDir;
  } else {
    perGameDir = null;
  }
  const cleaned = stripCodeFences(String(text || ""));
  const finalNote = String(note || "").trim() || null;

  if (!cleaned.trim()) {
    await patchOriginal(env, i.token, { content: "⚠️ The script body was empty — nothing to upload." });
    return;
  }

  let filename;
  try {
    filename = buildFilename(game, settings, attachmentExt);
  } catch (err) {
    await patchOriginal(env, i.token, { content: `⚠️ ${err.message}` });
    return;
  }

  const path = settings.scriptsDir ? `${settings.scriptsDir}/${filename}` : filename;
  const bytes = new TextEncoder().encode(cleaned);
  if (bytes.length > settings.maxFileBytes) {
    await patchOriginal(env, i.token, {
      content: `⚠️ That script is ${humanSize(bytes.length)}, over the ${humanSize(settings.maxFileBytes)} limit (MAX_FILE_BYTES).`,
    });
    return;
  }

  const existingSha = await getFileSha(env, path);
  const action = existingSha ? "Update" : "Add";
  const message = `${action} ${filename} via Discord (${i.member?.user?.username || i.user?.username || "unknown"})${finalNote ? `\n\n${finalNote}` : ""}`;

  const put = await putFile(env, path, cleaned, message, existingSha);
  if (!put.ok) {
    await patchOriginal(env, i.token, { content: `❌ Upload failed. ${put.error}` });
    return;
  }

  const commit = put.data.commit || {};
  const fileUrl = `https://github.com/${slug(env)}/blob/${env.GITHUB_BRANCH || "main"}/${encodePath(path)}`;
  const rawUrl = `https://raw.githubusercontent.com/${slug(env)}/${env.GITHUB_BRANCH || "main"}/${encodePath(path)}`;

  const fields = [
    { name: "Path", value: `\`${path}\``, inline: true },
    { name: "Branch", value: `\`${env.GITHUB_BRANCH || "main"}\``, inline: true },
    { name: "Size", value: humanSize(bytes.length), inline: true },
    {
      name: "Commit",
      value: commit.sha ? `[\`${commit.sha.slice(0, 7)}\`](${commit.html_url})` : "—",
      inline: true,
    },
    { name: "File", value: `[Open on GitHub](${fileUrl})`, inline: true },
    { name: "Raw link (loadstring)", value: "```" + rawUrl + "```", inline: false },
  ];
  if (finalNote) fields.push({ name: "Your note", value: finalNote.slice(0, 1000), inline: false });

  await patchOriginal(env, i.token, {
    content: existingSha ? "♻️ Existing file overwritten (previous version is in the commit history)." : null,
    embeds: [
      {
        title: existingSha ? "♻️ Script updated" : "✅ Script added",
        description: `**${filename}** is live in \`${slug(env)}\`.`,
        url: fileUrl,
        color: 0x3ba55d,
        fields,
      },
    ],
    components: [
      {
        type: 1,
        components: [
          { type: 2, style: 1, label: "Add another script", emoji: { name: "➕" }, custom_id: "addscript_again" },
        ],
      },
    ],
  });

  if (env.LOG_CHANNEL_ID) {
    await fetch(`${API}/channels/${env.LOG_CHANNEL_ID}/messages`, {
      method: "POST",
      headers: {
        Authorization: `Bot ${env.DISCORD_TOKEN}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        content: `📥 <@${i.member?.user?.id || i.user?.id}> ${existingSha ? "updated" : "added"} \`${path}\` — [commit](${commit.html_url})${finalNote ? `\n> ${finalNote.slice(0, 300)}` : ""}`,
        allowed_mentions: { parse: [] },
      }),
    }).catch((err) => console.error("log channel failed", err));
  }
}

function readSettings(env) {
  let ext = String(env.FILE_EXTENSION ?? ".lua").trim();
  if (!ext || ["none", "no", "false", "-"].includes(ext.toLowerCase())) ext = "";
  else if (!ext.startsWith(".")) ext = "." + ext;

  return {
    scriptsDir: String(env.SCRIPTS_DIR || "").trim().replace(/^\/+|\/+$/g, ""),
    fileExtension: ext,
    filenameStyle: String(env.FILENAME_STYLE || "readable").toLowerCase(),
    maxFileBytes: Number(env.MAX_FILE_BYTES || 1_000_000),
  };
}

const BAD_PATH_CHARS = /[<>:"/\\|?*\u0000-\u001f]/g;
const FENCE = /^\s*```[A-Za-z0-9_+.#-]*[ \t]*\r?\n([\s\S]*?)\r?\n?[ \t]*```\s*$/;

function stripCodeFences(text) {
  const match = text.match(FENCE);
  return match ? match[1] : text;
}

function sanitiseGameName(game, style) {
  let name = String(game || "").normalize("NFKC").trim().replace(BAD_PATH_CHARS, "");

  if (style === "slug") {
    name = name
      .normalize("NFKD")
      .replace(/[^\x00-\x7F]/g, "")
      .replace(/[^A-Za-z0-9._-]+/g, "-")
      .replace(/-{2,}/g, "-")
      .replace(/^[-._]+|[-._]+$/g, "")
      .toLowerCase();
  } else {
    name = name.replace(/\s+/g, " ").replace(/^[.\s]+|[.\s]+$/g, "");
  }

  name = name.slice(0, 80).replace(/[.\s]+$/g, "");
  if (!name) {
    throw new Error(
      "That game name doesn't leave anything usable for a file name. Use letters/numbers, e.g. `Blox Fruits`.",
    );
  }
  return name;
}

function buildFilename(game, settings, attachmentExt) {
  let base = sanitiseGameName(game, settings.filenameStyle);
  let ext = attachmentExt || settings.fileExtension;
  if (ext && base.toLowerCase().endsWith(ext.toLowerCase())) return base;
  if (ext) base += ext;
  return base;
}

function humanSize(num) {
  const n = Number(num) || 0;
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function encodePath(path) {
  return path.split("/").map(encodeURIComponent).join("/");
}

function slug(env) {
  return `${env.GITHUB_REPO_OWNER}/${env.GITHUB_REPO_NAME}`;
}

/* -------------------------------------------------------------------- github */

function ghHeaders(env) {
  return {
    Authorization: `Bearer ${env.GITHUB_TOKEN}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "scripthub-discord-worker",
  };
}

async function ghGet(env, path) {
  try {
    const res = await fetch(
      `${GH}/repos/${slug(env)}${path ? `/${encodePath(path)}` : ""}${env.GITHUB_BRANCH && path ? `?ref=${encodeURIComponent(env.GITHUB_BRANCH)}` : ""}`,
      { headers: ghHeaders(env) },
    );
    if (!res.ok) return { ok: false, error: `HTTP ${res.status}` };
    return { ok: true, data: await res.json() };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

async function getFileSha(env, path) {
  try {
    const res = await fetch(
      `${GH}/repos/${slug(env)}/contents/${encodePath(path)}?ref=${encodeURIComponent(env.GITHUB_BRANCH || "main")}`,
      { headers: ghHeaders(env) },
    );
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`HTTP ${res.status} checking for an existing file`);
    const data = await res.json();
    return data.sha || null;
  } catch (err) {
    throw new Error(`Couldn't check the repo: ${err.message}`);
  }
}

async function putFile(env, path, text, message, sha) {
  const body = {
    message,
    content: toBase64(text),
    branch: env.GITHUB_BRANCH || "main",
  };
  if (sha) body.sha = sha;
  if (env.COMMIT_AUTHOR_NAME && env.COMMIT_AUTHOR_EMAIL) {
    body.committer = { name: env.COMMIT_AUTHOR_NAME, email: env.COMMIT_AUTHOR_EMAIL };
  }

  try {
    const res = await fetch(`${GH}/repos/${slug(env)}/contents/${encodePath(path)}`, {
      method: "PUT",
      headers: { ...ghHeaders(env), "content-type": "application/json" },
      body: JSON.stringify(body),
    });

    if (res.ok) return { ok: true, data: await res.json() };

    const detail = await res.text();
    const hints = {
      401: "GitHub rejected the token (401) — check GITHUB_TOKEN.",
      403: "403 Forbidden — the token needs 'Contents: Read and write' on this repo.",
      404: "404 Not Found — wrong repo name/branch, or the token can't see it.",
      409: "409 Conflict — the file changed while uploading. Try again.",
      422: "422 — the branch doesn't exist, or the file is too large.",
    };
    return { ok: false, error: hints[res.status] || `HTTP ${res.status}: ${detail.slice(0, 300)}` };
  } catch (err) {
    return { ok: false, error: `Couldn't reach GitHub: ${err.message}` };
  }
}

function toBase64(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  const chunk = 8192;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

/* ------------------------------------------------------------------- discord */

async function patchOriginal(env, token, payload) {
  const url = `${API}/webhooks/${env.DISCORD_APPLICATION_ID}/${token}/messages/@original`;
  const res = await fetch(url, {
    method: "PATCH",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    console.error("patch original failed", res.status, await res.text());
  }
}

/* ---------------------------------------------------------------- admin routes */

async function adminRoute(request, env, url) {
  const key = url.searchParams.get("key") || "";
  if (!env.ADMIN_KEY || key !== env.ADMIN_KEY) {
    return new Response("Forbidden — add ?key=YOUR_ADMIN_KEY", { status: 403 });
  }

  if (url.pathname === "/admin/register") {
    const guildId = env.DISCORD_GUILD_ID;
    const endpoint = guildId
      ? `${API}/applications/${env.DISCORD_APPLICATION_ID}/guilds/${guildId}/commands`
      : `${API}/applications/${env.DISCORD_APPLICATION_ID}/commands`;

    const res = await fetch(endpoint, {
      method: "PUT",
      headers: {
        Authorization: `Bot ${env.DISCORD_TOKEN}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(COMMANDS),
    });

    const text = await res.text();
    if (!res.ok) {
      return new Response(`Registration failed (${res.status}):\n${text}`, { status: 500 });
    }
    return new Response(
      `✅ Registered ${COMMANDS.length} commands ${guildId ? `in guild ${guildId} (instant)` : "globally (may take up to 1 hour)"}.\n\n${text}`,
      { headers: { "content-type": "text/plain" } },
    );
  }

  if (url.pathname === "/admin/check") {
    const missing = [
      "DISCORD_PUBLIC_KEY",
      "DISCORD_APPLICATION_ID",
      "DISCORD_TOKEN",
      "GITHUB_TOKEN",
      "GITHUB_REPO_OWNER",
      "GITHUB_REPO_NAME",
    ].filter((k) => !env[k]);

    const roles =
      splitList(env.ALLOWED_ROLE_NAMES).length || splitList(env.ALLOWED_ROLE_IDS).length
        ? "ok"
        : "MISSING — set ALLOWED_ROLE_NAMES or ALLOWED_ROLE_IDS";

    const repo = await ghGet(env, "");
    return jsonResponse({
      missing_required: missing,
      allowed_roles: roles,
      github: repo.ok ? `ok (${repo.data.full_name})` : `error (${repo.error})`,
      scripts_dir: env.SCRIPTS_DIR || "(repo root)",
      file_extension: env.FILE_EXTENSION || "(from uploaded file)",
    });
  }

  return new Response("Unknown admin route. Try /admin/register or /admin/check", { status: 404 });
}

const COMMANDS = [
  {
    name: "addscript",
    description: "Add a script to the hub — opens a form",
    type: 1,
    options: [
      {
        type: 11,
        name: "file",
        description: "Optional: upload the script as a file (for scripts over 4000 characters)",
        required: false,
      },
    ],
  },
  {
    name: "scripthub",
    description: "Script hub bot info",
    type: 1,
    options: [
      { type: 1, name: "status", description: "Check the GitHub connection and settings" },
      {
        type: 1,
        name: "list",
        description: "List scripts in the repo folder",
        options: [
          { type: 3, name: "search", description: "Optional text filter", required: false },
        ],
      },
    ],
  },
];

/* -------------------------------------------------------------------- helpers */

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function ephemeral(content) {
  return jsonResponse({ type: RT.MESSAGE, data: { content, flags: EPHEMERAL } });
}
