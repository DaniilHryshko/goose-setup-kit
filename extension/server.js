#!/usr/bin/env node
// Goose extension (MCP over stdio, no dependencies):
//   effort_get    - show the configured Claude Code effort level
//   effort_set    - change it (writes ~/.claude/settings.json)
//   token_usage   - token usage of the current / latest Claude Code session
const fs = require("fs");
const path = require("path");
const os = require("os");
const readline = require("readline");

const CLAUDE_DIR = path.join(os.homedir(), ".claude");
const SETTINGS = path.join(CLAUDE_DIR, "settings.json");
const PROJECTS = path.join(CLAUDE_DIR, "projects");
const LEVELS = ["low", "medium", "high", "xhigh", "max", "default"];

function readSettings() {
  try { return JSON.parse(fs.readFileSync(SETTINGS, "utf8")); } catch { return {}; }
}

function effortGet() {
  const s = readSettings();
  const lines = [`Уровень effort по умолчанию: ${s.effortLevel || "не задан (модель решает сама, обычно medium)"}`];
  for (const [m, v] of Object.entries(s.modelSettings || {})) {
    if (v && v.effortLevel) lines.push(`  ${m}: ${v.effortLevel} (переопределяет общий)`);
  }
  if (process.env.CLAUDE_EFFORT) lines.push(`В текущей сессии сейчас: ${process.env.CLAUDE_EFFORT}`);
  lines.push(`Доступно: ${LEVELS.join(", ")}`);
  return lines.join("\n");
}

function effortSet({ level, model }) {
  level = String(level || "").toLowerCase().trim();
  if (!LEVELS.includes(level)) throw new Error(`Неизвестный уровень "${level}". Доступно: ${LEVELS.join(", ")}`);
  const s = readSettings();
  if (fs.existsSync(SETTINGS) && !fs.existsSync(SETTINGS + ".bak-effort")) fs.copyFileSync(SETTINGS, SETTINGS + ".bak-effort");
  const apply = (obj) => { if (level === "default") delete obj.effortLevel; else obj.effortLevel = level; };
  if (model) {
    s.modelSettings = s.modelSettings || {};
    s.modelSettings[model] = s.modelSettings[model] || {};
    apply(s.modelSettings[model]);
  } else {
    apply(s);
    // per-model values override the global one, so keep them in sync
    for (const v of Object.values(s.modelSettings || {})) if (v && v.effortLevel) apply(v);
  }
  fs.mkdirSync(CLAUDE_DIR, { recursive: true });
  fs.writeFileSync(SETTINGS, JSON.stringify(s, null, 2) + "\n");
  return `Effort ${model ? `для ${model} ` : ""}установлен: ${level}.\n` +
    `Применится в следующем новом чате Goose (текущий чат продолжит работать на прежнем уровне).`;
}

function latestSessionFile() {
  const id = process.env.CLAUDE_CODE_SESSION_ID;
  let best = null;
  for (const dir of fs.existsSync(PROJECTS) ? fs.readdirSync(PROJECTS) : []) {
    const full = path.join(PROJECTS, dir);
    let files; try { files = fs.readdirSync(full); } catch { continue; }
    for (const f of files) {
      if (!f.endsWith(".jsonl")) continue;
      const p = path.join(full, f);
      if (id && f === id + ".jsonl") return p;
      const t = fs.statSync(p).mtimeMs;
      if (!best || t > best.t) best = { p, t };
    }
  }
  return best && best.p;
}

const fmt = (n) => n.toLocaleString("ru-RU");

function tokenUsage() {
  const file = latestSessionFile();
  if (!file) return "Журналы сессий Claude Code не найдены.";
  const byMsg = new Map(); // a message is written in several lines; keep the last usage per id
  let model = "";
  for (const line of fs.readFileSync(file, "utf8").split("\n")) {
    if (!line.includes('"usage"')) continue;
    let e; try { e = JSON.parse(line); } catch { continue; }
    const m = e.message;
    if (e.type !== "assistant" || !m || !m.usage) continue;
    byMsg.set(m.id || e.uuid, m.usage);
    model = m.model || model;
  }
  const t = { in: 0, cw: 0, cr: 0, out: 0, think: 0 };
  let last = null;
  for (const u of byMsg.values()) {
    t.in += u.input_tokens || 0;
    t.cw += u.cache_creation_input_tokens || 0;
    t.cr += u.cache_read_input_tokens || 0;
    t.out += u.output_tokens || 0;
    t.think += (u.output_tokens_details && u.output_tokens_details.thinking_tokens) || 0;
    last = u;
  }
  const ctx = last ? (last.input_tokens || 0) + (last.cache_creation_input_tokens || 0) + (last.cache_read_input_tokens || 0) : 0;
  return [
    `Сессия: ${path.basename(file, ".jsonl")}${model ? ` (${model})` : ""}`,
    `Запросов к модели: ${byMsg.size}`,
    `Вход: ${fmt(t.in)} новых + ${fmt(t.cw)} запись в кэш + ${fmt(t.cr)} чтение из кэша`,
    `Выход: ${fmt(t.out)} (из них на размышления: ${fmt(t.think)})`,
    `Всего обработано: ${fmt(t.in + t.cw + t.cr + t.out)}`,
    `Текущий размер контекста: ${fmt(ctx)}`,
    last ? `Последний запрос: вход ${fmt(ctx)}, выход ${fmt(last.output_tokens || 0)}` : "",
  ].filter(Boolean).join("\n");
}

const TOOLS = [
  { name: "effort_get", description: "Показать текущий уровень рассуждения (effort) Claude.",
    inputSchema: { type: "object", properties: {} }, run: effortGet },
  { name: "effort_set", description: "Установить уровень рассуждения (effort) Claude: low, medium, high, xhigh, max или default (сбросить). Вызывай только по прямой просьбе пользователя.",
    inputSchema: { type: "object", properties: {
      level: { type: "string", enum: LEVELS },
      model: { type: "string", description: "Необязательно: id модели, например claude-opus-5-5" } },
      required: ["level"] }, run: effortSet },
  { name: "token_usage", description: "Показать расход токенов текущей сессии Claude: вход, выход, кэш, размышления, размер контекста.",
    inputSchema: { type: "object", properties: {} }, run: tokenUsage },
];

const send = (msg) => process.stdout.write(JSON.stringify(msg) + "\n");
readline.createInterface({ input: process.stdin }).on("line", (line) => {
  let req; try { req = JSON.parse(line); } catch { return; }
  const { id, method, params } = req;
  if (id === undefined) return; // notification
  const reply = (result) => send({ jsonrpc: "2.0", id, result });
  if (method === "initialize") return reply({
    protocolVersion: (params && params.protocolVersion) || "2025-06-18",
    capabilities: { tools: {} }, serverInfo: { name: "effort-tokens", version: "1.0.0" } });
  if (method === "ping") return reply({});
  if (method === "tools/list") return reply({ tools: TOOLS.map(({ run, ...t }) => t) });
  if (method === "tools/call") {
    const tool = TOOLS.find((t) => t.name === params.name);
    if (!tool) return send({ jsonrpc: "2.0", id, error: { code: -32602, message: "Unknown tool" } });
    try { return reply({ content: [{ type: "text", text: tool.run(params.arguments || {}) }] }); }
    catch (e) { return reply({ isError: true, content: [{ type: "text", text: e.message }] }); }
  }
  send({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
});
