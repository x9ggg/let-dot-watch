"use strict";

// 「交给 Dot」: send the current tab URL to let-dot-watch `POST /api/ingest` (priority-0 share).
// Settings (server URL + ingest.key) live only in chrome.storage.local.

const $ = (id) => document.getElementById(id);
const SUPPORTED = /(youtube\.com|youtu\.be|bilibili\.com|b23\.tv|xiaohongshu\.com|xhslink\.com|douyin\.com)/i;

let tabUrl = "";

function setStatus(text, kind) {
  const el = $("status");
  el.textContent = text;
  el.className = kind || "";
}

function normalizeServer(raw) {
  const value = (raw || "").trim().replace(/\/+$/, "");
  if (!value) return "";
  const parsed = new URL(value); // throws on invalid input
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("地址必须以 http:// 或 https:// 开头");
  }
  return parsed.origin;
}

async function loadSettings() {
  const { server = "", ingestKey = "" } = await chrome.storage.local.get(["server", "ingestKey"]);
  return { server, ingestKey };
}

async function saveSettings() {
  let server;
  try {
    server = normalizeServer($("server").value);
  } catch (err) {
    setStatus("地址无效：" + err.message, "err");
    return;
  }
  const ingestKey = $("key").value.trim();
  if (!server || !ingestKey) {
    setStatus("请同时填写 let-dot-watch 地址和 ingest.key", "err");
    return;
  }
  // Ask for access to just this one origin (user gesture required).
  const granted = await chrome.permissions.request({ origins: [server + "/*"] });
  if (!granted) {
    setStatus("未授予访问该地址的权限，无法提交", "err");
    return;
  }
  await chrome.storage.local.set({ server, ingestKey });
  $("key").value = "";
  $("settings").open = false;
  setStatus("已保存 ✓", "ok");
  refreshButton(true);
}

function refreshButton(configured) {
  $("send").disabled = !configured || !tabUrl;
}

async function send() {
  const { server, ingestKey } = await loadSettings();
  if (!server || !ingestKey) {
    $("settings").open = true;
    setStatus("请先完成设置", "err");
    return;
  }
  $("send").disabled = true;
  setStatus("提交中…", "busy");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const resp = await fetch(server + "/api/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + ingestKey },
      body: JSON.stringify({ url: tabUrl }),
      signal: controller.signal,
      credentials: "omit",
    });
    let body = {};
    try { body = await resp.json(); } catch (_) { /* non-JSON */ }
    if (resp.ok || resp.status === 409) {
      const id = body.item_id != null ? `（#${body.item_id}）` : "";
      const dup = resp.status === 409 || body.duplicate ? "已在队列/已处理" : "已插队处理";
      setStatus(`✓ ${dup}${id}，完整出稿后 Dot 会主动来聊`, "ok");
    } else if (resp.status === 401 || resp.status === 403) {
      setStatus("✗ ingest.key 不正确（" + resp.status + "），请重新设置", "err");
      $("settings").open = true;
    } else {
      const detail = typeof body.detail === "string" ? body.detail : resp.statusText;
      setStatus(`✗ 提交失败 HTTP ${resp.status}：${detail}`, "err");
    }
  } catch (err) {
    const msg = err.name === "AbortError" ? "超时（15 秒）" : "无法连接 let-dot-watch";
    setStatus(`✗ ${msg}，请检查地址与网络（${server}）`, "err");
  } finally {
    clearTimeout(timer);
    $("send").disabled = false;
  }
}

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabUrl = tab && tab.url && /^https?:/i.test(tab.url) ? tab.url : "";
  $("url").textContent = tabUrl || "当前页面不是网页链接";
  $("url").title = tabUrl;
  const { server, ingestKey } = await loadSettings();
  $("server").value = server;
  if (!server || !ingestKey) {
    $("settings").open = true;
    setStatus("首次使用：填写地址与 ingest.key 后保存", "busy");
  } else if (tabUrl && !SUPPORTED.test(tabUrl)) {
    setStatus("提示：仅支持 YouTube / B 站 / 小红书 / 抖音", "busy");
  }
  refreshButton(Boolean(server && ingestKey));
  $("send").addEventListener("click", send);
  $("save").addEventListener("click", saveSettings);
}

init().catch((err) => setStatus("初始化失败：" + err.message, "err"));
