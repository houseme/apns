"use strict";

const byId = id => document.getElementById(id);
const langKey = "apns-new.language";
const translations = [...document.querySelectorAll("[data-zh]")].map(node => ({
  node, en: node.textContent, zh: node.dataset.zh
}));
const originalTitle = document.title;
const description = document.querySelector('meta[name="description"]');
const originalDescription = description.content;
const rustSource = byId("rust").textContent;
const notice = document.querySelector(".art .notice");
const compactCopy = document.querySelector('[data-copy="json"]');
let chinese = false;
let compact = "";
let toastTimer;

function local(en, zh) {
  return chinese ? zh : en;
}

function setLanguage(zh) {
  chinese = zh;
  // Translate untouched example values, never user input.
  const title = notice.querySelector("strong");
  const body = notice.querySelector("span");
  const defaultTitle = byId("title").value === title.textContent;
  const defaultBody = byId("body").value === body.textContent;
  document.documentElement.lang = local("en", "zh-CN");
  document.title = local(originalTitle, "apns-new · Rust 苹果推送通知客户端");
  description.content = local(originalDescription, "使用 apns-new 在 Rust 中构建苹果推送通知。预览 JSON 内容、检查字节数，通过 HTTP/2 发送第一条沙盒通知。");
  for (const entry of translations) entry.node.textContent = local(entry.en, entry.zh);
  const toggle = byId("language").querySelector("span");
  toggle.textContent = local("中文", "English");
  toggle.lang = local("zh-CN", "en");
  if (defaultTitle) byId("title").value = title.textContent;
  if (defaultBody) byId("body").value = body.textContent;
  highlight("rust", local(rustSource, rustSource.replace('"Build complete", "Ready to test."', '"构建完成", "可以开始测试了。"')));
  document.querySelector(".toast").textContent = "";
  update();
}

// Only color plain text. User-supplied JSON is never interpreted as HTML.
function highlight(id, source) {
  const code = byId(id);
  const tokens = /"(?:[^"\\]|\\.)*"|\b(?:use|async|fn|let|dyn)\b|\b[A-Z]\w*/g;
  let offset = 0;
  code.replaceChildren();
  for (const match of source.matchAll(tokens)) {
    const token = document.createElement("span");
    const text = match[0];
    token.className = text.startsWith('"')
      ? (source[match.index + text.length] === ":" ? "name" : "string")
      : (/^[A-Z]/.test(text) ? "name" : "keyword");
    token.textContent = text;
    code.append(source.slice(offset, match.index), token);
    offset = match.index + text.length;
  }
  code.append(source.slice(offset));
}

function reset() {
  byId("alert").checked = true;
  byId("title").value = notice.querySelector("strong").textContent;
  byId("body").value = notice.querySelector("span").textContent;
  byId("sound").checked = true;
  byId("data").value = '{\n  "sync": "inbox"\n}';
  update();
}

function update() {
  const silent = byId("background").checked;
  byId("alert-fields").hidden = silent;
  byId("background-fields").hidden = !silent;
  byId("preview").hidden = silent;
  byId("silent").hidden = !silent;
  byId("priority").textContent = "apns-priority: " + (silent ? 5 : 10);
  let payload;
  let warning = "";
  if (silent) {
    try {
      const data = JSON.parse(byId("data").value, (_, value) => {
        if (typeof value === "number" && (!Number.isFinite(value) || Math.abs(value) > Number.MAX_SAFE_INTEGER)) {
          throw new RangeError();
        }
        return value;
      });
      if (!data || typeof data !== "object" || Array.isArray(data)) {
        warning = local("Enter a JSON object.", "请输入 JSON 对象。");
      } else if (Object.hasOwn(data, "aps") || Object.hasOwn(data, "mdm")) {
        warning = local("Remove the reserved aps and mdm keys.", "请移除保留字段 aps 和 mdm。");
      } else {
        payload = { aps: { "content-available": 1 }, ...data };
      }
    } catch (error) {
      warning = error instanceof RangeError
        ? local("Check the nesting depth or quote large numbers.", "请检查嵌套层级，或将大数值改为字符串。")
        : local("Check the JSON syntax.", "请检查 JSON 语法。");
    }
  } else {
    const title = byId("title").value;
    const body = byId("body").value;
    byId("preview-title").textContent = title;
    byId("preview-body").textContent = body;
    payload = { aps: { alert: { title, body } } };
    if (byId("sound").checked) payload.aps.sound = "default";
    if (!title.trim() && !body.trim()) {
      warning = local("Enter a title or body.", "请输入标题或正文。");
    }
  }
  let formatted = "";
  try {
    compact = payload ? JSON.stringify(payload) : "";
    // Keep the preview compact for large payloads.
    formatted = compact.length > 4096 ? compact : JSON.stringify(payload, null, 2) || "";
    if (formatted.length > 16384) formatted = compact;
  } catch {
    compact = "";
    warning = local("Reduce the JSON nesting depth.", "请减少 JSON 嵌套层级。");
  }
  const bytes = new TextEncoder().encode(compact).length;
  byId("size").textContent = (compact ? bytes : "—") + local(" / 4096 bytes", " / 4096 字节");
  if (bytes > 4096) warning = local("Payload exceeds the 4096-byte limit.", "推送内容超过 4096 字节限制。");
  byId("warning").textContent = warning;
  compactCopy.disabled = Boolean(warning);
  highlight("json", formatted);
}

async function copy(id) {
  const message = document.querySelector(".toast");
  clearTimeout(toastTimer);
  try {
    await navigator.clipboard.writeText(id === "json" ? compact : byId(id).textContent);
    message.textContent = id === "json"
      ? local("Compact JSON copied", "已复制紧凑 JSON")
      : local("Code copied", "已复制代码");
  } catch {
    const selection = window.getSelection();
    selection.selectAllChildren(byId(id));
    message.textContent = local("Text selected. Use your browser’s Copy command.", "已选中文本，请使用浏览器的复制命令。");
  }
  toastTimer = setTimeout(() => { message.textContent = ""; }, 3200);
}

try {
  chinese = localStorage.getItem(langKey) === "zh";
} catch {
  // File URLs and private browsing may disallow storage.
}
setLanguage(chinese);
reset();
byId("language").hidden = false;
byId("language").addEventListener("click", () => {
  setLanguage(!chinese);
  try {
    localStorage.setItem(langKey, local("en", "zh"));
  } catch {
    // Keep the current document usable without storage.
  }
});
byId("reset").addEventListener("click", reset);
document.querySelector(".form").addEventListener("input", update);
for (const button of document.querySelectorAll("[data-copy]")) {
  button.hidden = false;
  button.addEventListener("click", () => copy(button.dataset.copy));
}
byId("playground").hidden = false;
for (const link of document.querySelectorAll('a[href="#playground"]')) link.hidden = false;
