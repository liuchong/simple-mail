const tokenKey = "simple.mail.token";
const emailKey = "simple.mail.email";

const gate = document.querySelector("#gate");
const gateForm = document.querySelector("#gate-form");
const gateEmail = document.querySelector("#gate-email");
const gateToken = document.querySelector("#gate-token");
const gateError = document.querySelector("#gate-error");
const shell = document.querySelector("#shell");
const workspace = document.querySelector("#workspace");
const mailboxInput = document.querySelector("#mailbox");
const listMeta = document.querySelector("#list-meta");
const list = document.querySelector("#list");
const reader = document.querySelector("#reader");
const back = document.querySelector("#back");
const sendForm = document.querySelector("#send-form");
const sendTo = document.querySelector("#send-to");
const sendSubject = document.querySelector("#send-subject");
const sendText = document.querySelector("#send-text");
const sendStatus = document.querySelector("#send-status");
const sendButton = document.querySelector("#send-button");
const sentKeys = new Set();
let sending = false;

const state = {
  token: sessionStorage.getItem(tokenKey) || "",
  email: sessionStorage.getItem(emailKey) || "",
  messages: [],
  retained: 0,
  ttlSeconds: 0,
  selectedId: "",
  detail: null,
  tab: "body",
  bodyMode: "html",
  source: "",
  sourceNote: "",
  openParts: {},
  error: "",
};

gateForm.addEventListener("submit", (event) => {
  event.preventDefault();
  state.token = gateToken.value.trim();
  state.email = gateEmail.value.trim().toLowerCase();
  sessionStorage.setItem(tokenKey, state.token);
  sessionStorage.setItem(emailKey, state.email);
  enter().catch((error) => showGate(error.message));
});

document.querySelector("#switch-form").addEventListener("submit", (event) => {
  event.preventDefault();
  state.email = mailboxInput.value.trim().toLowerCase();
  sessionStorage.setItem(emailKey, state.email);
  state.selectedId = "";
  state.detail = null;
  workspace.classList.remove("reading-open");
  enter().catch((error) => {
    state.error = error.message;
    render();
  });
});

document.querySelector("#compose").addEventListener("click", () => {
  state.selectedId = "";
  state.detail = null;
  sendStatus.textContent = "";
  sendStatus.className = "";
  sendForm.hidden = false;
  reader.hidden = true;
  workspace.classList.add("reading-open");
  render();
});

sendForm.addEventListener("submit", (event) => {
  event.preventDefault();
  sendMail().catch((error) => {
    sendStatus.className = "form-error";
    sendStatus.textContent = error.message;
  });
});

for (const field of [sendTo, sendSubject, sendText]) {
  field.addEventListener("input", () => {
    if (sending) return;
    sendButton.disabled = sentKeys.has(canonicalMail());
    if (!sendButton.disabled && sendStatus.textContent.startsWith("这封邮件已经发送")) {
      sendStatus.textContent = "";
    }
  });
}

document.querySelector("#refresh").addEventListener("click", () => {
  loadList().catch((error) => {
    state.error = error.message;
    render();
  });
});

document.querySelector("#lock").addEventListener("click", () => {
  sessionStorage.removeItem(tokenKey);
  state.token = "";
  showGate("");
});

back.addEventListener("click", () => {
  workspace.classList.remove("reading-open");
  sendForm.hidden = true;
  reader.hidden = false;
});

document.addEventListener("keydown", (event) => {
  if (event.target.matches("input, textarea")) return;
  if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
  if (!state.messages.length) return;
  event.preventDefault();
  const index = state.messages.findIndex((item) => item.id === state.selectedId);
  const next = event.key === "ArrowDown" ? index + 1 : index - 1;
  const message = state.messages[Math.max(0, Math.min(state.messages.length - 1, next < 0 ? 0 : next))];
  if (message) selectMessage(message.id);
});

if (state.token && state.email) {
  gateEmail.value = state.email;
  gateToken.value = state.token;
  enter().catch((error) => showGate(error.message));
}

setInterval(() => {
  if (document.visibilityState !== "visible" || !state.token || shell.hidden) return;
  loadList().catch(() => {});
}, 15000);

async function enter() {
  gateError.textContent = "";
  if (!state.token || !state.email) {
    showGate("请填写收件地址和访问令牌");
    return;
  }
  gate.hidden = true;
  shell.hidden = false;
  mailboxInput.value = state.email;
  await loadList();
}

function showGate(message) {
  gate.hidden = false;
  shell.hidden = true;
  gateError.textContent = message || "";
  gateEmail.value = state.email;
}

async function loadList() {
  const data = await api(`/v1/inbox?email=${encodeURIComponent(state.email)}`);
  state.email = data.email;
  state.messages = data.messages;
  state.retained = data.retained;
  state.ttlSeconds = data.ttl_seconds;
  state.error = "";
  mailboxInput.value = state.email;
  if (state.selectedId && !state.messages.some((item) => item.id === state.selectedId)) {
    state.selectedId = "";
    state.detail = null;
  }
  render();
}

function canonicalMail() {
  return [
    state.email.trim().toLowerCase(),
    sendTo.value.trim().toLowerCase(),
    sendSubject.value,
    sendText.value,
  ].join("\n");
}

function releaseSendButton() {
  sending = false;
  sendButton.textContent = "发送";
  sendButton.disabled = sentKeys.has(canonicalMail());
}

async function sendMail() {
  if (sending) return;
  const key = canonicalMail();
  if (sentKeys.has(key)) {
    sendButton.disabled = true;
    sendStatus.className = "send-status";
    sendStatus.textContent = "这封邮件已经发送";
    return;
  }
  sending = true;
  sendButton.disabled = true;
  sendButton.textContent = "正在发送";
  sendStatus.className = "send-status";
  sendStatus.textContent = "正在发送";
  const response = await fetch("/v1/email/send", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${state.token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from: state.email,
      to: sendTo.value.trim(),
      subject: sendSubject.value,
      text: sendText.value,
    }),
  });
  if (response.status === 401) {
    releaseSendButton();
    showGate("访问令牌无效");
    throw new Error("访问令牌无效");
  }
  if (!response.ok) {
    releaseSendButton();
    throw new Error(await errorMessage(response));
  }
  const data = await response.json();
  sentKeys.add(key);
  const mark = data.digest ? data.digest.slice(0, 12) : "";
  sendStatus.className = "send-status";
  sendStatus.textContent = mark ? `${data.message || "已发送"} ${mark}` : data.message || "已发送";
  releaseSendButton();
  if (data.id) {
    sendForm.hidden = true;
    reader.hidden = false;
    await loadList();
    await selectMessage(data.id);
  }
}

async function selectMessage(id) {
  sendForm.hidden = true;
  reader.hidden = false;
  state.selectedId = id;
  state.tab = "body";
  state.source = "";
  state.sourceNote = "";
  state.openParts = {};
  workspace.classList.add("reading-open");
  render();
  try {
    state.detail = await api(`/v1/email/message?email=${encodeURIComponent(state.email)}&id=${encodeURIComponent(id)}`);
    state.bodyMode = state.detail.message && state.detail.message.html ? "html" : "plain";
    state.error = "";
  } catch (error) {
    state.detail = null;
    state.error = error.message;
  }
  render();
}

function render() {
  const hours = state.ttlSeconds % 3600 === 0 ? `${state.ttlSeconds / 3600} 小时` : `${state.ttlSeconds} 秒`;
  listMeta.textContent = state.messages.length
    ? `${state.messages.length} 封 · 每个地址保留最近 ${state.retained} 封 · 保存 ${hours}`
    : `每个地址保留最近 ${state.retained} 封 · 保存 ${hours}`;
  list.replaceChildren();
  if (!state.messages.length) {
    list.append(node("p", "empty", "这个地址还没有邮件。"));
  }
  for (const item of state.messages) {
    const button = node("button", "mail-item");
    button.type = "button";
    if (item.id === state.selectedId) button.setAttribute("aria-current", "true");
    button.addEventListener("click", () => selectMessage(item.id));
    const avatar = node("span", "avatar", initial(item.from || item.subject));
    const body = node("span");
    const row = node("span", "row");
    const when = node("span", "when", formatTime(item.date || item.received_at));
    if (item.has_attachment) when.prepend(node("span", "paperclip", "附件 "));
    row.append(node("span", "sender", displayName(item.from)), when);
    const subject = node("span", "subject-line", item.subject || "（无主题）");
    body.append(row, subject, node("span", "preview", item.preview || ""));
    button.append(avatar, body);
    list.append(button);
  }
  renderReader();
}

function renderReader() {
  reader.replaceChildren();
  if (state.error) reader.append(node("p", "form-error", state.error));
  if (!state.selectedId) {
    reader.append(node("p", "placeholder", "选择一封邮件"));
    return;
  }
  if (!state.detail) {
    reader.append(node("p", "placeholder", "正在读取…"));
    return;
  }
  const detail = state.detail;
  const message = detail.message;
  const article = node("article", "reading");
  if (!message) {
    article.append(node("h1", null, "这封邮件无法解析"));
    article.append(node("p", "note", detail.parse_error || "归档还在，协议结构没有解析出来。"));
    article.append(downloadButton("下载原始报文", () => downloadSource()));
    reader.append(article);
    return;
  }
  article.append(node("h1", null, message.subject || "（无主题）"));
  article.append(facts(message, detail));
  if (message.attachments.length) {
    const chips = node("div", "chips");
    for (const attachment of message.attachments) {
      const label = attachment.filename || attachment.content_type;
      chips.append(downloadButton(`${label} · ${formatSize(attachment.size)}`, () => downloadPart(attachment.path, attachment.filename)));
    }
    article.append(chips);
  }
  article.append(tabs());
  article.append(renderTab(message, detail));
  reader.append(article);
}

function facts(message, detail) {
  const list = node("dl", "facts");
  addFact(list, "发件人", formatAddresses(message.from));
  addFact(list, "收件人", formatAddresses(message.to));
  if (message.cc.length) addFact(list, "抄送", formatAddresses(message.cc));
  if (message.bcc.length) addFact(list, "密送", formatAddresses(message.bcc));
  if (message.reply_to.length) addFact(list, "回复", formatAddresses(message.reply_to));
  const written = message.date_timestamp ? formatFull(message.date_timestamp * 1000) : message.date;
  addFact(list, "日期", written || formatFull(detail.received_at));
  addFact(list, "到达", formatFull(detail.received_at));
  return list;
}

function addFact(list, label, value) {
  if (!value) return;
  list.append(node("dt", null, label), node("dd", null, value));
}

function tabs() {
  const bar = node("div", "tabs");
  bar.setAttribute("role", "tablist");
  for (const [id, label] of [["body", "正文"], ["structure", "结构"], ["headers", "协议"], ["source", "原文"]]) {
    const button = node("button", null, label);
    button.type = "button";
    button.setAttribute("role", "tab");
    button.setAttribute("aria-selected", state.tab === id ? "true" : "false");
    button.addEventListener("click", () => {
      state.tab = id;
      if (id === "source" && !state.source) {
        loadSource().then(render).catch((error) => {
          state.sourceNote = error.message;
          render();
        });
      }
      render();
    });
    bar.append(button);
  }
  return bar;
}

function renderTab(message, detail) {
  const panel = node("div", "panel");
  if (state.tab === "body") panel.append(renderBody(message));
  if (state.tab === "structure") panel.append(renderTree(message.tree));
  if (state.tab === "headers") panel.append(renderProtocol(message, detail));
  if (state.tab === "source") panel.append(renderSource());
  return panel;
}

function renderBody(message) {
  const wrap = node("div");
  if (message.html && message.plain) {
    const switcher = node("div", "body-switch");
    switcher.append(modeButton("html", "网页"), modeButton("plain", "纯文本"));
    wrap.append(switcher);
  }
  if (state.bodyMode === "html" && message.html) {
    wrap.append(node("p", "note", "远程图片、外部样式和脚本不会加载。文内图片来自邮件自己的内嵌资源。"));
    const frame = document.createElement("iframe");
    frame.className = "frame";
    frame.setAttribute("sandbox", "");
    frame.referrerPolicy = "no-referrer";
    frame.title = "邮件正文";
    frame.srcdoc = sandboxed(message.html);
    wrap.append(frame);
    return wrap;
  }
  wrap.append(node("pre", "plain", message.plain || "这封邮件没有可直接阅读的文本。可以在结构和原文里查看各个部分。"));
  return wrap;
}

function modeButton(mode, label) {
  const button = node("button", null, label);
  button.type = "button";
  button.setAttribute("aria-pressed", state.bodyMode === mode ? "true" : "false");
  button.addEventListener("click", () => {
    state.bodyMode = mode;
    render();
  });
  return button;
}

function renderTree(part) {
  const block = node("div", "tree-node");
  const row = node("button", "part");
  row.type = "button";
  const title = node("span");
  title.append(node("b", null, part.content_type || "message"));
  const extra = [roleLabel(part.role), part.filename, part.content_id].filter(Boolean).join(" · ");
  if (extra) title.append(document.createTextNode(`  ${extra}`));
  row.append(title, node("small", null, formatSize(part.size)));
  row.addEventListener("click", () => {
    state.openParts[part.path || "root"] = !state.openParts[part.path || "root"];
    render();
  });
  block.append(row);
  if (state.openParts[part.path || "root"]) {
    const meta = node("p", "part-meta", [part.charset && `charset=${part.charset}`, part.transfer_encoding && `编码 ${part.transfer_encoding}`, part.disposition].filter(Boolean).join(" · "));
    block.append(meta);
    if (part.subject) block.append(node("p", null, part.subject));
    if (part.warning) block.append(node("p", "form-error", part.warning));
    if (part.text) block.append(node("pre", "part-body", part.text));
    if (part.headers && part.headers.length) block.append(renderHeaders(part.headers));
    block.append(downloadButton("下载此部分", () => downloadPart(part.path, part.filename)));
  }
  for (const child of part.children || []) block.append(renderTree(child));
  return block;
}

function renderProtocol(message, detail) {
  const wrap = node("div");
  wrap.append(node("h2", "section-title", "SMTP 信封"));
  const envelope = node("dl", "facts");
  addFact(envelope, "MAIL FROM", detail.envelope.mail_from || "<>");
  addFact(envelope, "RCPT TO", (detail.envelope.rcpt_to || []).join(", "));
  addFact(envelope, "对端", detail.envelope.peer);
  wrap.append(envelope);
  wrap.append(node("h2", "section-title", "信头"));
  wrap.append(renderHeaders(message.headers));
  if (message.message_id.length || message.references.length) {
    wrap.append(node("h2", "section-title", "会话"));
    const thread = node("dl", "facts");
    if (message.message_id.length) addFact(thread, "Message-ID", message.message_id.join(" "));
    if (message.in_reply_to.length) addFact(thread, "In-Reply-To", message.in_reply_to.join(" "));
    if (message.references.length) addFact(thread, "References", message.references.join(" "));
    wrap.append(thread);
  }
  return wrap;
}

function renderHeaders(headers) {
  const wrap = node("div", "header-list");
  for (const header of headers) {
    const row = node("div", "header-row");
    row.append(node("div", "name", header.name));
    const value = node("div");
    value.append(node("div", "value", header.value));
    if (header.raw_value && header.raw_value !== header.value) {
      value.append(node("div", "raw", header.raw_value));
    }
    row.append(value);
    wrap.append(row);
  }
  return wrap;
}

function renderSource() {
  const wrap = node("div");
  if (state.sourceNote) wrap.append(node("p", "note", state.sourceNote));
  if (!state.source) {
    wrap.append(node("p", "placeholder", "正在读取原文…"));
    return wrap;
  }
  const pre = node("pre", "source");
  const split = splitSource(state.source);
  if (split.head) pre.append(node("span", "head", split.head));
  pre.append(document.createTextNode(split.body));
  wrap.append(pre);
  wrap.append(downloadButton("下载原始字节", () => downloadSource()));
  return wrap;
}

async function loadSource() {
  const response = await fetch(`/v1/email/source?email=${encodeURIComponent(state.email)}&id=${encodeURIComponent(state.selectedId)}`, {
    headers: { Authorization: `Bearer ${state.token}` },
  });
  if (response.status === 401) {
    showGate("访问令牌无效");
    throw new Error("访问令牌无效");
  }
  if (!response.ok) throw new Error(await errorMessage(response));
  const bytes = new Uint8Array(await response.arrayBuffer());
  try {
    state.source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    state.sourceNote = "";
  } catch {
    state.source = new TextDecoder("iso-8859-1").decode(bytes);
    state.sourceNote = "原文含有非 UTF-8 字节，这里按 Latin-1 显示。下载得到未改动的原始字节。";
  }
}

async function downloadPart(path, filename) {
  const response = await authorized(`/v1/email/part?email=${encodeURIComponent(state.email)}&id=${encodeURIComponent(state.selectedId)}&path=${encodeURIComponent(path || "")}`);
  saveBlob(await response.blob(), filename || "part.bin");
}

async function downloadSource() {
  const response = await authorized(`/v1/email/source?email=${encodeURIComponent(state.email)}&id=${encodeURIComponent(state.selectedId)}`);
  saveBlob(await response.blob(), "message.eml");
}

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

async function api(path) {
  const response = await authorized(path);
  return response.json();
}

async function authorized(path) {
  const response = await fetch(path, { headers: { Authorization: `Bearer ${state.token}` } });
  if (response.status === 401) {
    showGate("访问令牌无效");
    throw new Error("访问令牌无效");
  }
  if (!response.ok) throw new Error(await errorMessage(response));
  return response;
}

async function errorMessage(response) {
  try {
    const body = await response.json();
    return body.message || "请求失败";
  } catch {
    return "请求失败";
  }
}

function downloadButton(label, action) {
  const button = node("button", "chip", label);
  button.type = "button";
  button.addEventListener("click", () => {
    action().catch((error) => {
      state.error = error.message;
      render();
    });
  });
  return button;
}

function sandboxed(html) {
  return `<!DOCTYPE html><html><head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:;"><meta charset="utf-8"><style>html,body{margin:0;padding:0;}body{padding:8px 4px 24px;font:17px/1.65 Georgia,"Songti SC",serif;color:#1c1b18;overflow-wrap:anywhere;}img,video{max-width:100%;height:auto;}a{color:#1d5c4f;}table{max-width:100%;}</style></head><body>${html}</body></html>`;
}

function splitSource(source) {
  const crlf = source.indexOf("\r\n\r\n");
  const lf = source.indexOf("\n\n");
  const at = crlf >= 0 && (lf < 0 || crlf <= lf) ? crlf : lf;
  if (at < 0) return { head: source, body: "" };
  const width = source[at] === "\r" ? 4 : 2;
  return { head: source.slice(0, at), body: source.slice(at + width) };
}

function formatAddresses(list) {
  return (list || []).map((item) => {
    const person = item.name ? `${item.name} <${item.address}>` : item.address;
    return item.group ? `${item.group}: ${person}` : person;
  }).join("，");
}

function formatTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const sameDay = date.toDateString() === new Date().toDateString();
  return sameDay
    ? date.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" })
    : date.toLocaleDateString("zh-CN", { month: "numeric", day: "numeric" });
}

function formatFull(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value || "";
  return date.toLocaleString("zh-CN", { year: "numeric", month: "long", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function formatSize(size) {
  const value = Number(size) || 0;
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${Math.max(1, Math.round(value / 1024))} KB`;
  return `${(value / 1024 / 1024).toFixed(1)} MB`;
}

function displayName(from) {
  if (!from) return "未知发件人";
  const wrapped = from.match(/^(.*?)\s*</);
  if (wrapped && wrapped[1].trim()) return wrapped[1].replace(/^"|"$/g, "").trim();
  return from;
}

function initial(value) {
  const text = (value || "?").replace(/^\s*"?([^"<]+).*/, "$1").trim();
  return [...text][0] || "?";
}

function roleLabel(role) {
  return {
    container: "容器",
    body: "正文",
    attachment: "附件",
    related: "内嵌",
    signature: "签名",
    nested: "内嵌邮件",
    part: "部分",
  }[role] || "";
}

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text != null) element.textContent = text;
  return element;
}
