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
const search = document.querySelector("#search-mail");
const favorite = document.querySelector("#favorite");
const tools = document.querySelector("#tools");
const reveal = document.querySelector("#reveal");
const notice = document.querySelector("#notice");
let noticeTimer;
let session = new AbortController();
let selection = 0;
let request = 0;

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
  filter: "all",
  error: "",
};

function notify(text) {
  clearTimeout(noticeTimer);
  notice.textContent = text;
  notice.hidden = false;
  noticeTimer = setTimeout(() => { notice.hidden = true; }, 3500);
}

function icon(name, extra = "") {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "icon " + extra);
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(svg.namespaceURI, "use");
  use.setAttribute("href", "#" + name);
  svg.append(use);
  return svg;
}

function resetMailbox() {
  session.abort();
  session = new AbortController();
  selection++;
  request++;
  sentKeys.clear();
  sendForm.reset();
  sendForm.hidden = true;
  sendStatus.textContent = "";
  reader.hidden = false;
  search.value = "";
  notice.hidden = true;
  workspace.classList.remove("reading-open");
  Object.assign(state, { messages: [], detail: null, selectedId: "", source: "", error: "", openParts: {}, filter: "all" });
  releaseSendButton();
  render();
}

reveal.addEventListener("click", () => {
  const show = gateToken.type === "password";
  gateToken.type = show ? "text" : "password";
  reveal.textContent = show ? "隐藏" : "显示";
  reveal.setAttribute("aria-pressed", String(show));
});

gateForm.addEventListener("submit", (event) => {
  event.preventDefault();
  state.token = gateToken.value.trim();
  state.email = gateEmail.value.trim().toLowerCase();
  enter().catch((error) => showGate(error.message));
});

document.querySelector("#switch-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const next = mailboxInput.value.trim().toLowerCase();
  if (next === state.email) return;
  if (sending) return notify("请等邮件发送完成再切换邮箱");
  if (hasDraft() && !confirm("切换邮箱会清空当前草稿，继续吗？")) return;
  resetMailbox();
  state.email = next;
  enter().catch((error) => showGate(error.message));
});

function hasDraft() {
  return Boolean(sendSubject.value || sendText.value || sendTo.value) && !sentKeys.has(canonicalMail());
}

function compose(reply) {
  if (sending) return;
  if (reply && hasDraft() && !confirm("用这封回复替换当前草稿吗？")) return;
  if (reply || !hasDraft()) {
    sendForm.reset();
    sendStatus.textContent = "";
    if (reply) {
      sendTo.value = reply.reply_to?.[0]?.address || reply.from?.[0]?.address || "";
      sendSubject.value = "Re: " + (reply.subject || "").replace(/^re:\s*/i, "");
    }
  }
  releaseSendButton();
  sendForm.hidden = false;
  reader.hidden = true;
  tools.hidden = true;
  workspace.classList.add("reading-open");
  document.querySelector(".reader").scrollTop = 0;
  (sendTo.value ? sendText : sendTo).focus();
}

function closeCompose() {
  sendForm.hidden = true;
  reader.hidden = false;
  if (!state.selectedId) workspace.classList.remove("reading-open");
  renderReader();
}

document.querySelector("#compose").addEventListener("click", () => compose());
document.querySelector("#reply-to").addEventListener("click", () => compose(state.detail?.message));
document.querySelector("#cancel").addEventListener("click", closeCompose);

sendForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (sending) return;
  const current = session;
  sendMail().catch((error) => {
    if (current !== session) return;
    sendStatus.className = "form-error";
    sendStatus.textContent = error.message;
  }).finally(() => {
    if (current === session) releaseSendButton();
  });
});

for (const field of [sendTo, sendSubject, sendText]) {
  field.addEventListener("input", () => {
    if (sending) return;
    sendButton.disabled = sentKeys.has(canonicalMail());
    if (!sendButton.disabled) sendStatus.textContent = "";
  });
}

document.querySelector("#refresh").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await loadList();
    if (!shell.hidden) notify("收件箱已刷新");
  } catch (error) {
    if (!shell.hidden) notify(error.message);
  } finally {
    button.disabled = false;
  }
});

document.querySelector("#lock").addEventListener("click", () => {
  if (hasDraft() && !confirm("锁定邮箱会清空当前草稿，继续吗？")) return;
  showGate("");
  gateToken.focus();
});

back.addEventListener("click", () => {
  workspace.classList.remove("reading-open");
  closeCompose();
});

document.addEventListener("keydown", (event) => {
  if (shell.hidden) return;
  if (event.key === "Escape" && !sendForm.hidden) return closeCompose();
  if (event.target.matches("input, textarea")) return;
  if (!sendForm.hidden || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.key === "/") { event.preventDefault(); search.focus(); return; }
  if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
  const matches = visibleMessages();
  if (!matches.length) return;
  event.preventDefault();
  const index = matches.findIndex((item) => item.id === state.selectedId);
  const next = event.key === "ArrowDown" ? index + 1 : index - 1;
  const message = matches[Math.max(0, Math.min(matches.length - 1, next))];
  if (message) selectMessage(message.id);
});

if (state.token && state.email) {
  gateEmail.value = state.email;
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
  const submit = gateForm.querySelector("[type=submit]");
  const current = session;
  submit.disabled = true;
  try {
    await loadList();
    if (current !== session) return;
    sessionStorage.setItem(tokenKey, state.token);
    sessionStorage.setItem(emailKey, state.email);
    gateToken.value = "";
    gate.hidden = true;
    shell.hidden = false;
    mailboxInput.value = state.email;
    if (!state.selectedId && state.messages.length && matchMedia("(min-width:761px)").matches) {
      await selectMessage(state.messages[0].id);
    }
  } finally {
    submit.disabled = false;
  }
}

function showGate(message) {
  sessionStorage.removeItem(tokenKey);
  sessionStorage.removeItem(emailKey);
  state.token = "";
  gateToken.value = "";
  if (gateToken.type === "text") reveal.click();
  resetMailbox();
  gate.hidden = false;
  shell.hidden = true;
  gateError.textContent = message || "";
  gateEmail.value = state.email;
}

async function loadList() {
  const serial = ++request;
  const data = await api(`/v1/inbox?email=${encodeURIComponent(state.email)}`);
  if (serial !== request) return;
  state.email = data.email;
  state.messages = data.messages;
  state.retained = data.retained;
  state.ttlSeconds = data.ttl_seconds;
  state.error = "";
  if (document.activeElement !== mailboxInput) mailboxInput.value = state.email;
  if (state.selectedId && !state.messages.some((item) => item.id === state.selectedId)) {
    state.selectedId = "";
    state.detail = null;
    selection++;
    if (sendForm.hidden) workspace.classList.remove("reading-open");
    renderReader();
  } else {
    renderTools();
  }
  renderList();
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
  for (const field of [sendTo, sendSubject, sendText]) field.readOnly = false;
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
  for (const field of [sendTo, sendSubject, sendText]) field.readOnly = true;
  sendButton.disabled = true;
  sendButton.textContent = "正在发送";
  sendStatus.className = "send-status";
  sendStatus.textContent = "正在发送";
  const response = await fetch("/v1/email/send", {
    signal: session.signal,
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
  notify(data.message || "已发送");
  if (data.id && state.email === sendTo.value.trim().toLowerCase() && !sendForm.hidden) {
    await loadList();
    if (!sendForm.hidden && state.messages.some(item => item.id === data.id)) await selectMessage(data.id);
  }
}

async function selectMessage(id) {
  const serial = ++selection;
  state.detail = null;
  state.error = "";
  sendForm.hidden = true;
  reader.hidden = false;
  state.selectedId = id;
  state.tab = "body";
  state.source = "";
  state.sourceNote = "";
  state.openParts = {};
  workspace.classList.add("reading-open");
  document.querySelector(".reader").scrollTop = 0;
  render();
  list.querySelector("[aria-current]")?.scrollIntoView({ block: "nearest" });
  try {
    const detail = await api(`/v1/email/message?email=${encodeURIComponent(state.email)}&id=${encodeURIComponent(id)}`);
    if (serial !== selection) return;
    state.detail = detail;
    state.bodyMode = state.detail.message && state.detail.message.html ? "html" : "plain";
    state.error = "";
  } catch (error) {
    if (serial !== selection) return;
    state.detail = null;
    state.error = error.message;
  }
  render();
}

function render() {
  renderList();
  renderReader();
}

function starred(item) {
  return item?.flags?.includes("\\Flagged") || false;
}

function visibleMessages() {
  const query = search.value.trim().toLowerCase();
  return state.messages.filter(item => {
    if (state.filter === "starred" && !starred(item)) return false;
    if (state.filter === "attachments" && !item.has_attachment) return false;
    return !query || [item.subject, item.from, item.preview, item.mail_from]
      .some(text => text?.toLowerCase().includes(query));
  });
}

search.addEventListener("input", renderList);
for (const button of document.querySelectorAll("[data-filter]")) {
  button.addEventListener("click", () => {
    state.filter = button.dataset.filter;
    renderList();
  });
}

function renderTools() {
  const item = state.messages.find(item => item.id === state.selectedId);
  tools.hidden = !sendForm.hidden || !item || !state.detail?.message;
  favorite.setAttribute("aria-pressed", String(starred(item)));
  favorite.querySelector("span").textContent = starred(item) ? "取消星标" : "星标";
  document.querySelector("#reply-to").disabled = !(state.detail?.message?.reply_to?.[0]?.address || state.detail?.message?.from?.[0]?.address);
}

favorite.addEventListener("click", async () => {
  const item = state.messages.find(item => item.id === state.selectedId);
  if (!item) return;
  const current = session;
  const flags = new Set(item.flags);
  if (starred(item)) flags.delete("\\Flagged");
  else flags.add("\\Flagged");
  favorite.disabled = true;
  try {
    const response = await authorized("/v1/email/flag", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: state.email, id: item.id, flags: [...flags] }),
    });
    const saved = await response.json();
    if (current !== session) return;
    const fresh = state.messages.find(message => message.id === saved.id);
    if (fresh) fresh.flags = saved.flags;
    renderTools();
    renderList();
  } catch (error) {
    if (current === session) notify(error.message);
  } finally {
    favorite.disabled = false;
  }
});

function avatarFor(value) {
  const name = displayName(value);
  return node("span", "avatar tone-" + (name.codePointAt(0) % 4), initial(name));
}

function renderList() {
  const matches = visibleMessages();
  for (const button of document.querySelectorAll("[data-filter]")) {
    button.setAttribute("aria-pressed", String(button.dataset.filter === state.filter));
  }
  document.querySelector("#count").textContent = matches.length;
  const duration = state.ttlSeconds % 3600 === 0 ? `${state.ttlSeconds / 3600} 小时` : `${state.ttlSeconds} 秒`;
  listMeta.textContent = `最多保留 ${state.retained} 封 · ${state.ttlSeconds ? "保存 " + duration : "不按时间过期"}`;
  list.replaceChildren();
  if (!matches.length) {
    list.append(node("p", "empty", state.messages.length ? "没有符合条件的邮件" : "还没有收到邮件"));
  }
  for (const item of matches) {
    const button = node("button", "mail-item");
    button.type = "button";
    if (item.id === state.selectedId) button.setAttribute("aria-current", "true");
    button.addEventListener("click", () => selectMessage(item.id));
    const avatar = avatarFor(item.from || item.subject);
    const body = node("span");
    const row = node("span", "row");
    const when = node("span", "when", formatTime(item.date || item.received_at));
    if (item.has_attachment) when.prepend(icon("clip"));
    if (starred(item)) when.prepend(icon("star", "starred"));
    row.append(node("span", "sender", displayName(item.from)), when);
    const subject = node("span", "subject-line", item.subject || "（无主题）");
    body.append(row, subject, node("span", "preview", item.preview || ""));
    button.append(avatar, body);
    list.append(button);
  }
}

function renderReader() {
  renderTools();
  reader.replaceChildren();
  if (state.error) reader.append(node("p", "form-error", state.error));
  if (!state.selectedId) {
    const empty = node("div", "placeholder");
    empty.append(icon("mail"), node("strong", null, "选择一封邮件"), node("span", null, "按 ↑ 或 ↓ 切换邮件，按 / 搜索"));
    reader.append(empty);
    return;
  }
  if (!state.detail) {
    if (!state.error) reader.append(node("p", "placeholder", "正在读取…"));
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
  const name = message.from?.[0]?.name || message.from?.[0]?.address || detail.envelope.mail_from;
  const byline = node("div", "byline");
  const sender = node("div");
  sender.append(node("strong", null, name || "未知发件人"), node("small", null, formatFull(detail.received_at)));
  byline.append(avatarFor(name), sender);
  const more = node("details");
  more.append(node("summary", null, "收发详情"), facts(message, detail));
  article.append(byline, more);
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
        const current = selection;
        loadSource().then(renderReader).catch((error) => {
          if (current !== selection) return;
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
    if (!state.sourceNote) wrap.append(node("p", "placeholder", "正在读取原文…"));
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
  const current = selection;
  const response = await authorized(`/v1/email/source?email=${encodeURIComponent(state.email)}&id=${encodeURIComponent(state.selectedId)}`);
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (current !== selection) return;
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

async function authorized(path, options = {}) {
  const response = await fetch(path, { ...options, signal: session.signal,
    headers: { ...options.headers, Authorization: `Bearer ${state.token}` } });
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
