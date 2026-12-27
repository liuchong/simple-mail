# HTTP 与 MCP

网页、CLI、HTTP 邮件接口和 MCP 共用一个全域 Bearer 令牌。邮箱协议和 JMAP 不用这个令牌。没有单独口令的邮箱使用 `MAILBOX_PASSWORD`。

`POST /v1/mailbox/password` 的 JSON 是 `email` 和 `password`。密码的 UTF-8 编码长度为 8 到 128 字节，不能含控制字符。服务端会在 Redis 中明文保存邮箱口令，请使用独立随机口令，限制 Redis 及备份的访问权限。成功返回 204。之后 IMAP、POP3、提交、JMAP 和 ManageSieve 都用这个口令，共用口令不再适用于该邮箱。

本地示例使用 `mail.example.test` 域名。调用 HTTP 接口时，默认服务地址为 `http://127.0.0.1:8080`。

## 健康检查

用以下命令检查服务状态并列出 Bob 的归档。示例沿用本机快速入门的环境变量。`GET /health` 不需要令牌，返回服务状态和收信计数。邮件接口需要认证。

```sh
curl -fsS "$SIMPLE_MAIL_URL/health"
curl -fsS -G "$SIMPLE_MAIL_URL/v1/inbox" \
  -H "Authorization: Bearer $API_TOKEN" \
  --data-urlencode "email=$SIMPLE_MAIL_EMAIL"
```

查找一封信时，从 `messages` 中取出 `id`。查询参数请做 URL 编码，尤其是包含加号的地址。

## 验证码

用 `GET /v1/code?email=` 读取该地址最近提取且仍有效的验证码。没有可用的码时返回 HTTP 404 和 `code_not_found`。成功响应包含 `email`、`code`、`received_at` 和 `ttl_seconds`。

用 `POST /v1/codes` 一次查询 1 至 50 个本域地址。以下请求最多等待 5 秒，任意地址有结果就返回。

```sh
curl -fsS "$SIMPLE_MAIL_URL/v1/codes" \
  -H "Authorization: Bearer $API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"emails":["bob@mail.example.test","alice@mail.example.test"],"wait_mode":"any","timeout_seconds":5}'
```

`wait_mode` 必填，`none` 立即返回，`any` 等待任意地址，`all` 等待全部地址。等待时间默认 10 秒，上限 60 秒。响应中的 `codes` 按地址保存结果，`pending` 列出仍在等待的地址，`timed_out` 表示是否超时。HTTP 客户端需自行比对已读的码。

`GET /v1/email/body?email=` 返回最新一封的纯文本。`GET /v1/email/raw?email=` 返回最新一封的原始内容。

## 归档

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| GET | `/v1/inbox?email=` | 最近保留的信 |
| GET | `/v1/email/message?email=&id=` | 一封信的结构 |
| GET | `/v1/email/source?email=&id=` | 原始字节 |
| GET | `/v1/email/part?email=&id=&path=` | 一个 MIME 部分 |
| POST | `/v1/email/flag` | 替换标志 |

更新标志时提交 `{"email":"bob@mail.example.test","id":"<id>","flags":["\\Seen","\\Flagged"]}`。传入的数组替换整组标志。标志名是 `\Seen`、`\Answered`、`\Flagged`、`\Deleted`、`\Draft`。

## 发信

`POST /v1/email/send`

```json
{
  "from": "alice@mail.example.test",
  "to": "bob@mail.example.test",
  "subject": "Hello",
  "text": "Plain text"
}
```

`from` 必须是本域地址。`to` 是一个收件人。主题不能换行。

一次新的本域投递会返回以下结构。

```json
{
  "id": "<message-id>",
  "message": "已发送",
  "digest": "<sha256>",
  "duplicate": false,
  "queued": false
}
```

`id` 只在收件人属于本域时出现，并可拿去读归档。外域提交成功时 `id` 为 `null`。对方临时拒绝或连不上时 `queued` 为 `true`，正文是「已接收，等待再次投递」，服务稍后重试。永久拒绝不入队。

服务先根据发件人、收件人、主题和正文计算 SHA-256 摘要，再生成 `Date` 和 `Message-ID`。7 天内相同内容再请求一次，返回第一次的结果，`duplicate` 为 `true`，`message` 为「这封邮件已经发送」，不会再连接对方。正在发送时再请求，得到 `409`，正文是「这封邮件正在发送」。发送失败会清掉这次记录，相同内容可以再试。

对方拒绝时，正文是「对方服务器拒绝了这封邮件」。没有出站 DNS 或信任库时，正文直接说明缺的是哪一项。

## MCP

在支持 Streamable HTTP 的客户端中添加 `http://127.0.0.1:8080/mcp`，通过客户端的密钥配置设置 `Authorization: Bearer <API_TOKEN>`。令牌只放在请求头里。连接时使用本机地址或配置的邮件域名作为 Host。

MCP 工具 `get_code` 的 `exclude_code` 可以排除一个已用的码，`get_codes` 的 `exclude_codes` 可按邮箱地址指定要排除的码。这两个参数只用于 MCP。

先读 resource `mail://guide`。发信工具是 `mail_send`，参数是 `from`、`to`、`subject`、`text`。成功结果含 `id`、`message`、`digest`、`duplicate` 和 `queued`。含义和上面的 HTTP 响应相同，重复内容不会再送出。

`from` 缺失时，错误里的 `next_tool` 是 `generate_email`。`to` 缺失或主题含换行时，`next_tool` 是 `mail_send`。如遇正在发送的提示，等首次请求结束后再用相同参数查询结果。本域发送成功后，用 `mail_list` 和 `mail_get` 读副本。

还可使用 `generate_email`、`get_code`、`get_codes`、`get_email_body`、`get_email_raw`、`health`、`mail_list`、`mail_get`、`mail_part`、`mail_flag`。每个工具的描述都写了使用时机、成功结果、失败时的下一步。
