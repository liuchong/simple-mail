# HTTP 与 MCP

HTTP 和 MCP 使用同一个 Bearer 令牌。邮箱协议和 JMAP 不用这个令牌。没有单独口令的邮箱使用 `MAILBOX_PASSWORD`。

`POST /v1/mailbox/password` 的 JSON 是 `email` 和 `password`。密码为 8 到 128 个字符。成功返回 204。之后 IMAP、POP3、提交、JMAP 和 ManageSieve 都用这个口令，共用口令不再适用于该邮箱。

本地示例使用 `mail.example.test` 域名。调用 HTTP 接口时，默认服务地址为 `http://127.0.0.1:8080`。

## 健康检查

`GET /health` 不需要令牌。

## 验证码

`GET /v1/code?email=` 返回这个地址最新一封信里的验证码。`POST /v1/codes` 一次查询多个地址。轮询新邮件时带上 `exclude_code` 或 `exclude_codes`，避免拿到已经用过的码。

`GET /v1/email/body?email=` 返回最新一封的纯文本。`GET /v1/email/raw?email=` 返回最新一封的原始内容。

## 归档

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| GET | `/v1/inbox?email=` | 最近保留的信 |
| GET | `/v1/email/message?email=&id=` | 一封信的结构 |
| GET | `/v1/email/source?email=&id=` | 原始字节 |
| GET | `/v1/email/part?email=&id=&path=` | 一个 MIME 部分 |
| POST | `/v1/email/flag` | 替换标志 |

标志名是 `\Seen`、`\Answered`、`\Flagged`、`\Deleted`、`\Draft`。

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

成功时返回：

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

地址是 `/mcp`，令牌放在连接的 Bearer 头里，工具参数不再收令牌。

先读 resource `mail://guide`。发信工具是 `mail_send`，参数是 `from`、`to`、`subject`、`text`。成功结果含 `id`、`message`、`digest`、`duplicate`。含义和上面的 HTTP 响应相同，重复内容不会再送出。

`from` 缺失时，错误里的 `next_tool` 是 `generate_email`。`to` 缺失或主题含换行时，`next_tool` 是 `mail_send`。正在发送时再调用同一次参数，取回第一次的结果。本域发送成功后，用 `mail_list` 和 `mail_get` 读副本。

其余工具：`generate_email`、`get_code`、`get_codes`、`get_email_body`、`get_email_raw`、`health`、`mail_list`、`mail_get`、`mail_part`、`mail_flag`。每个工具的描述都写了使用时机、成功结果、失败时的下一步。
