# 协议

本域地址的信进入 Redis 归档。外域地址只在提交或重定向时送出，不因为收到一封外域来信就代为转发。

| 协议 | 默认端口 | 认证 |
| --- | --- | --- |
| SMTP | 25 | 无。只接收本域 |
| Submission | 587 | `STARTTLS` 之后的 `PLAIN` |
| SMTPS | 465 | 连接时 TLS，然后 `PLAIN` |
| LMTP | 127.0.0.1:8024 | 无。只监听本机 |
| IMAP | 143 | `STARTTLS` 之后 |
| IMAPS | 993 | 连接时 TLS |
| POP3 | 110 | `STLS` 之后 |
| POP3S | 995 | 连接时 TLS |
| ManageSieve | 4190 | TLS 之后 |
| HTTP / MCP | 127.0.0.1:8080 | Bearer `API_TOKEN` |
| JMAP | 同一 HTTP 端口 | HTTP Basic，口令是 `MAILBOX_PASSWORD` |

465、993、995 只在同时设置了 `TLS_CERT_FILE` 和 `TLS_KEY_FILE` 时监听。明文 IMAP、POP3 和提交在 TLS 之前不提供认证。用户名是完整邮箱。口令优先用该邮箱单独设置的密码，否则用 `MAILBOX_PASSWORD`。

IMAP 除 `INBOX` 外可以 `CREATE`、`DELETE`、`RENAME`、`SELECT` 和 `COPY` 单层文件夹，名称是字母、数字、`-` 和 `_`。选中邮箱后 `IDLE` 会在新邮件到达时发出 `EXISTS`。Sieve 除 `keep`、`discard`、`redirect` 外，可以写一条 `if header :contains`，并 `fileinto` 到文件夹。

出站连接在对端宣布 `STARTTLS` 时必须校验证书。服务器名用 MX 主机名。设置了 `OUTBOUND_SMARTHOST` 时没有 MX 主机名，服务器名用收件人域名。`EHLO` 使用发件人域名。网页发出的纯文本会带 `Date` 和 `Message-ID`。
