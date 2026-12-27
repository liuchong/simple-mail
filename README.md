# Simple Mail

Simple Mail 是一款用 Rust 编写的个人自托管邮件服务。它接收指定域名下任意地址的来信，将邮件暂存到 Redis。可以在网页上读信和写信，也可以用命令行、HTTP 或 MCP 查询验证码、查看附件和发送邮件。

## 在本机收发第一封信

准备 Rust 稳定版、OpenSSL 和独立的 Redis 实例。下面的示例使用本机高端口，收发双方都在测试域内，无需配置公网 DNS。

```sh
export MAIL_DOMAIN=mail.example.test
export API_TOKEN="$(openssl rand -hex 32)"
export REDIS_URL=redis://127.0.0.1:6379
export SMTP_BIND=127.0.0.1:2525 SUBMISSION_BIND=127.0.0.1:2587
export IMAP_BIND=127.0.0.1:1143 POP3_BIND=127.0.0.1:1110
export MANAGESIEVE_BIND=127.0.0.1:4190
cargo build --locked
./target/debug/simple-mail-server &
server_pid=$!
```

在同一终端确认服务就绪，发送邮件并列出收件箱。

```sh
export SIMPLE_MAIL_URL=http://127.0.0.1:8080
export SIMPLE_MAIL_TOKEN="$API_TOKEN"
export SIMPLE_MAIL_EMAIL=alice@mail.example.test
curl -fsS "$SIMPLE_MAIL_URL/health"
./target/debug/simple-mail send --to bob@mail.example.test --subject Hello --text "Hello Bob"
SIMPLE_MAIL_EMAIL=bob@mail.example.test ./target/debug/simple-mail list
```

打开 [本地收件箱](http://127.0.0.1:8080)，填入收件地址和令牌，即可查看邮件原文、正文和附件。服务令牌可以访问整个域下的邮箱，请仅交给受信任的客户端。命令行客户端使用明文 HTTP，适合本机或受保护的隧道。

在同一终端运行 `kill "$server_pid"` 即可停止这个示例服务。

## 收发与投递

- SMTP 和 LMTP 接收本域邮件。IMAP、POP3、JMAP 和 ManageSieve 提供客户端访问与过滤。
- 本域投递直接写入收件箱。外域投递可使用 MX 或指定中继，支持 DKIM 签名与临时失败重试。
- 网页、HTTP 和 MCP 共享发信去重记录。同一发件人、收件人、主题和正文在七天内只提交一次。
- 归档默认保留一天，每个地址最多保留最近的 50 封邮件。验证码默认保留五分钟。

## 文档

[运行和测试](docs/operations.md) · [邮件协议](docs/protocols.md) · [网页收件箱](docs/reader.md) · [HTTP 和 MCP](docs/api.md)
