<p align="center">
  <img src="src/web/assets/logo.svg" width="96" height="96" alt="">
</p>

<h1 align="center">Simple Mail</h1>

<p align="center">一个域名，任意收件地址。用浏览器、命令行或程序读写邮件。</p>

<p align="center">
  <a href="docs/reader.md">网页收件箱</a> ·
  <a href="docs/cli.md">命令行</a> ·
  <a href="docs/api.md">HTTP 与 MCP</a> ·
  <a href="docs/protocols.md">邮件协议</a> ·
  <a href="docs/operations.md">部署与测试</a> ·
  <a href="LICENSE">0PL 1.0</a>
</p>

Simple Mail 是用 Rust 编写的自托管邮件服务。服务端把网页和协议服务编译进同一个可执行文件，用 Redis 保存邮件。只要收件地址属于你配置的域名，就能直接收信，无需预先创建邮箱。

例如，你可以让本地应用把通知发到 `orders@mail.example.test`，把验证码发到 `login@mail.example.test`。在浏览器里查看通知的排版和附件，或让测试程序通过 HTTP 读取验证码。

> **适用范围**  默认每个地址保留最近 50 封邮件，保存 24 小时，验证码保存 5 分钟。网页、命令行和 MCP 使用能访问全域的服务令牌。请只把它交给受信任的客户端。

## 在本机收发第一封信

需要稳定版 Rust、Redis、OpenSSL 和 curl。下面的命令适用于 macOS 和 Linux，使用本机端口和测试域名，无需配置公网 DNS。

### 1. 启动临时 Redis

在第一个终端运行以下命令。这个实例不写入磁盘，退出后示例数据会丢失。

```sh
redis-server --bind 127.0.0.1 --port 16379 --save "" --appendonly no
```

### 2. 构建并启动服务

在第二个终端获取源码。已经克隆过的读者可以直接进入仓库目录。

```sh
git clone https://github.com/liuchong/simple-mail.git
cd simple-mail
cargo build --locked
```

```sh
export MAIL_DOMAIN=mail.example.test
export REDIS_URL=redis://127.0.0.1:16379
export API_TOKEN="$(openssl rand -hex 32)"
export SMTP_BIND=127.0.0.1:2525 LMTP_BIND=127.0.0.1:8024
export SUBMISSION_BIND=127.0.0.1:2587 MANAGESIEVE_BIND=127.0.0.1:4190
export IMAP_BIND=127.0.0.1:1143 POP3_BIND=127.0.0.1:1110
export API_BIND=127.0.0.1:8080
./target/debug/simple-mail-server &
server_pid=$!
```

### 3. 给 Bob 写信

在第二个终端继续执行。健康检查返回包含 `status` 的 JSON 后即可发信。

```sh
export SIMPLE_MAIL_URL=http://127.0.0.1:8080
export SIMPLE_MAIL_TOKEN="$API_TOKEN"
export SIMPLE_MAIL_EMAIL=bob@mail.example.test
curl -fsS "$SIMPLE_MAIL_URL/health"
SIMPLE_MAIL_EMAIL=alice@mail.example.test ./target/debug/simple-mail send \
  --to "$SIMPLE_MAIL_EMAIL" --subject Hello --text "Hello Bob"
./target/debug/simple-mail list
```

列表的 `messages` 中会出现主题为 `Hello` 的邮件。只给发送命令指定了 Alice 的地址，因此下一条命令读的是 Bob 的收件箱。

打开[本地收件箱](http://127.0.0.1:8080)，输入 `bob@mail.example.test` 和刚生成的 `API_TOKEN`。在自己的终端用 `printf '%s\n' "$API_TOKEN"` 查看令牌，避免将它贴进日志或问题报告。

### 4. 让应用通过 SMTP 投信

把应用的 SMTP 服务器指向 `127.0.0.1:2525`，关闭认证，收件地址使用 `@mail.example.test`。也可以用 curl 模拟应用发送一封通知。

```sh
printf 'From: app@mail.example.test\r\nTo: bob@mail.example.test\r\nSubject: Order ready\r\n\r\nOrder received.\r\n' |
  curl -fsS smtp://127.0.0.1:2525 --mail-from app@mail.example.test \
    --mail-rcpt "$SIMPLE_MAIL_EMAIL" --upload-file -
```

刷新收件箱即可看到第二封邮件。结束体验时，在第二个终端执行 `kill "$server_pid"`，再到第一个终端按 Ctrl+C 停止临时 Redis。

## 接下来可以做什么

| 目标 | 从这里开始 |
| --- | --- |
| 搜索、星标、查看附件和邮件原文 | [网页操作指南](docs/reader.md) |
| 在终端读信、发送纯文本、更新标志 | [CLI 示例](docs/cli.md) |
| 批量等待验证码，或把邮件工具接入 MCP 客户端 | [接口、认证与重试](docs/api.md) |
| 用邮件客户端收发和过滤邮件 | [协议、端口与口令](docs/protocols.md) |
| 配置保留期、配额、TLS、DKIM 和外域投递 | [运行配置与故障排查](docs/operations.md) |

本域邮件直接写入收件箱。向外域发信需要单独配置 MX 查询或中继。接收公网来信还需要安排域名解析和入站 SMTP，以上本机示例只用于回环测试。

## 许可证

Simple Mail 采用 [0 号公共许可证 1.0（0PL）](https://license.pub/0pl/)。中英文完整条款见 [LICENSE](LICENSE)。第三方依赖沿用各自的许可证。
