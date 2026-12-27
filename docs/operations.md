# 运行

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `MAIL_DOMAIN` | `mail.example.test` | 接收和认证的域名 |
| `REDIS_URL` | `redis://127.0.0.1:6379` | Redis |
| `API_TOKEN` | 必填 | HTTP 与 MCP 的 Bearer 令牌 |
| `CODE_TTL_SECONDS` | `300` | 验证码保留时间 |
| `ARCHIVE_TTL_SECONDS` | `86400` | 归档保留时间。`0` 表示不设过期 |
| `QUOTA_MAX_BYTES` | `0` | 单个邮箱的字节上限。`0` 表示不限制。超过后新邮件被拒绝，已有邮件保留 |
| `ARCHIVE_MAX_MESSAGES` | `50` | 每个地址保留的最近封数 |
| `SMTP_BIND` | `0.0.0.0:25` | 入站 SMTP |
| `LMTP_BIND` | `127.0.0.1:8024` | LMTP |
| `SUBMISSION_BIND` | `0.0.0.0:587` | 提交 |
| `SUBMISSION_TLS_BIND` | `0.0.0.0:465` | 隐式 TLS 提交 |
| `IMAP_BIND` | `0.0.0.0:143` | IMAP |
| `IMAPS_BIND` | `0.0.0.0:993` | IMAPS |
| `POP3_BIND` | `0.0.0.0:110` | POP3 |
| `POP3S_BIND` | `0.0.0.0:995` | POP3S |
| `MANAGESIEVE_BIND` | `0.0.0.0:4190` | ManageSieve |
| `API_BIND` | `127.0.0.1:8080` | HTTP |
| `MAILBOX_PASSWORD` | 未设置 | 共用口令。某个邮箱另设了口令时，只用那个口令 |
| `OUTBOUND_SMARTHOST` | 未设置 | `IP:port`。设置后不再查询 MX |
| `DNS_RESOLVER` | 未设置 | MX 查询用的 `IP:port` |
| `OUTBOUND_CA_FILE` | 未设置 | 出站信任的 PEM CA 包 |
| `DKIM_SELECTOR` | 未设置 | 与 `DKIM_PRIVATE_KEY_FILE` 同时设置才签名 |
| `DKIM_PRIVATE_KEY_FILE` | 未设置 | PKCS8 PEM 私钥 |
| `DKIM_DOMAIN` | `MAIL_DOMAIN` | DKIM 的 `d=` 域名 |
| `TLS_CERT_FILE` | 未设置 | 服务证书 |
| `TLS_KEY_FILE` | 未设置 | 服务私钥 |
| `SMTP_COMMAND_TIMEOUT_SECONDS` | `300` | 下一条 SMTP 命令的等待时间 |
| `SMTP_MAX_RECIPIENTS` | `100` | 一次事务的收件人上限 |

外域投递需要 `DNS_RESOLVER` 或 `OUTBOUND_SMARTHOST`。对端要求 TLS 时还需要 `OUTBOUND_CA_FILE`。

## 运行方式

用 `cargo build --release --locked` 构建两个可执行文件。服务端读取上面的环境变量，命令行客户端只通过 HTTP 访问服务。

Linux 上可将 `simple-mail-server` 安装到 systemd 的可执行文件搜索路径，使用 `deploy/simple-mail.service`。将实际参数和随机生成的令牌放在系统配置目录下由管理员保管的 `simple-mail/environment`（单元中的 `%E` 由 systemd 解析），不要将它提交到仓库。服务使用动态用户，证书和密钥必须允许服务进程读取。对外提供网页时，请在 HTTP 前端终止 TLS，将 API 端口保留在本机。

使用 Docker 时，镜像以非特权用户运行，默认只暴露容器的 2525 和 8080。请显式配置可从容器访问的 Redis 地址和 API 令牌。限制宿主机的端口映射范围。如需出站 TLS，请把 `OUTBOUND_CA_FILE` 指向容器中的 CA 证书包。

## 存储与测试

Redis 键以 `simple:mail:` 开头。建议使用独立实例，按保留期设置内存和持久化策略。过期时间为零时，归档不会因时间自动删除。

测试使用 `SIMPLE_MAIL_TEST_REDIS_URL`，默认连接本机 6379 的 15 号库。测试会写入邮件、收件箱和投递队列，请使用一次性 Redis。DKIM 测试通过 OpenSSL 临时生成 RSA 密钥。

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features -- --test-threads=2
```
