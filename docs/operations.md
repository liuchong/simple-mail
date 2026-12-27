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

Redis 键以 `simple:mail:` 开头。邮件正文、附件和独立邮箱口令在 Redis 中未加密。请用独立实例，限制数据库和备份的访问权限，按保留期设置内存和持久化策略。过期时间为零时，归档不会因时间自动删除。

测试使用 `SIMPLE_MAIL_TEST_REDIS_URL`，默认连接本机 6379 的 15 号库。测试会写入邮件、收件箱和投递队列，请使用一次性 Redis。DKIM 测试通过 OpenSSL 临时生成 RSA 密钥。

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features -- --test-threads=2
```

## 从本机示例迁移到自己的域名

1. 把 `MAIL_DOMAIN` 改为收件地址中 `@` 后面的域名。将该域名的 MX 记录指向邮件主机，确认主机名能解析到服务器，入站 TCP 25 可达。
2. 单独规划监听地址。只开放需要的协议端口。默认的 SMTP、Submission、IMAP、POP3 和 ManageSieve 会绑定所有 IPv4 接口。Redis、LMTP 和管理接口应留在可信网络内。
3. 配置 `TLS_CERT_FILE` 和 `TLS_KEY_FILE`，再为邮件客户端设置[邮箱口令](protocols.md)。网页与 API 的反向代理需要单独配置 HTTPS。
4. 如需外域投递，配置 DNS 解析器或中继以及出站 CA。启用 DKIM 时，将与私钥匹配的公钥发布到选择器对应的 DNS 记录。先向自己控制的邮箱发一封测试信，核对收到的签名和邮件头。

## 故障排查

| 现象 | 检查项 |
| --- | --- |
| 启动时出现 `bind` 错误 | 检查日志中的协议和地址。普通用户可改用本机示例的高端口，确认所有监听端口都没有冲突 |
| 健康检查可用，收件箱返回 401 | 检查 Bearer 令牌。服务端更换令牌后，在网页锁定邮箱并重新登录 |
| 邮件列表为空 | 核对收件地址、Redis 实例、归档时长和封数上限。验证码和邮件归档有各自的保留期 |
| 没有 465、993 或 995 监听 | 同时检查证书与私钥设置，以及服务进程是否能读取这两个文件 |
| 再次发信没有出现新邮件 | 查看响应的 `duplicate` 字段。七天内重复提交相同内容会复用首次结果，即使归档已过期 |
| 发信返回 `queued: true` | 服务器已接收这次提交，首次重试安排在一分钟后。检查中继、DNS、CA 和投递日志，避免反复提交 |
