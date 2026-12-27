# 命令行收件箱

构建后有两个程序。`simple-mail-server` 接收邮件，`simple-mail` 通过 HTTP 访问它。客户端不需要连接 Redis，所有业务命令的标准输出都是 JSON。

## 选择邮箱

在仓库根目录运行以下命令。这里沿用本机示例的服务地址和已设置的 `API_TOKEN`。

```sh
export SIMPLE_MAIL_URL=http://127.0.0.1:8080
export SIMPLE_MAIL_TOKEN="$API_TOKEN"
export SIMPLE_MAIL_EMAIL=bob@mail.example.test
./target/debug/simple-mail list
```

客户端只支持 `http://`。远程访问时通过受保护的隧道转到本机端口。不要把全域令牌写入脚本或提交到仓库。

## 读信和标记

从 `messages` 数组中选择一条记录，把它的 `id` 赋给 `MESSAGE_ID`。这个值是归档编号，与邮件头中的 `Message-ID` 不同。

```sh
./target/debug/simple-mail show "$MESSAGE_ID"
./target/debug/simple-mail flag "$MESSAGE_ID" '\Seen' '\Flagged'
```

`flag` 会用传入的完整集合替换原有标志。示例将邮件标为已读并加星。还支持 `\Answered`、`\Deleted` 和 `\Draft`。命令行要求至少一个标志，如需清空，请使用 [HTTP 接口](api.md) 传入空数组。

## 写信

```sh
./target/debug/simple-mail send --to alice@mail.example.test \
  --subject "Re: Hello" --text "Hi Alice"
SIMPLE_MAIL_EMAIL=alice@mail.example.test ./target/debug/simple-mail list
```

第二条命令只在本次调用中切换到 Alice。发信后检查 `duplicate` 和 `queued`。前者表示复用了之前的提交结果，后者表示外域邮件已排队等待重试。

## 查看帮助

```sh
./target/debug/simple-mail --help
./target/debug/simple-mail send --help
```

每个子命令都接受 `--help`，查看帮助无需设置令牌。
