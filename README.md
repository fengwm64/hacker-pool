# hacker-pool

一个基于 Cloudflare Workers 的轻量抓取代理。它适合做简单页面抓取、接口转发和浏览器侧跨域访问，不适合绕过重度反爬或执行完整浏览器渲染。

## 相比参考代码，这版做了什么优化

- 修复了原始代码里的格式和语法问题，整理为可直接部署的 Worker 项目
- 把错误响应统一成 JSON，调用侧更容易处理
- 支持 `GET / POST / OPTIONS` 入口，目标请求支持 `GET / POST / PUT / PATCH / DELETE / HEAD`
- 增加 Token 校验、可配置 CORS、超时控制、请求体大小限制
- 默认屏蔽 `localhost`、内网 IP、`Host`、`Content-Length`、`cf-*` 等高风险头
- 透传大部分上游响应头，避免只返回 `Content-Type` 导致信息丢失
- 允许通过 `ALLOWED_HOSTS` 把抓取范围限制到指定域名白名单
- `preset` 先注入，再允许业务自定义 header 覆盖，行为更直观

## 文件结构

```text
.
├── src/index.js
├── wrangler.toml
├── package.json
├── .dev.vars.example
└── README.md
```

## 环境变量

可在 `.dev.vars` 或 Cloudflare Dashboard 中配置：

- `TOKEN`
  不填则不鉴权；填写后支持 `Authorization: Bearer <token>` 或查询参数 `?token=...`
- `ALLOWED_ORIGINS`
  逗号分隔的允许来源；不填表示放开，`*` 表示回显请求 Origin
- `ALLOWED_HOSTS`
  逗号分隔的上游域名白名单，例如 `mp.weixin.qq.com,example.com`
- `FOLLOW_REDIRECTS`
  默认 `true`
- `REQUEST_TIMEOUT_MS`
  默认 `15000`
- `MAX_BODY_BYTES`
  默认 `1048576`
- `BLOCK_PRIVATE_HOSTS`
  默认 `true`

## 本地启动

```bash
npm install
cp .dev.vars.example .dev.vars
npm run dev
```

## 调用方式

### GET

```bash
curl "http://127.0.0.1:8787/?url=https%3A%2F%2Fmp.weixin.qq.com%2F&preset=wechat"
```

带自定义请求头：

```bash
curl "http://127.0.0.1:8787/?url=https%3A%2F%2Fexample.com&headers=%7B%22Accept%22%3A%22text%2Fhtml%22%7D"
```

### POST

```bash
curl http://127.0.0.1:8787/ \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer replace-me" \
  -d '{
    "url": "https://httpbin.org/post",
    "method": "POST",
    "headers": {
      "Content-Type": "application/json"
    },
    "body": {
      "hello": "world"
    }
  }'
```

## 注意事项

- 这是“轻代理 + 简单抓取”，不是浏览器自动化。遇到 JS 渲染、验证码、指纹校验、动态签名时，单纯 Worker 抓不到。
- 如果目标站有明确反爬策略、登录态限制或法律合规要求，需要你自己评估风险和边界。
- 如果你后面要抓微信公众号、知乎、小红书这类站点，建议把每个平台拆成独立 preset 或独立 handler，不要把所有特殊逻辑堆在一个函数里。
