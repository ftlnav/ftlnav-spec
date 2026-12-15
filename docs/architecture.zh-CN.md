# 初始架构草案

[English](architecture.md)

系统由可独立自托管的实例组成。代理入口格式、API、凭据机制及传输契约留待后续讨论。

| 术语 | 含义 |
| --- | --- |
| Hub | 独立订阅与用户管理中心，管理自身的订阅、用户和策略。 |
| Outpost | 独立实例，管理本地代理资源、运行配置及 Hub 配对关系。 |
| Console | 可选统一管理面板，通过经授权的 API 管理本机服务。 |
| Pilot | 多平台代理客户端，直连所选 Endpoint。 |
| Host | 物理机或 VPS。 |
| Endpoint | 代理协议入口。 |
| Grant | Outpost 授予 Hub 的访问权限。 |
| Subscription | Hub 生成的订阅。 |

## 实例关系

- 一台 Host 可以运行多个 Outpost。
- 一个 Outpost 可以向多个 Hub 发放 Grant。一个 Hub 可以使用多个 Outpost 授权的资源。
- Outpost 保留对本地代理资源及运行配置的最终管理权。每个 Hub 独立管理用户和订阅策略。
- 客户端直接连接选定的 Endpoint。部署可独立于 Console 或全局管理服务器运行。
- 各公开产品的构建、安装、运行与维护所需输入均应公开可得。
