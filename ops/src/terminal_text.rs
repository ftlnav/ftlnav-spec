pub(crate) fn chinese(message: &str) -> &str {
    match message {
        "FTL Nav Outpost" => "FTL Nav Outpost 节点",
        "FTL Nav Hub" => "FTL Nav Hub 管理端",
        "Instance name" => "实例名称",
        "Manage instance" => "管理实例",
        "Service status" => "服务状态",
        "Certificates" => "证书管理",
        "Certificate method" => "证书方式",
        "Certificate authority" => "证书颁发机构",
        "Confirm certificate method" => "确认所选证书方式",
        "Certificate chain (absolute path)" => "证书链（绝对路径）",
        "Private key (absolute path)" => "私钥文件（绝对路径）",
        "Private CA bundle (optional)" => "私有 CA 文件（可选）",
        "ACME contact email" => "ACME 联系邮箱",
        "HTTPS ACME directory URL" => "HTTPS ACME 目录地址",
        "ACME server trust bundle (absolute path)" => "ACME 服务器信任链（绝对路径）",
        "Issued certificate trust bundle (absolute path)" => "签发证书信任链（绝对路径）",
        "Original pinned Lego archive for offline use (optional)" => {
            "用于离线安装的固定版本 Lego 原始归档（可选）"
        }
        "HTTP-01 bind address" => "HTTP-01 绑定地址",
        "Cloudflare zone" => "Cloudflare 区域",
        "Cloudflare API token" => "Cloudflare API 令牌",
        "New Cloudflare API token" => "新的 Cloudflare API 令牌",
        "Use an authorized token with Zone Read and DNS Edit." => {
            "请使用仅限获授权区域且有区域读取、DNS 编辑权限的令牌。"
        }
        "Reuse the saved Cloudflare token for this zone?" => "复用此区域已保存的 Cloudflare 令牌？",
        "Replace the saved Cloudflare API token for this instance?" => {
            "替换此实例当前保存的 Cloudflare API 令牌？"
        }
        "Replace this saved token for all local instances that explicitly reuse it?" => {
            "为明确复用此令牌的全部本地实例替换已保存的令牌？"
        }
        "Allow this local account to reuse the token in another FTL Nav instance?" => {
            "允许当前账户在其他 FTL Nav 实例中复用令牌？"
        }
        "Allow named FTL Nav instances on this account to share this ACME registration?" => {
            "允许账户下的具名 FTL Nav 实例共享此 ACME 注册？"
        }
        "Lego provider name" => "Lego 服务商名称",
        "Provider credential files (NAME=/absolute/file, comma separated)" => {
            "服务商凭据文件（NAME=/绝对路径，逗号分隔）"
        }
        "CA subscriber agreement" => "CA 订户协议",
        "Accept the CA subscriber agreement?" => "接受 CA 订户协议？",
        "Confirm that you are authorized to register an account with the selected CA?" => {
            "确认获授权在所选 CA 注册账户？"
        }
        "Confirm this hostname resolves here and public TCP port 80 is authorized for HTTP-01?" => {
            "确认域名解析到本机且获准通过 TCP 80 进行 HTTP-01？"
        }
        "Confirm the RFC2136 server authorizes exact TXT updates for this challenge name?" => {
            "确认 RFC2136 允许精确更新此挑战名称的 TXT？"
        }
        "Apply this certificate configuration to the selected instance?" => {
            "将此证书配置应用到所选实例？"
        }
        "Attempt renewal of this instance's certificate?" => "尝试续期此实例证书？",
        "Install and start this instance as a systemd user service?" => {
            "安装并启动此实例的 systemd 用户服务？"
        }
        "Install and start a systemd user service?" => "安装并启动 systemd 用户服务？",
        "Apply this configuration and provision the selected components?" => {
            "确认应用配置并准备所选组件？"
        }
        "Apply this configuration?" => "确认应用此配置？",
        "Apply this configuration and initialize this Hub?" => "确认应用配置并初始化此 Hub？",
        "Fetch the verified routing datasets now?" => "现在获取经过校验的路由数据？",
        "Default routing policy" => "默认路由策略",
        "Private invitation output path" => "私有邀请文件保存路径",
        "Private invitation file" => "私有邀请文件",
        "Private Hub CA bundle (optional)" => "Hub 私有 CA 文件（可选）",
        "Invitation token" => "邀请令牌",
        "Comparison code from the Outpost" => "Outpost 上显示的配对核对码",
        "Outpost relationship" => "Outpost 配对关系",
        "Relationship ID" => "配对关系 ID",
        "Endpoint IDs, separated by commas" => "代理端点 ID（逗号分隔）",
        "Device quota" => "设备额度",
        "Device name" => "设备名称",
        "User name" => "用户名称",
        "Subscription" => "订阅",
        "Routing policy" => "路由策略",
        "Rule datasets" => "规则数据",
        "Rule data" => "规则数据",
        "Outpost" => "Outpost 节点",
        "Users and devices" => "用户与设备",
        "Subscriptions" => "订阅",
        "Private subscription output path" => "私有订阅文件保存路径",
        "New private subscription output path" => "新的私有订阅文件保存路径",
        "Grant scopes PAIR/ENDPOINT (blank includes active grants)" => {
            "授权范围 PAIR/ENDPOINT（留空则包括有效授权）"
        }
        "Rotate this device's proxy credentials?" => "轮换此设备的代理凭据？",
        "Revoke this subscription?" => "撤销此订阅？",
        "Delete this revoked subscription?" => "删除此已撤销的订阅？",
        "Revoke this relationship?" => "撤销此配对关系？",
        "Revoke only this Outpost relationship?" => "仅撤销此 Outpost 配对关系？",
        "Delete this user after revocation is confirmed?" => "确认撤销后删除此用户？",
        "Review configuration" => "核对配置",
        "Certificate setup" => "证书设置",
        "Configuration sources" => "配置来源",
        "CLI" | "cli" => "命令行参数",
        "explicit_profile" => "显式配置文件",
        "named_profile" => "具名配置文件",
        "shared_default" => "共享配置文件",
        "program_default" => "程序默认值",
        "wizard_input" => "本次向导输入",
        "files" => "配置文件",
        "fields" => "字段与来源",
        "source" => "来源",
        "value" => "值",
        "loaded" => "已加载",
        "path" => "路径",
        "configured" => "已配置",
        "uninitialized" => "未初始化",
        "unknown" => "未知",
        "instance" => "实例",
        "instances" => "实例列表",
        "instance_id" => "实例 ID",
        "hub_id" => "Hub ID",
        "outpost_id" => "Outpost ID",
        "local_id" => "本地配对 ID",
        "data_dir" => "状态目录",
        "state" => "状态",
        "name" => "名称",
        "display_name" => "显示名称",
        "language" => "语言",
        "service" => "服务",
        "service_state" => "服务状态",
        "managed_service" => "托管服务",
        "runtime" => "运行状态",
        "configuration" => "配置",
        "initialized" => "已初始化",
        "enabled" => "已启用",
        "installed" => "已安装",
        "unit" => "服务单元",
        "timer" => "定时器",
        "renewal" => "自动续期",
        "cpu_nanoseconds" => "CPU 时间（纳秒）",
        "cpu_ticks" => "CPU 时间（时钟计数）",
        "memory_bytes" => "内存（字节）",
        "rss_kib" => "常驻内存（KiB）",
        "version" => "版本",
        "lease_secs" => "授权有效期（秒）",
        "running" => "运行中",
        "stopped" => "已停止",
        "inactive" => "未运行",
        "unconfigured" => "未配置",
        "ready" => "就绪",
        "degraded" => "部分不可用",
        "failed" => "失败",
        "ok" => "成功",
        "error" => "错误",
        "true" => "是",
        "false" => "否",
        "endpoints" => "代理端点",
        "endpoint_id" => "端点 ID",
        "endpoint_count" => "端点数量",
        "health" => "健康状态",
        "client" => "客户端参数",
        "parameters" => "参数",
        "public_key" => "公钥",
        "server_name" => "服务器名称",
        "short_id" => "短 ID",
        "core_processes" => "核心进程",
        "pid" => "进程 ID",
        "bind" => "绑定地址",
        "origin" => "入口地址",
        "advertise_host" | "public_host" => "对外地址",
        "advertise_port" => "对外端口",
        "protocols" => "代理协议",
        "kind" => "类型",
        "hysteria_bind" | "hysteria_udp" => "Hysteria2 UDP 监听",
        "hysteria_port" | "hysteria_public_port" => "Hysteria2 对外端口",
        "xray_bind" | "reality_tcp" => "REALITY TCP 监听",
        "xray_port" | "reality_public_port" => "REALITY 对外端口",
        "reality_target" => "REALITY TLS 目标",
        "reality_server_name" | "reality_sni" => "REALITY SNI",
        "reality_ca" => "REALITY 私有 CA",
        "certificate_credential" => "证书凭据",
        "ACME DNS-01" => "ACME DNS-01",
        "ACME HTTP-01" => "ACME HTTP-01",
        "External PEM" => "外部 PEM",
        "certificate" => "证书",
        "install_service" => "安装用户服务",
        "refresh_rules" => "获取规则",
        "rules" => "规则",
        "default_policy" => "默认路由策略",
        "policy" => "路由策略",
        "groups" => "策略组",
        "overrides" => "自定义规则",
        "action" => "处理方式",
        "reject" => "拒绝",
        "force_direct" => "强制直连",
        "force_proxy" => "强制代理",
        "rules_ready" => "规则就绪",
        "loaded_paths" => "已加载路径",
        "pair_id" => "配对 ID",
        "comparison_code" => "配对核对码",
        "status" => "状态",
        "phase" => "阶段",
        "pending" => "等待处理",
        "active" => "有效",
        "approved" => "已批准",
        "accepted" => "已接受",
        "cancelled" | "canceled" => "已取消",
        "expired" => "已过期",
        "suspended" => "已暂停",
        "revoked" => "已撤销",
        "synchronized" => "已同步",
        "grant" => "授权",
        "grants" => "授权",
        "allowed_endpoint_ids" => "允许的端点 ID",
        "max_authorizations" => "授权上限",
        "revision" => "修订",
        "lease_expires_at" => "授权有效期",
        "lease_until" => "授权有效期",
        "pairs" => "配对关系",
        "pair_count" => "配对数量",
        "catalog" => "端点目录",
        "bindings" => "绑定",
        "authorization_id" => "授权编号",
        "observation" => "应用结果",
        "applied" => "已应用",
        "not_applicable" => "不适用",
        "unsupported" => "不支持",
        "terminated" => "已终止",
        "publishable" => "可用于订阅",
        "retired" => "已停用",
        "grant_id" => "授权 ID",
        "endpoint" => "端点",
        "pair" => "配对关系",
        "scope" => "授权范围",
        "expires_at" => "过期时间",
        "generation" => "代次",
        "device" => "设备",
        "devices" => "设备",
        "users" => "用户",
        "subscriptions" => "订阅",
        "usable_authorizations" => "有效授权数",
        "subscription_id" => "订阅 ID",
        "device_id" => "设备 ID",
        "desired_revision" => "目标修订",
        "acknowledged_revision" => "已确认修订",
        "hub_approved" => "Hub 已批准",
        "grant_confirmed" => "授权已确认",
        "last_seen" => "最近同步",
        "last_contact" => "最近联系",
        "pending_until" => "配对有效期",
        "revocation_confirmed" => "撤销已确认",
        "local_revoke" => "本地撤销",
        "remote_termination_confirmed" => "远端终止已确认",
        "set" => "规则集",
        "sha256" => "SHA-256 摘要",
        "bytes" => "字节",
        "id" => "ID",
        "output" => "保存路径",
        "next" | "next_steps" => "下一步",
        "Accept a Hub invitation with ftlnav-outpost hub join" => {
            "运行 ftlnav-outpost hub join 接受 Hub 邀请"
        }
        "Create an Outpost invitation with ftlnav-hub outpost invite create" => {
            "运行 ftlnav-hub outpost invite create 创建 Outpost 邀请"
        }
        "Complete" => "已完成",
        "Cancelled" => "已取消",
        "Failed" => "操作失败",
        "Hub HTTPS listener unavailable" => "Hub HTTPS 监听地址不可用",
        "HTTPS listener port must be nonzero" => "HTTPS 监听端口不能为零",
        "missing --origin" => "缺少 --origin 参数",
        "origin must include a hostname" => "入口地址必须包含主机名",
        "supply both the TLS certificate chain and private key" => "请同时提供 TLS 证书链和私钥",
        "this Outpost is already initialized" => "此 Outpost 已初始化",
        "this Hub is already initialized" => "此 Hub 已初始化",
        "noninteractive initialization requires --yes" => "非交互初始化需要指定 --yes",
        "Hysteria2 TLS hostname is required" => "Hysteria2 需要 TLS 主机名",
        "Cloudflare denied the zone query" => "Cloudflare 拒绝查询此区域",
        "HTTP-01 bind failed; check port ownership or select DNS-01" => {
            "HTTP-01 绑定失败，请检查端口占用或选择 DNS-01"
        }
        "the ACME directory CA must be an absolute file path" => {
            "ACME 目录信任链必须使用文件的绝对路径"
        }
        "ACME attempt failed; check challenge reachability, DNS token scope and CA rate limits" => {
            "ACME 申请失败，请检查挑战网络可达性、DNS 令牌权限和 CA 速率限制"
        }
        "ACME backend timed out; verify the isolated challenge and its cleanup before retrying" => {
            "ACME 后端超时，请核对本次挑战及清理结果后再试"
        }
        "start the pinned ACME backend" => "启动固定版本的 ACME 后端失败",
        "Manage an autonomous FTL Nav Outpost" => "管理独立的 FTL Nav Outpost 节点",
        "Manage an FTL Nav Hub" => "管理 FTL Nav Hub",
        "Configure a new instance after previewing its own listeners" => "核对本地监听后初始化实例",
        "Configure one new Hub" => "初始化一个 Hub",
        "Show local runtime and endpoints" => "查看本地运行状态与代理端点",
        "Show instance status" => "查看实例运行状态",
        "Inspect locally owned proxy endpoints" => "查看本地代理端点",
        "Manage one isolated Hub relationship at a time" => "管理单个隔离的 Hub 配对关系",
        "Manage Outpost relationships" => "管理 Outpost 配对关系",
        "Manage users and logical devices" => "管理用户与逻辑设备",
        "Manage per-device subscriptions" => "管理设备订阅",
        "List routing policies or manage the Hub default" => "查看路由策略或调整 Hub 默认策略",
        "Inspect, refresh or import the rule data" => "查看、刷新或导入规则数据",
        "Verify endpoint configuration and upstream binary readiness" => "诊断代理端点和代理核心",
        "Check the local configuration and certificate" => "诊断本地配置与证书",
        "Manage TLS certificates for this instance" | "Manage HTTPS certificates" => {
            "管理此实例的 TLS 证书"
        }
        "Manage the instance's own systemd user unit"
        | "Manage the instance's systemd user service" => "管理此实例的 systemd 用户服务",
        "Inspect profile values and sources without applying them" => "只读查看配置值与来源",
        "View or set the terminal language" => "查看或设置终端语言",
        "Disable terminal animation" => "关闭终端动画",
        _ => message,
    }
}
