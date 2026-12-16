// ==============================================================================
// Airtight · mihomo 防泄漏覆写脚本（由 tools/airtight_gen.py 生成，请勿手改）
// 拓扑：multi · 机场 → 按服务分配落地
// 来源：profiles/zh-CN/multi-landing.toml
//
// FlClash：工具 → 进阶配置 → 脚本 → 添加；再在 配置 → 右键订阅 → 扩展 → 脚本 → 扩展脚本 中选择它
// 也适用：Clash Verge Rev（全局扩展脚本）、Clash Party
// 作用：保留订阅里的节点与 proxy-providers，覆盖 DNS / TUN / 嗅探 / 代理组 / 规则。
// 注意：FlClash「进阶配置 → DNS」的覆写项保持为空，否则会替换本脚本的 DNS 设置。
// ==============================================================================
function main(config) {
  var A = {
    "base": {
      "mode": "rule",
      "ipv6": false,
      "log-level": "warning",
      "unified-delay": true,
      "tcp-concurrent": true,
      "find-process-mode": "strict",
      "routing-mark": 6666,
      "profile": {
        "store-selected": true,
        "store-fake-ip": true
      },
      "dns": {
        "enable": true,
        "listen": "127.0.0.1:1053",
        "ipv6": false,
        "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "fake-ip-filter": [
          "+.lan",
          "+.local",
          "+.localhost",
          "+.home.arpa",
          "+.msftconnecttest.com",
          "+.msftncsi.com",
          "+.pool.ntp.org",
          "time.*.com",
          "time.*.gov"
        ],
        "respect-rules": true,
        "default-nameserver": [
          "223.5.5.5",
          "119.29.29.29"
        ],
        "proxy-server-nameserver": [
          "https://223.5.5.5/dns-query",
          "https://1.12.12.12/dns-query"
        ],
        "direct-nameserver": [
          "https://223.5.5.5/dns-query",
          "https://1.12.12.12/dns-query"
        ],
        "nameserver": [
          "https://1.1.1.1/dns-query",
          "https://8.8.8.8/dns-query"
        ],
        "nameserver-policy": {
          "geosite:cn,private": [
            "https://223.5.5.5/dns-query",
            "https://1.12.12.12/dns-query"
          ]
        }
      },
      "tun": {
        "enable": true,
        "device": "Meta",
        "stack": "mixed",
        "auto-route": true,
        "auto-detect-interface": true,
        "strict-route": true,
        "dns-hijack": [
          "any:53",
          "tcp://any:53"
        ]
      },
      "sniffer": {
        "enable": true,
        "force-dns-mapping": true,
        "parse-pure-ip": true,
        "override-destination": true,
        "sniff": {
          "HTTP": {
            "ports": [
              80,
              "8080-8880"
            ]
          },
          "TLS": {
            "ports": [
              443,
              8443
            ]
          },
          "QUIC": {
            "ports": [
              443,
              8443
            ]
          }
        },
        "skip-domain": [
          "+.push.apple.com"
        ]
      }
    },
    "proxies": [
      {
        "name": "🏠 美国住宅",
        "type": "socks5",
        "server": "203.0.113.50",
        "port": 1080,
        "username": "CHANGE_ME",
        "password": "CHANGE_ME",
        "udp": false,
        "dialer-proxy": "🛫 前置节点"
      },
      {
        "name": "🏠 新加坡VPS",
        "type": "trojan",
        "server": "203.0.113.70",
        "port": 443,
        "password": "CHANGE_ME",
        "sni": "example.com",
        "udp": true,
        "dialer-proxy": "🛫 前置节点"
      },
      {
        "name": "🏠 日本VPS",
        "type": "ss",
        "server": "203.0.113.80",
        "port": 8388,
        "cipher": "aes-256-gcm",
        "password": "CHANGE_ME",
        "udp": true,
        "dialer-proxy": "🛫 前置节点"
      }
    ],
    "groups": [
      {
        "name": "🛫 前置节点",
        "type": "url-test",
        "include-all": true,
        "exclude-filter": "(?i)官网|流量|剩余|到期|过期|套餐|订阅|重置|traffic|expire|subscription|reset|🏠 美国住宅|🏠 新加坡VPS|🏠 日本VPS",
        "url": "https://www.gstatic.com/generate_204",
        "interval": 300,
        "lazy": true,
        "tolerance": 150,
        "empty-fallback": "REJECT"
      },
      {
        "name": "🔒 固定出口",
        "type": "select",
        "include-all": true,
        "exclude-filter": "(?i)官网|流量|剩余|到期|过期|套餐|订阅|重置|traffic|expire|subscription|reset|🏠 美国住宅|🏠 新加坡VPS|🏠 日本VPS",
        "empty-fallback": "REJECT"
      },
      {
        "name": "💳 支付",
        "type": "select",
        "proxies": [
          "🏠 新加坡VPS"
        ],
        "empty-fallback": "REJECT"
      },
      {
        "name": "🪙 加密货币",
        "type": "select",
        "proxies": [
          "🏠 新加坡VPS"
        ],
        "empty-fallback": "REJECT"
      },
      {
        "name": "🤖 AI 服务",
        "type": "select",
        "proxies": [
          "🏠 美国住宅"
        ],
        "empty-fallback": "REJECT"
      },
      {
        "name": "💬 社交",
        "type": "select",
        "proxies": [
          "🏠 日本VPS"
        ],
        "empty-fallback": "REJECT"
      },
      {
        "name": "🎬 流媒体",
        "type": "select",
        "proxies": [
          "🛫 前置节点"
        ],
        "empty-fallback": "REJECT"
      },
      {
        "name": "🏦 海外银行",
        "type": "select",
        "proxies": [
          "🏠 新加坡VPS"
        ],
        "empty-fallback": "REJECT"
      },
      {
        "name": "🌐 默认代理",
        "type": "select",
        "proxies": [
          "🛫 前置节点",
          "🔒 固定出口"
        ],
        "empty-fallback": "REJECT"
      }
    ],
    "rules": [
      "DST-PORT,853,REJECT",
      "DOMAIN-SUFFIX,dns.google,REJECT",
      "DOMAIN-SUFFIX,cloudflare-dns.com,REJECT",
      "DOMAIN-SUFFIX,doh.opendns.com,REJECT",
      "DOMAIN-SUFFIX,dns.quad9.net,REJECT",
      "DOMAIN-SUFFIX,dns.nextdns.io,REJECT",
      "DOMAIN-SUFFIX,dns.adguard-dns.com,REJECT",
      "DOMAIN-SUFFIX,doh.dns.sb,REJECT",
      "DOMAIN-SUFFIX,dns.alidns.com,REJECT",
      "DOMAIN-SUFFIX,doh.pub,REJECT",
      "DOMAIN-SUFFIX,doh.360.cn,REJECT",
      "GEOSITE,private,DIRECT",
      "GEOIP,private,DIRECT,no-resolve",
      "DOMAIN,api.ipify.org,🤖 AI 服务",
      "DOMAIN,api6.ipify.org,🤖 AI 服务",
      "DOMAIN,api64.ipify.org,🤖 AI 服务",
      "DOMAIN,ipv4.icanhazip.com,🤖 AI 服务",
      "DOMAIN,ipv6.icanhazip.com,🤖 AI 服务",
      "DOMAIN,ifconfig.me,🤖 AI 服务",
      "DOMAIN,checkip.amazonaws.com,🤖 AI 服务",
      "DOMAIN,ipinfo.io,🤖 AI 服务",
      "DOMAIN,stun.cloudflare.com,🤖 AI 服务",
      "DOMAIN,stun.l.google.com,🤖 AI 服务",
      "AND,((NETWORK,UDP),(GEOSITE,category-ai-!cn)),REJECT",
      "GEOSITE,paypal,💳 支付",
      "GEOSITE,stripe,💳 支付",
      "GEOSITE,category-cryptocurrency,🪙 加密货币",
      "GEOSITE,category-ai-!cn,🤖 AI 服务",
      "GEOSITE,telegram,💬 社交",
      "GEOSITE,twitter,💬 社交",
      "GEOSITE,facebook,💬 社交",
      "GEOSITE,instagram,💬 社交",
      "GEOSITE,netflix,🎬 流媒体",
      "GEOSITE,disney,🎬 流媒体",
      "GEOSITE,youtube,🎬 流媒体",
      "GEOSITE,spotify,🎬 流媒体",
      "DOMAIN-SUFFIX,wise.com,🏦 海外银行",
      "DOMAIN-SUFFIX,revolut.com,🏦 海外银行",
      "GEOSITE,cn,DIRECT",
      "GEOIP,CN,DIRECT,no-resolve",
      "MATCH,🌐 默认代理"
    ]
  };

  // 1) 通用防泄漏设置
  for (var k in A.base) { config[k] = A.base[k]; }

  // 2) 节点：保留订阅节点，追加（或替换同名）落地 / 中转节点
  var own = A.proxies.map(function (p) { return p.name; });
  var subs = (config.proxies || []).filter(function (p) { return own.indexOf(p.name) < 0; });
  config.proxies = subs.concat(A.proxies);

  // 3) 代理组与规则整体替换：任何组都不含 DIRECT，节点全挂 = 请求失败
  config["proxy-groups"] = A.groups;
  config.rules = A.rules;
  return config;
}
