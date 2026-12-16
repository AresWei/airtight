// ==============================================================================
// Airtight · mihomo 防泄漏覆写脚本（由 tools/airtight_gen.py 生成，请勿手改）
// 拓扑：overseas · 人在美国，美国网站直连，出口在日本
// 来源：profiles/zh-CN/overseas.toml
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
          "1.0.0.1",
          "9.9.9.9"
        ],
        "proxy-server-nameserver": [
          "https://1.0.0.1/dns-query",
          "https://9.9.9.9/dns-query"
        ],
        "direct-nameserver": [
          "https://1.0.0.1/dns-query",
          "https://9.9.9.9/dns-query"
        ],
        "nameserver": [
          "https://1.1.1.1/dns-query",
          "https://8.8.8.8/dns-query"
        ],
        "nameserver-policy": {
          "geosite:private": [
            "https://1.0.0.1/dns-query",
            "https://9.9.9.9/dns-query"
          ],
          "+.us,+.gov,+.mil,+.edu": [
            "https://1.0.0.1/dns-query",
            "https://9.9.9.9/dns-query"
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
    "proxies": [],
    "groups": [
      {
        "name": "🛫 前置节点",
        "type": "url-test",
        "include-all": true,
        "exclude-filter": "(?i)官网|流量|剩余|到期|过期|套餐|订阅|重置|traffic|expire|subscription|reset",
        "filter": "(?i:🇯🇵|日本|东京|東京|大阪|Japan|Tokyo|Osaka)|(^|[^A-Za-z])(JP|JPN)([^A-Za-z]|$)",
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
        "exclude-filter": "(?i)官网|流量|剩余|到期|过期|套餐|订阅|重置|traffic|expire|subscription|reset",
        "filter": "(?i:🇯🇵|日本|东京|東京|大阪|Japan|Tokyo|Osaka)|(^|[^A-Za-z])(JP|JPN)([^A-Za-z]|$)",
        "empty-fallback": "REJECT"
      },
      {
        "name": "💳 支付",
        "type": "select",
        "proxies": [
          "🔒 固定出口"
        ],
        "empty-fallback": "REJECT"
      },
      {
        "name": "🤖 AI 服务",
        "type": "select",
        "proxies": [
          "🔒 固定出口"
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
      "GEOSITE,paypal,💳 支付",
      "GEOSITE,stripe,💳 支付",
      "GEOSITE,category-ai-!cn,🤖 AI 服务",
      "DOMAIN-SUFFIX,us,DIRECT",
      "DOMAIN-SUFFIX,gov,DIRECT",
      "DOMAIN-SUFFIX,mil,DIRECT",
      "DOMAIN-SUFFIX,edu,DIRECT",
      "GEOIP,US,DIRECT",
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
