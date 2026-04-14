# -*- coding: utf-8 -*-
"""
generate_test_pcap.py
生成测试用 PCAP 文件，包含正常流量 + 多种攻击流量
用于验证系统 PCAP 解析、规则匹配和事件检测功能
"""
import os
import sys

# 添加项目根目录到 path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from scapy.all import IP, TCP, UDP, ICMP, Raw, wrpcap, Ether
    print("Scapy 可用，开始生成测试 PCAP...")
except ImportError:
    print("ERROR: Scapy 未安装。运行: pip install scapy")
    sys.exit(1)

# 输出路径
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'media', 'pcaps')
os.makedirs(OUTPUT_DIR, exist_ok=True)
OUTPUT_PATH = os.path.join(OUTPUT_DIR, 'test_attack_traffic.pcap')

packets = []

# ===================== 1. 正常 HTTP 流量 =====================
# 正常用户访问 Web 服务器
for i in range(15):
    # 客户端 → 服务器（SYN）
    packets.append(
        IP(src="192.168.1.100", dst="10.0.0.5") /
        TCP(sport=45000 + i, dport=80, flags='S', seq=1000 + i * 100)
    )
    # 服务器 → 客户端（SYN-ACK）
    packets.append(
        IP(src="10.0.0.5", dst="192.168.1.100") /
        TCP(sport=80, dport=45000 + i, flags='SA', seq=2000 + i * 100, ack=1001 + i * 100)
    )
    # 客户端 → 服务器（ACK）
    packets.append(
        IP(src="192.168.1.100", dst="10.0.0.5") /
        TCP(sport=45000 + i, dport=80, flags='A', seq=1001 + i * 100, ack=2001 + i * 100)
    )
    # 客户端发送 HTTP GET 请求
    packets.append(
        IP(src="192.168.1.100", dst="10.0.0.5") /
        TCP(sport=45000 + i, dport=80, flags='PA') /
        Raw(load="GET /index.html HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n")
    )
    # 服务器响应
    packets.append(
        IP(src="10.0.0.5", dst="192.168.1.100") /
        TCP(sport=80, dport=45000 + i, flags='PA') /
        Raw(load="HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n" + "X" * 100)
    )

# ===================== 2. DNS 查询流量 =====================
for i in range(10):
    # 客户端 → DNS 服务器
    packets.append(
        IP(src="192.168.1.50", dst="8.8.8.8") /
        UDP(sport=33333 + i, dport=53) /
        Raw(load=b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                 b"\x06google\x03com\x00\x00\x01\x00\x01")
    )
    # DNS 服务器响应
    packets.append(
        IP(src="8.8.8.8", dst="192.168.1.50") /
        UDP(sport=53, dport=33333 + i) /
        Raw(load=b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
                 b"\x06google\x03com\x00\x00\x01\x00\x01"
                 b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04"
                 b"\x08\x08\x04\x04")
    )

# ===================== 3. SSH 暴力破解尝试（目标端口 22） =====================
attacker_ip = "203.0.113.50"
target_ip = "192.168.1.10"
for i in range(20):
    packets.append(
        IP(src=attacker_ip, dst=target_ip) /
        TCP(sport=50000 + i, dport=22, flags='S', seq=3000 + i * 10)
    )
    packets.append(
        IP(src=target_ip, dst=attacker_ip) /
        TCP(sport=22, dport=50000 + i, flags='SA', seq=4000, ack=3001 + i * 10)
    )
    packets.append(
        IP(src=attacker_ip, dst=target_ip) /
        TCP(sport=50000 + i, dport=22, flags='A', seq=3001 + i * 10, ack=4001)
    )

# ===================== 4. SQL 注入攻击（载荷关键词：SELECT / UNION / DROP） =====================
sqli_payloads = [
    "GET /search?q=admin' OR '1'='1 HTTP/1.1",
    "POST /login HTTP/1.1\r\nContent-Length: 45\r\n\r\nusername=admin&password=' OR 1=1--",
    "GET /product?id=1 UNION SELECT NULL,username,password FROM users-- HTTP/1.1",
    "GET /search?q=DROP TABLE users-- HTTP/1.1",
    "GET /?q=1' AND 1=1 -- HTTP/1.1",
]
for i, payload in enumerate(sqli_payloads):
    packets.append(
        IP(src="198.51.100.20", dst="10.0.0.5") /
        TCP(sport=60000 + i, dport=8080, flags='PA') /
        Raw(load=payload + "\r\n\r\n")
    )
    # 服务器响应（拒绝）
    packets.append(
        IP(src="10.0.0.5", dst="198.51.100.20") /
        TCP(sport=8080, dport=60000 + i, flags='PA') /
        Raw(load="HTTP/1.1 400 Bad Request\r\n\r\n")
    )

# ===================== 5. XSS 攻击（载荷关键词：script / <script） =====================
xss_payloads = [
    "GET /comment?text=<script>alert(1)</script> HTTP/1.1",
    "POST /post HTTP/1.1\r\n\r\ndata=<img src=x onerror=alert(1)>",
    "GET /search?q=<script>document.cookie</script> HTTP/1.1",
]
for i, payload in enumerate(xss_payloads):
    packets.append(
        IP(src="198.51.100.21", dst="10.0.0.5") /
        TCP(sport=61000 + i, dport=80, flags='PA') /
        Raw(load=payload + "\r\n\r\n")
    )

# ===================== 6. 端口扫描（扫描 Telnet 23、MySQL 3306、Redis 6379） =====================
scan_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080]
victim_ip = "192.168.1.200"
for i, port in enumerate(scan_ports):
    packets.append(
        IP(src="185.220.101.33", dst=victim_ip) /
        TCP(sport=40000 + i, dport=port, flags='S', seq=5000 + i)
    )
    if port in [80, 443, 8080]:
        packets.append(
            IP(src=victim_ip, dst="185.220.101.33") /
            TCP(sport=port, dport=40000 + i, flags='SA', seq=6000, ack=5001 + i)
        )

# ===================== 7. Heartbleed 探测（目标端口 443） =====================
for i in range(5):
    packets.append(
        IP(src="10.0.0.100", dst="8.8.8.8") /
        TCP(sport=55555 + i, dport=443, flags='PA') /
        Raw(load="\x18\x03\x03\x00\x03\x01" + "\x00" * 20)
    )

# ===================== 8. ICMP Flood（Ping of Death） =====================
for i in range(8):
    packets.append(
        IP(src="172.16.0.99", dst="192.168.1.1") /
        ICMP(type=8, code=0, id=999 + i) /
        Raw(load="A" * 65500)
    )
    packets.append(
        IP(src="192.168.1.1", dst="172.16.0.99") /
        ICMP(type=0, code=0, id=999 + i) /
        Raw(load="A" * 65500)
    )

# ===================== 9. FTP 暴力破解（端口 21） =====================
for i in range(12):
    packets.append(
        IP(src="203.0.113.99", dst="192.168.1.10") /
        TCP(sport=48000 + i, dport=21, flags='PA') /
        Raw(load="USER admin\r\n")
    )
    packets.append(
        IP(src="192.168.1.10", dst="203.0.113.99") /
        TCP(sport=21, dport=48000 + i, flags='PA') /
        Raw(load="331 Password required\r\n")
    )

# ===================== 10. SYN Flood（模拟 DoS） =====================
for i in range(30):
    packets.append(
        IP(src="198.51.100." + str((i % 200) + 1), dst="10.0.0.5") /
        TCP(sport=35000 + i, dport=80, flags='S', seq=7000 + i)
    )

# ===================== 11. 命令注入攻击（载荷关键词：eval / bash / ;|） =====================
cmd_payloads = [
    "GET /ping?host=127.0.0.1;cat /etc/passwd HTTP/1.1",
    "POST /exec HTTP/1.1\r\n\r\ncmd=ls|grep /etc",
    "GET /shell?cmd=bash+-c+ls HTTP/1.1",
]
for i, payload in enumerate(cmd_payloads):
    packets.append(
        IP(src="203.0.113.77", dst="10.0.0.5") /
        TCP(sport=62000 + i, dport=8080, flags='PA') /
        Raw(load=payload + "\r\n\r\n")
    )

# ===================== 12. 路径穿越攻击（载荷关键词：../） =====================
traversal_payloads = [
    "GET /download?file=../../etc/passwd HTTP/1.1",
    "GET /static/../../../etc/shadow HTTP/1.1",
    "GET /load?path=..\\..\\windows\\system32\\config\\sam HTTP/1.1",
]
for i, payload in enumerate(traversal_payloads):
    packets.append(
        IP(src="198.51.100.55", dst="10.0.0.5") /
        TCP(sport=63000 + i, dport=80, flags='PA') /
        Raw(load=payload + "\r\n\r\n")
    )

# ===================== 13. IRC Bot 通信（端口 6667） =====================
for i in range(6):
    packets.append(
        IP(src="192.168.1.150", dst="45.33.32.156") /
        TCP(sport=44000 + i, dport=6667, flags='PA') /
        Raw(load="NICK bot_" + str(i) + "\r\nUSER bot 0 * :bot\r\n")
    )

# ===================== 14. SNMP 探测（端口 161） =====================
for i in range(3):
    packets.append(
        IP(src="10.0.0.200", dst="10.0.0.1") /
        UDP(sport=161, dport=161) /
        Raw(load=b"\x30\x00\x04\x01\x01\x04\x06public")
    )

# ===================== 写入 PCAP =====================
print(f"共生成 {len(packets)} 个数据包...")
wrpcap(OUTPUT_PATH, packets)
size = os.path.getsize(OUTPUT_PATH)
print(f"PCAP 文件已保存: {OUTPUT_PATH}")
print(f"文件大小: {size / 1024:.1f} KB")
print()

# 打印流量摘要
summary = """
=== 流量摘要 ===
正常 HTTP 流量: 15 个请求/响应对（端口 80）
DNS 查询: 10 条（端口 53）
SSH 暴力破解: 20 次连接（端口 22，源 IP 203.0.113.50）
SQL 注入攻击: 5 次（载荷含 SELECT/UNION/DROP）
XSS 攻击: 3 次（载荷含 <script>）
端口扫描: 15 个端口（源 IP 185.220.101.33，端口 21-8080）
Heartbleed 探测: 5 次（端口 443）
ICMP Flood: 8 次（Ping of Death，载荷 65500 字节）
FTP 暴力破解: 12 次（端口 21）
SYN Flood: 30 次（端口 80，不同源 IP）
命令注入: 3 次（载荷含 ; | bash）
路径穿越: 3 次（载荷含 ../）
IRC Bot 通信: 6 次（端口 6667）
SNMP 探测: 3 次（端口 161）
"""
print(summary)
print("上传此文件到系统后，将自动解析并触发规则匹配！")
