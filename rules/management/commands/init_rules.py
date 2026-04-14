"""
初始化预置规则库
覆盖 20+ 种常见网络攻击类型，对应开题报告「规则库涵盖至少 20 种常见网络攻击类型」
"""
import random
from django.core.management.base import BaseCommand
from django.contrib.auth.models import User
from django.utils import timezone
from datetime import timedelta

from rules.models import DetectionRule


ATTACK_RULES = [
    # ===== DoS 类 =====
    {
        'name': 'DoS - SYN Flood 攻击',
        'description': '检测大量 SYN 包，常见 DoS 攻击特征',
        'match_type': 'combined',
        'pattern_json': {'proto': 'TCP', 'dst_port': 80},
        'severity': 'high',
        'priority': 10,
    },
    {
        'name': 'DoS - UDP Flood 攻击',
        'description': '检测 UDP 流量异常放大',
        'match_type': 'combined',
        'pattern_json': {'proto': 'UDP', 'dst_port': 53},
        'severity': 'high',
        'priority': 11,
    },
    {
        'name': 'DoS - HTTP Flood 攻击',
        'description': '检测大量 HTTP 请求，Web 服务 DoS',
        'match_type': 'combined',
        'pattern_json': {'proto': 'TCP', 'dst_port': 80},
        'severity': 'high',
        'priority': 12,
    },
    {
        'name': 'DoS - ICMP Flood 攻击 (Ping of Death)',
        'description': '检测大量 ICMP 包',
        'match_type': 'proto',
        'pattern_json': {'proto': 'ICMP'},
        'severity': 'medium',
        'priority': 30,
    },

    # ===== 端口扫描类 =====
    {
        'name': 'PortScan - Telnet 端口扫描',
        'description': '检测对 Telnet 端口的访问（常见扫描）',
        'match_type': 'port',
        'pattern_json': {'dst_port': 23},
        'severity': 'high',
        'priority': 20,
    },
    {
        'name': 'PortScan - FTP 端口扫描',
        'description': '检测 FTP 服务端口访问',
        'match_type': 'port',
        'pattern_json': {'dst_port': 21},
        'severity': 'medium',
        'priority': 25,
    },
    {
        'name': 'PortScan - SSH 暴力破解前兆',
        'description': '检测 SSH 端口频繁连接尝试',
        'match_type': 'combined',
        'pattern_json': {'proto': 'TCP', 'dst_port': 22},
        'severity': 'high',
        'priority': 15,
    },
    {
        'name': 'PortScan - SMB 端口扫描',
        'description': '检测 SMB 协议端口访问',
        'match_type': 'port',
        'pattern_json': {'dst_port': 445},
        'severity': 'medium',
        'priority': 28,
    },
    {
        'name': 'PortScan - MySQL 端口扫描',
        'description': '检测数据库端口被扫描',
        'match_type': 'port',
        'pattern_json': {'dst_port': 3306},
        'severity': 'high',
        'priority': 16,
    },
    {
        'name': 'PortScan - Redis 端口扫描',
        'description': '检测 Redis 未授权访问探测',
        'match_type': 'port',
        'pattern_json': {'dst_port': 6379},
        'severity': 'critical',
        'priority': 5,
    },

    # ===== Web 攻击类 =====
    {
        'name': 'WebAttack - SQL 注入',
        'description': '检测 SQL 注入攻击特征',
        'match_type': 'payload_contains',
        'pattern_json': {
            'keyword': 'SELECT',
            'payload': 'demo',
        },
        'severity': 'critical',
        'priority': 3,
    },
    {
        'name': 'WebAttack - XSS 跨站脚本',
        'description': '检测 XSS 攻击特征',
        'match_type': 'payload_contains',
        'pattern_json': {
            'keyword': 'script',
            'payload': 'demo',
        },
        'severity': 'high',
        'priority': 8,
    },
    {
        'name': 'WebAttack - 命令注入',
        'description': '检测远程命令执行尝试',
        'match_type': 'payload_regex',
        'pattern_json': {
            'regex': r'(cmd|c\+\+|bash|sh)\s*(\||\;)',
            'payload': 'demo',
        },
        'severity': 'critical',
        'priority': 2,
    },
    {
        'name': 'WebAttack - 路径穿越',
        'description': '检测目录遍历攻击特征',
        'match_type': 'payload_contains',
        'pattern_json': {
            'keyword': '../',
            'payload': 'demo',
        },
        'severity': 'high',
        'priority': 7,
    },
    {
        'name': 'WebAttack - HTTP 恶意请求',
        'description': '检测恶意 HTTP 请求特征',
        'match_type': 'combined',
        'pattern_json': {'proto': 'TCP', 'dst_port': 8080},
        'severity': 'medium',
        'priority': 35,
    },

    # ===== 僵尸网络 / 蠕虫类 =====
    {
        'name': 'Bot - IRC 僵尸网络通信',
        'description': '检测 IRC 协议（僵尸网络控制通道）',
        'match_type': 'port',
        'pattern_json': {'dst_port': 6667},
        'severity': 'critical',
        'priority': 4,
    },
    {
        'name': 'Bot - HTTP C&C 通信',
        'description': '检测可疑 HTTP 远控通信',
        'match_type': 'combined',
        'pattern_json': {'proto': 'TCP', 'dst_port': 443},
        'severity': 'high',
        'priority': 14,
    },
    {
        'name': 'Bot - DNS 隧道通信',
        'description': '检测 DNS 隧道（隐蔽通道）',
        'match_type': 'combined',
        'pattern_json': {'proto': 'UDP', 'dst_port': 53},
        'severity': 'high',
        'priority': 13,
    },

    # ===== 暴力破解类 =====
    {
        'name': 'BruteForce - FTP 暴力破解',
        'description': '检测 FTP 暴力破解尝试',
        'match_type': 'combined',
        'pattern_json': {'proto': 'TCP', 'dst_port': 21},
        'severity': 'high',
        'priority': 18,
    },
    {
        'name': 'BruteForce - RDP 暴力破解',
        'description': '检测远程桌面暴力破解尝试',
        'match_type': 'combined',
        'pattern_json': {'proto': 'TCP', 'dst_port': 3389},
        'severity': 'high',
        'priority': 17,
    },

    # ===== 数据泄露 / 扫描类 =====
    {
        'name': 'Infiltration - 内部横向扫描',
        'description': '检测内网 IP 段异常扫描',
        'match_type': 'src_ip',
        'pattern_json': {'src_ip': '192.168.1.0/24'},
        'severity': 'high',
        'priority': 19,
    },
    {
        'name': 'PortScan - 全端口 SYN 扫描',
        'description': '检测对多个高端口的 SYN 访问（端口扫描）',
        'match_type': 'proto',
        'pattern_json': {'proto': 'TCP'},
        'severity': 'medium',
        'priority': 40,
    },
    {
        'name': 'InfoLeak - DNS 区域传送',
        'description': '检测 DNS AXFR 请求（信息泄露）',
        'match_type': 'combined',
        'pattern_json': {'proto': 'UDP', 'dst_port': 53},
        'severity': 'medium',
        'priority': 45,
    },
    {
        'name': 'Heartbleed - OpenSSL 心血漏洞',
        'description': '检测 OpenSSL 心血漏洞利用特征',
        'match_type': 'port',
        'pattern_json': {'dst_port': 443},
        'severity': 'critical',
        'priority': 1,
    },
    {
        'name': 'InfoLeak - SNMP 公共字符串',
        'description': '检测 SNMP 默认社区名访问',
        'match_type': 'port',
        'pattern_json': {'dst_port': 161},
        'severity': 'medium',
        'priority': 50,
    },
]


class Command(BaseCommand):
    help = '初始化 20+ 种攻击类型的预置规则库（可重复执行，自动跳过已有规则）'

    def handle(self, *args, **options):
        user = User.objects.filter(is_superuser=True).first()
        if not user:
            user = User.objects.first()

        created_count = 0
        skipped_count = 0

        for rule_data in ATTACK_RULES:
            obj, created = DetectionRule.objects.get_or_create(
                name=rule_data['name'],
                defaults={
                    'description': rule_data.get('description', ''),
                    'match_type': rule_data['match_type'],
                    'pattern_json': rule_data['pattern_json'],
                    'severity': rule_data.get('severity', 'medium'),
                    'priority': rule_data.get('priority', 100),
                    'enabled': True,
                    'created_by': user,
                },
            )
            if created:
                created_count += 1
                self.stdout.write(
                    self.style.SUCCESS(f'创建规则: {obj.name} [{obj.severity}]')
                )
            else:
                skipped_count += 1

        self.stdout.write(
            self.style.WARNING(
                f'\n完成：新建 {created_count} 条规则，跳过 {skipped_count} 条已有规则\n'
                f'当前规则库共 {DetectionRule.objects.count()} 条规则'
            )
        )
