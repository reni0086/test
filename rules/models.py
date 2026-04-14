"""
检测规则模型
"""
from django.db import models
from django.conf import settings


class DetectionRule(models.Model):
    """
    检测规则模型
    支持多种匹配类型：端口、IP、协议、载荷关键字、正则、组合
    """

    MATCH_TYPE_CHOICES = [
        ('port', '目标端口'),
        ('src_ip', '源 IP'),
        ('dst_ip', '目标 IP'),
        ('proto', '协议'),
        ('payload_contains', '载荷包含'),
        ('payload_regex', '载荷正则'),
        ('combined', '组合条件'),
    ]

    SEVERITY_CHOICES = [
        ('critical', '危急'),
        ('high', '高危'),
        ('medium', '中危'),
        ('low', '低危'),
        ('info', '信息'),
    ]

    name = models.CharField('规则名称', max_length=200)
    description = models.TextField('规则描述', blank=True, default='')
    enabled = models.BooleanField('启用状态', default=True, db_index=True)
    priority = models.IntegerField('优先级(数字越小优先级越高)', default=100)

    # 匹配条件
    match_type = models.CharField('匹配类型', max_length=30, choices=MATCH_TYPE_CHOICES)
    # JSON 存储结构化匹配条件
    # 示例: {"dst_port": 23} 或 {"src_ip": "192.168.1.0/24", "proto": "TCP"}
    # 或 {"payload_contains": "SELECT UNION"}  或 {"payload_regex": "eval\\(.*\\)"}
    pattern_json = models.JSONField('匹配条件(JSON)', default=dict)

    severity = models.CharField('严重级别', max_length=20, choices=SEVERITY_CHOICES, default='medium')

    # 命中计数与状态
    match_count = models.IntegerField('命中次数', default=0)
    last_match_at = models.DateTimeField('最后命中时间', null=True, blank=True)

    # 审计字段
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, blank=True, related_name='created_rules'
    )
    created_at = models.DateTimeField('创建时间', auto_now_add=True)
    updated_at = models.DateTimeField('更新时间', auto_now=True)

    class Meta:
        db_table = 'detection_rule'
        verbose_name = '检测规则'
        verbose_name_plural = verbose_name
        ordering = ['priority', 'name']
        indexes = [
            models.Index(fields=['enabled', 'priority']),
            models.Index(fields=['severity']),
        ]

    def __str__(self):
        return f"[{self.get_severity_display()}] {self.name}"

    def get_severity_class(self):
        mapping = {
            'critical': 'danger',
            'high': 'warning',
            'medium': 'info',
            'low': 'secondary',
            'info': 'light',
        }
        return mapping.get(self.severity, 'secondary')
