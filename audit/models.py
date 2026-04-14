"""
审计日志模型
"""
from django.db import models
from django.conf import settings


class AuditLog(models.Model):
    """
    系统操作审计日志
    """

    ACTION_TYPE_CHOICES = [
        ('create', '创建'),
        ('update', '更新'),
        ('delete', '删除'),
        ('upload', '上传'),
        ('download', '下载'),
        ('login', '登录'),
        ('logout', '登出'),
        ('capture_start', '开始抓包'),
        ('capture_stop', '停止抓包'),
        ('rule_enable', '启用规则'),
        ('rule_disable', '禁用规则'),
        ('alert_ack', '确认预警'),
        ('alert_resolve', '解决预警'),
        ('detect', '检测命中'),
        ('dl_inference', '模型推理'),
        ('other', '其他'),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
        null=True, blank=True, related_name='audit_logs'
    )
    username_display = models.CharField('操作用户名', max_length=150, default='')
    action = models.CharField('操作类型', max_length=30, choices=ACTION_TYPE_CHOICES)
    target_type = models.CharField('对象类型', max_length=50, blank=True, default='')
    target_id = models.CharField('对象ID', max_length=100, blank=True, default='')
    target_name = models.CharField('对象名称', max_length=255, blank=True, default='')
    detail = models.TextField('详细描述', blank=True, default='')
    ip_address = models.GenericIPAddressField('IP地址', null=True, blank=True)
    user_agent = models.CharField('User-Agent', max_length=500, blank=True, default='')
    created_at = models.DateTimeField('操作时间', auto_now_add=True, db_index=True)

    class Meta:
        db_table = 'audit_log'
        verbose_name = '审计日志'
        verbose_name_plural = verbose_name
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['-created_at', 'action']),
            models.Index(fields=['user', '-created_at']),
            models.Index(fields=['target_type', 'target_id']),
        ]

    def __str__(self):
        user_str = self.username_display or 'System'
        return f"{self.created_at} {user_str} {self.get_action_display()} {self.target_type}"

    @classmethod
    def log(cls, action, request=None, target_type='', target_id='', target_name='', detail='', user=None):
        """便捷日志创建方法"""
        if request and not user:
            user = request.user if request.user.is_authenticated else None

        kwargs = {
            'action': action,
            'target_type': target_type,
            'target_id': str(target_id),
            'target_name': target_name,
            'detail': detail,
        }

        if request:
            kwargs['username_display'] = request.user.username if request.user.is_authenticated else 'Anonymous'
            kwargs['ip_address'] = cls._get_client_ip(request)
            kwargs['user_agent'] = request.META.get('HTTP_USER_AGENT', '')[:500]
            if user:
                kwargs['user'] = user
        else:
            kwargs['username_display'] = 'System'

        return cls.objects.create(**kwargs)

    @staticmethod
    def _get_client_ip(request):
        x_forwarded = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded:
            return x_forwarded.split(',')[0].strip()
        return request.META.get('REMOTE_ADDR')
