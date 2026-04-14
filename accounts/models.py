"""
用户账户模型
"""
from django.contrib.auth.models import User
from django.db import models


class UserProfile(models.Model):
    """用户扩展信息"""

    ROLE_CHOICES = [
        ('admin', '系统管理员'),
        ('operator', '运维操作员'),
        ('analyst', '安全分析师'),
        ('viewer', '只读访客'),
    ]

    user = models.OneToOneField(
        User, on_delete=models.CASCADE, related_name='profile'
    )
    role = models.CharField('角色', max_length=20, choices=ROLE_CHOICES, default='viewer')
    department = models.CharField('部门', max_length=100, blank=True, default='')
    phone = models.CharField('联系电话', max_length=20, blank=True, default='')
    avatar = models.CharField('头像', max_length=255, blank=True, default='')
    created_at = models.DateTimeField('创建时间', auto_now_add=True)
    updated_at = models.DateTimeField('更新时间', auto_now=True)

    class Meta:
        db_table = 'user_profile'
        verbose_name = '用户配置'
        verbose_name_plural = verbose_name

    def __str__(self):
        return f"{self.user.username} ({self.get_role_display()})"

    def is_admin(self):
        return self.role == 'admin'

    def can_manage_rules(self):
        return self.role in ('admin', 'operator')

    def can_view_logs(self):
        return self.role in ('admin', 'operator', 'analyst')
