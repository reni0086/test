"""
accounts 应用配置（含信号导入）
"""
from django.apps import AppConfig


class AccountsConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'accounts'
    verbose_name = '用户账户'

    def ready(self):
        # 自动导入信号：新建用户时创建 UserProfile
        from . import signals  # noqa: F401
