"""
Traffic 应用配置
"""
from django.apps import AppConfig


class TrafficConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'traffic'
    verbose_name = '流量监测'
