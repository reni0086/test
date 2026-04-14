"""
audit Admin 配置
"""
from django.contrib import admin
from .models import AuditLog


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ('created_at', 'username_display', 'action', 'target_type', 'target_name', 'ip_address')
    list_filter = ('action', 'target_type')
    search_fields = ('username_display', 'target_name', 'detail')
    date_hierarchy = 'created_at'
    readonly_fields = ('created_at',)
