"""
Django Admin 配置
"""
from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.contrib.auth.models import User
from .models import UserProfile


class UserProfileInline(admin.StackedInline):
    model = UserProfile
    can_delete = False
    verbose_name_plural = '用户配置'


class UserAdmin(BaseUserAdmin):
    inlines = (UserProfileInline,)
    list_display = ('username', 'email', 'first_name', 'is_staff', 'get_role')

    def get_role(self, obj):
        return obj.profile.get_role_display()
    get_role.short_description = '角色'


admin.site.unregister(User)
admin.site.register(User, UserAdmin)

admin.site.site_header = '网络入侵检测系统 - 管理后台'
admin.site.site_title = 'IDS Admin'
