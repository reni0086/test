"""
ids_system URL Configuration
网络入侵检测系统 URL 路由
"""
from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static
from django.views.generic import RedirectView

urlpatterns = [
    # 根路径重定向到首页仪表盘（未登录时由 LOGIN_URL 跳转登录页）
    path('', RedirectView.as_view(pattern_name='dashboard:index', permanent=False), name='home'),
    path('admin/', admin.site.urls),
    path('accounts/', include('accounts.urls')),
    path('dashboard/', include('dashboard.urls')),
    path('traffic/', include('traffic.urls')),
    path('rules/', include('rules.urls')),
    path('detection/', include('detection.urls')),
    path('audit/', include('audit.urls')),
]

# 开发环境支持媒体文件
if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
