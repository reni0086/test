"""
detection URL 配置（含 DL 推理路由）
"""
from django.urls import path
from . import views, dl_views

app_name = 'detection'

urlpatterns = [
    path('events/', views.event_list, name='event_list'),
    path('events/<int:pk>/', views.event_detail, name='event_detail'),
    path('events/<int:pk>/handle/', views.event_handle, name='event_handle'),
    path('alerts/', views.alert_list, name='alert_list'),
    path('alerts/<int:pk>/update/', views.alert_update_status, name='alert_update_status'),
    path('api/summary/', views.api_detection_summary, name='api_summary'),

    # 深度学习相关
    path('dl/scan/', dl_views.dl_scan_view, name='dl_scan'),
    path('dl/infer/', dl_views.dl_inference_api, name='dl_infer'),
    path('dl/status/', dl_views.dl_model_status, name='dl_status'),
]
