"""
rules URL 配置
"""
from django.urls import path
from . import views

app_name = 'rules'

urlpatterns = [
    path('', views.rule_list, name='rule_list'),
    path('create/', views.rule_create, name='rule_create'),
    path('<int:pk>/', views.rule_detail, name='rule_detail'),
    path('<int:pk>/update/', views.rule_update, name='rule_update'),
    path('<int:pk>/delete/', views.rule_delete, name='rule_delete'),
    path('<int:pk>/toggle/', views.rule_toggle, name='rule_toggle'),
    path('batch-delete/', views.rule_batch_delete, name='rule_batch_delete'),
    path('api/match/', views.api_match_flow, name='api_match_flow'),
    path('api/stats/', views.api_engine_stats, name='api_engine_stats'),
]
