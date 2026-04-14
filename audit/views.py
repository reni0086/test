"""
audit 应用视图
"""
from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from .models import AuditLog


@login_required
def log_list(request):
    """审计日志列表"""
    logs = AuditLog.objects.all().order_by('-created_at')

    action_filter = request.GET.get('action', '')
    user_filter = request.GET.get('user', '')
    target_type_filter = request.GET.get('target_type', '')

    if action_filter:
        logs = logs.filter(action=action_filter)
    if user_filter:
        logs = logs.filter(username_display__icontains=user_filter)
    if target_type_filter:
        logs = logs.filter(target_type=target_type_filter)

    paginator = Paginator(logs, 50)
    page = request.GET.get('page', 1)
    page_obj = paginator.get_page(page)

    action_choices = AuditLog.ACTION_TYPE_CHOICES

    return render(request, 'audit/log_list.html', {
        'page_obj': page_obj,
        'total': paginator.count,
        'action_filter': action_filter,
        'user_filter': user_filter,
        'target_type_filter': target_type_filter,
        'action_choices': action_choices,
    })
