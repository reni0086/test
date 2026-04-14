"""
深度学习推理 Django 集成视图
提供 Web 界面触发批量 DL 检测
"""
from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.http import JsonResponse


@login_required
def dl_scan_view(request):
    """DL 批量扫描页面"""
    if request.method == 'POST':
        batch_size = int(request.POST.get('batch_size', 100))

        try:
            import sys, os
            sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            from ml.inference import scan_undetected_flows

            count = scan_undetected_flows(batch_size=batch_size)
            messages.success(request, f'DL 模型扫描完成，共生成 {count} 条检测事件。')
        except FileNotFoundError:
            messages.error(request, '模型文件未找到。请先运行 ml/train.py 训练模型。')
        except Exception as e:
            messages.error(request, f'模型推理出错: {str(e)}')

        return redirect('detection:event_list')

    return render(request, 'detection/dl_scan.html')


@login_required
def dl_inference_api(request):
    """
    单条流 DL 推理 API
    GET ?flow_id=123
    """
    flow_id = request.GET.get('flow_id')
    if not flow_id:
        return JsonResponse({'error': '缺少 flow_id'}, status=400)

    from traffic.models import FlowRecord

    try:
        flow = FlowRecord.objects.get(id=flow_id)
    except FlowRecord.DoesNotExist:
        return JsonResponse({'error': '流不存在'}, status=404)

    try:
        import sys, os
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from ml.inference import run_inference_on_flow

        label, confidence, detail = run_inference_on_flow(flow)
        return JsonResponse({
            'label': label,
            'confidence': round(confidence * 100, 2),
            'detail': detail,
        })
    except FileNotFoundError:
        return JsonResponse({'error': '模型文件未找到，请先训练模型。'}, status=503)
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)


@login_required
def dl_model_status(request):
    """模型状态查询"""
    try:
        import sys, os
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from ml.inference import IDSInferenceEngine

        engine = IDSInferenceEngine()
        loaded = engine.load_model()

        if loaded:
            return JsonResponse({
                'status': 'loaded',
                'model_path': engine.model_path,
                'config': engine.config.get('attack_labels', []) if engine.config else [],
            })
        else:
            return JsonResponse({
                'status': 'not_found',
                'model_path': engine.model_path,
                'message': '请先运行 python ml/train.py 训练模型',
            })
    except Exception as e:
        return JsonResponse({'status': 'error', 'message': str(e)})
