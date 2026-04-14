"""
深度学习推理服务
将训练好的 CNN-LSTM 双级注意力模型接入 Django 系统
提供批量推理 API，可对 FlowRecord 进行实时检测

性能指标说明（对齐开题报告「性能测试」）：
  - predict_batch: 返回 (label, confidence, elapsed_ms) 三元组
  - scan_undetected_flows: 输出扫描耗时、推理吞吐量和平均延迟
"""
import os
import json
import time
import warnings
import numpy as np
import torch
import torch.nn as nn
from typing import List, Tuple, Optional, NamedTuple

# 抑制 PyTorch 警告
warnings.filterwarnings('ignore', category=FutureWarning)

# 默认模型路径（相对于 ml/ 目录）
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_MODEL_PATH = os.path.join(BASE_DIR, 'best_model.pt')
DEFAULT_CONFIG_PATH = os.path.join(BASE_DIR, 'feature_config.json')


class InferenceResult(NamedTuple):
    """推理结果（带性能指标）"""
    label: str
    confidence: float
    elapsed_ms: float   # 单条推理耗时（毫秒）


class FlowFeatureScaler:
    """与训练时一致的标准化器（使用保存的均值/标准差）"""

    def __init__(self, mean: List[float], scale: List[float]):
        self.mean = np.array(mean, dtype=np.float32)
        self.scale = np.array(scale, dtype=np.float32)

    def transform(self, x: np.ndarray) -> np.ndarray:
        return (x - self.mean) / (self.scale + 1e-8)

    def inverse_transform(self, x: np.ndarray) -> np.ndarray:
        return x * (self.scale + 1e-8) + self.mean


class IDSInferenceEngine:
    """
    入侵检测推理引擎

    用法:
        engine = IDSInferenceEngine()
        engine.load_model()

        label, confidence = engine.predict(flow_feature_vector)
        results = engine.predict_batch(list_of_flow_vectors)
    """

    def __init__(self, model_path: str = None, config_path: str = None):
        self.model_path = model_path or DEFAULT_MODEL_PATH
        self.config_path = config_path or DEFAULT_CONFIG_PATH
        self.model = None
        self.config = None
        self.scaler = None
        self.device = torch.device(
            'cuda' if torch.cuda.is_available() else 'cpu'
        )
        self._loaded = False

    def load_model(self) -> bool:
        """加载模型权重和配置"""
        if not os.path.exists(self.model_path):
            return False
        if not os.path.exists(self.config_path):
            return False

        with open(self.config_path, 'r') as f:
            self.config = json.load(f)

        # 重建模型结构
        from .model import CNNLSTMAttentionNet
        self.model = CNNLSTMAttentionNet(
            input_dim=self.config['input_dim'],
            num_classes=self.config['num_classes'],
        ).to(self.device)

        state_dict = torch.load(
            self.model_path,
            map_location=self.device,
        )
        self.model.load_state_dict(state_dict)
        self.model.eval()
        torch.set_grad_enabled(False)

        # 初始化标准化器
        self.scaler = FlowFeatureScaler(
            mean=self.config['scaler_mean'],
            scale=self.config['scaler_scale'],
        )

        self._loaded = True
        return True

    def _preprocess(self, features: np.ndarray) -> torch.Tensor:
        """预处理特征：标准化 -> 填充/截断为 T_Steps"""
        # 标准化
        x = self.scaler.transform(features)

        # 填充或截断为 T_STEPS 行
        t_steps = self.config['t_steps']
        n_features = self.config['input_dim']
        flat = x.flatten()

        if len(flat) < t_steps * n_features:
            flat = np.pad(flat, (0, t_steps * n_features - len(flat)), constant_values=0)
        else:
            flat = flat[:t_steps * n_features]

        tensor = flat.reshape(t_steps, n_features).astype(np.float32)
        return torch.from_numpy(tensor).unsqueeze(0).to(self.device)

    def predict(self, flow_features: np.ndarray) -> InferenceResult:
        """
        单条流特征推理（含性能指标）

        Args:
            flow_features: 形状 (input_dim,) 的 numpy 数组

        Returns:
            InferenceResult(label, confidence, elapsed_ms)
        """
        if not self._loaded:
            raise RuntimeError("模型未加载，请先调用 load_model()")

        t0 = time.time()
        x = self._preprocess(flow_features)
        logits = self.model(x)
        probs = torch.softmax(logits, dim=1)
        conf, pred_idx = probs.max(dim=1)
        elapsed_ms = (time.time() - t0) * 1000

        label = self.config['attack_labels'][pred_idx.item()]
        confidence = conf.item()
        return InferenceResult(label=label, confidence=confidence, elapsed_ms=elapsed_ms)

    def predict_batch(self, flow_features_list: List[np.ndarray]
                      ) -> List[InferenceResult]:
        """
        批量推理（含性能指标，效率更高）

        Args:
            flow_features_list: list of (input_dim,) numpy 数组

        Returns:
            list of InferenceResult(label, confidence, elapsed_ms)
        """
        if not self._loaded:
            raise RuntimeError("模型未加载，请先调用 load_model()")

        t0 = time.time()
        tensors = [self._preprocess(feat) for feat in flow_features_list]
        x = torch.cat(tensors, dim=0)
        logits = self.model(x)
        probs = torch.softmax(logits, dim=1)
        confs, preds = probs.max(dim=1)
        elapsed_ms_total = (time.time() - t0) * 1000

        labels = self.config['attack_labels']
        avg_ms = elapsed_ms_total / len(flow_features_list)
        return [
            InferenceResult(
                label=labels[p.item()],
                confidence=c.item(),
                elapsed_ms=avg_ms,
            )
            for p, c in zip(preds, confs)
        ]

    @property
    def is_loaded(self) -> bool:
        return self._loaded


# ======================== Django 集成 ========================
# 全局单例推理引擎（避免重复加载模型）
_engine: Optional[IDSInferenceEngine] = None


def get_engine() -> IDSInferenceEngine:
    global _engine
    if _engine is None:
        _engine = IDSInferenceEngine()
        _engine.load_model()
    return _engine


def run_inference_on_flow(flow_record) -> Tuple[str, float, dict]:
    """
    对单条 FlowRecord 运行 DL 推理
    与 Django DetectionEvent 表对接

    Returns:
        (label, confidence, detail_dict)
    """
    engine = get_engine()
    features = flow_record.to_feature_vector()
    result = engine.predict(np.array(features, dtype=np.float32))

    detail = {
        'model': 'CNN-LSTM-Dual-Attention',
        'confidence': round(result.confidence * 100, 2),
        'flow_key': flow_record.flow_key,
        'src_ip': flow_record.src_ip,
        'dst_ip': flow_record.dst_ip,
        'inference_time_ms': round(result.elapsed_ms, 3),
    }
    return result.label, result.confidence, detail


def scan_undetected_flows(batch_size: int = 100) -> int:
    """
    扫描未检测的 FlowRecord，批量运行 DL 推理并写入 DetectionEvent
    可由 Django management command 或 Celery task 调用

    性能指标（对齐开题报告「性能测试」）：
      - 打印批量扫描耗时（ms）、吞吐量（条/秒）、平均单条推理延迟（ms）
    """
    from traffic.models import FlowRecord
    from detection.models import DetectionEvent

    undetected = FlowRecord.objects.filter(is_detected=False)[:batch_size]
    if not undetected.exists():
        return 0

    engine = get_engine()
    features = [np.array(f.to_feature_vector(), dtype=np.float32) for f in undetected]

    t0 = time.time()
    results = engine.predict_batch(features)
    total_elapsed_ms = (time.time() - t0) * 1000
    count = len(results)
    throughput = count / (total_elapsed_ms / 1000) if total_elapsed_ms > 0 else 0
    avg_latency = total_elapsed_ms / count if count > 0 else 0

    events = []
    for flow, result in zip(undetected, results):
        if result.label != 'Normal' and result.confidence >= 0.5:
            severity = 'medium'
            if result.confidence >= 0.9:
                severity = 'high'
            elif result.confidence >= 0.7:
                severity = 'medium'
            else:
                severity = 'low'

            event = DetectionEvent(
                source='dl',
                label=result.label,
                severity=severity,
                confidence=result.confidence,
                flow=flow,
                detail_json={
                    'model': 'CNN-LSTM-Dual-Attention',
                    'confidence': round(result.confidence * 100, 2),
                    'flow_key': flow.flow_key,
                    'inference_time_ms': round(result.elapsed_ms, 3),
                },
            )
            events.append(event)
            flow.is_detected = True
            flow.label = result.label
            flow.save(update_fields=['is_detected', 'label'])

    if events:
        DetectionEvent.objects.bulk_create(events)

    if count > 0:
        print(f'[DL] 批量推理: {count} 条 | 耗时 {total_elapsed_ms:.1f}ms | '
              f'吞吐量 {throughput:.1f} 条/秒 | 平均延迟 {avg_latency:.2f}ms/条')

    return len(events)
