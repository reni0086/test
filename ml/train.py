"""
深度学习训练脚本
使用 CIC-IDS2017 数据集训练 CNN-LSTM 双级注意力网络

使用方法:
    python ml/train.py --data_dir ./data/CIC-IDS2017 --epochs 50 --device cuda

训练产物:
    ml/best_model.pt     — 最佳验证集权重
    ml/feature_config.json — 特征配置（列顺序、均值、标准差）
    ml/training_log.csv   — 训练日志
"""
import os
import json
import csv
import argparse
import random
import numpy as np
import torch
from torch.utils.data import Dataset, DataLoader
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import (classification_report, confusion_matrix,
                             accuracy_score, precision_recall_fscore_support)

from model import CNNLSTMAttentionNet, CNNLSTMAttentionLoss
from adversarial import FGSMAttack, PGDAttack, adversarial_training

# ======================== 配置 ========================
ATTACK_LABELS = [
    'Normal',
    'Bot', 'BruteForce', 'DoS', 'Heartbleed', 'Infiltration',
    'PortScan', 'WebAttack',
]

ATTACK_NAME_TO_IDX = {name: idx for idx, name in enumerate(ATTACK_LABELS)}
NUM_CLASSES = len(ATTACK_LABELS)

# 特征列（CIC-IDS2017 风格，与 FlowRecord.to_feature_vector 对齐）
FEATURE_COLS = [
    'duration', 'fwd_pkt_count', 'bwd_pkt_count',
    'fwd_byte_count', 'bwd_byte_count',
    'packet_count', 'total_byte_count',
    'fwd_pkt_len_mean', 'fwd_pkt_len_std',
    'bwd_pkt_len_mean', 'bwd_pkt_len_std',
    'pkt_len_min', 'pkt_len_max',
    'fwd_iat_mean', 'fwd_iat_std', 'fwd_iat_max',
    'bwd_iat_mean', 'bwd_iat_std',
    'tcp_syn_count', 'tcp_ack_count', 'tcp_fin_count',
    'tcp_rst_count', 'tcp_psh_count',
    'down_up_ratio',
    'avg_fwd_segment_size', 'avg_bwd_segment_size',
    'fwd_header_len', 'bwd_header_len',
    'flow_byps', 'flow_pps',
]

# 默认时序步数（将特征按时间窗切分；本版本简化为单步）
T_STEPS = 10   # 每条流切为 T_STEPS 个时间片


class FlowDataset(Dataset):
    """流量数据集"""

    def __init__(self, X, y, scaler=None, fit_scaler=False):
        self.X = X.astype(np.float32)
        self.y = y.astype(np.int64)
        self.scaler = scaler
        self.fit_scaler = fit_scaler

        if fit_scaler and scaler is None:
            self.scaler = StandardScaler()
            self.X = self.scaler.fit_transform(self.X)
        elif scaler:
            self.X = self.scaler.transform(self.X)

        # 填充/截断为固定长度 T_STEPS * len(FEATURE_COLS)
        self.X = self._pad_or_truncate(self.X, T_STEPS)

        # 转换为 (T, F) 形状后扩展为 (T, F) -> (T, F, 1) -> (T, F)
        # PyTorch Conv1d 需要 channel 维度，这里用 (T, F) 会在 DataLoader 里处理
        self.X = torch.from_numpy(self.X)

    def _pad_or_truncate(self, arr, t_steps):
        n_features = len(FEATURE_COLS)
        total_len = t_steps * n_features
        flat = arr.flatten()
        if len(flat) < total_len:
            flat = np.pad(flat, (0, total_len - len(flat)), constant_values=0)
        else:
            flat = flat[:total_len]
        return flat.reshape(t_steps, n_features)

    def __len__(self):
        return len(self.y)

    def __getitem__(self, idx):
        return self.X[idx], self.y[idx]


def load_cic_data(data_dir):
    """
    加载 CIC-IDS2017 CSV 数据
    自动下载（如未提供本地数据则使用 sklearn 生成模拟数据用于测试）
    """
    csv_path = os.path.join(data_dir, 'CIC-IDS2017', 'cic_ids_2017.csv')
    if os.path.exists(csv_path):
        import pandas as pd
        df = pd.read_csv(csv_path, low_memory=False)
        return preprocess_cic(df)
    else:
        print(f"[WARN] 数据文件不存在: {csv_path}")
        print("[INFO] 使用模拟数据进行训练演示（请替换为真实 CIC-IDS2017 数据）")
        return generate_synthetic_data()


def preprocess_cic(df):
    """预处理 CIC-IDS2017 数据"""
    import pandas as pd

    # 选择与 FlowRecord 特征对齐的列（做映射）
    FEATURE_MAP = {
        'Flow Duration': 'duration',
        'Total Fwd Packets': 'fwd_pkt_count',
        'Total Backward Packets': 'bwd_pkt_count',
        'Total Length of Fwd Packets': 'fwd_byte_count',
        'Total Length of Bwd Packets': 'bwd_byte_count',
        'Flow Packets/s': 'flow_pps',
        'Flow Bytes/s': 'flow_byps',
        'Fwd Packet Length Mean': 'fwd_pkt_len_mean',
        'Fwd Packet Length Std': 'fwd_pkt_len_std',
        'Bwd Packet Length Mean': 'bwd_pkt_len_mean',
        'Bwd Packet Length Std': 'bwd_pkt_len_std',
        'Packet Length Min': 'pkt_len_min',
        'Packet Length Max': 'pkt_len_max',
        'SYN Flag Count': 'tcp_syn_count',
        'ACK Flag Count': 'tcp_ack_count',
        'FIN Flag Count': 'tcp_fin_count',
        'RST Flag Count': 'tcp_rst_count',
        'PSH Flag Count': 'tcp_psh_count',
    }

    # 过滤标签
    valid_labels = [l for l in ATTACK_LABELS if l in df['Label'].values]
    df = df[df['Label'].isin(valid_labels)].copy()

    # 选择可映射特征
    available_cols = [c for c in FEATURE_MAP.keys() if c in df.columns]
    feature_df = df[available_cols].copy()
    feature_df.columns = [FEATURE_MAP[c] for c in available_cols]

    # 补全缺失特征列（用 0 填充）
    for col in FEATURE_COLS:
        if col not in feature_df.columns:
            feature_df[col] = 0.0

    # 选取特征和标签
    X = feature_df[FEATURE_COLS].fillna(0).replace([np.inf, -np.inf], 0).values
    labels = df['Label'].values

    # 标签编码
    le = LabelEncoder()
    y = le.fit_transform(labels)

    return X, y, le


def generate_synthetic_data(n_samples=50000):
    """生成模拟流量数据（用于环境验证）"""
    np.random.seed(42)
    X_list, y_list = [], []
    for class_idx, label in enumerate(ATTACK_LABELS):
        n = n_samples // NUM_CLASSES
        base = np.random.randn(n, len(FEATURE_COLS)) * (1 + class_idx * 0.2)
        base[:, 0] = np.abs(base[:, 0])  # duration >= 0
        base[:, -1] = np.abs(base[:, -1])  # flow_pps >= 0
        X_list.append(base)
        y_list.append(np.full(n, class_idx))

    X = np.vstack(X_list)
    y = np.concatenate(y_list)

    # 打乱
    idx = np.random.permutation(len(X))
    return X[idx], y[idx]


def train_epoch(model, loader, criterion, optimizer, device,
                use_adversarial=True, attack_class=FGSMAttack,
                lambda_adv=0.5, attack_kwargs=None):
    model.train()
    total_loss, correct, total = 0, 0, 0

    for x, y in loader:
        x, y = x.to(device), y.to(device)
        optimizer.zero_grad()

        if use_adversarial:
            loss, loss_clean, loss_adv = adversarial_training(
                model, x, y, criterion,
                attack_class=attack_class,
                lambda_adv=lambda_adv,
                attack_kwargs=attack_kwargs,
            )
        else:
            logits = model(x)
            loss = criterion(logits, y)

        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
        optimizer.step()

        total_loss += loss.item() * len(y)
        preds = model(x).argmax(dim=1)
        correct += (preds == y).sum().item()
        total += len(y)

    return total_loss / total, correct / total


@torch.no_grad()
def evaluate(model, loader, criterion, device):
    model.eval()
    total_loss, correct, total = 0, 0, 0
    all_preds, all_labels = [], []

    for x, y in loader:
        x, y = x.to(device), y.to(device)
        logits = model(x)
        loss = criterion(logits, y)

        total_loss += loss.item() * len(y)
        preds = logits.argmax(dim=1)
        correct += (preds == y).sum().item()
        total += len(y)
        all_preds.extend(preds.cpu().numpy())
        all_labels.extend(y.cpu().numpy())

    return {
        'loss': total_loss / total,
        'acc': correct / total,
        'preds': all_preds,
        'labels': all_labels,
    }


def main():
    parser = argparse.ArgumentParser(description='CNN-LSTM 注意力网络训练')
    parser.add_argument('--data_dir', type=str, default='./data')
    parser.add_argument('--epochs', type=int, default=50)
    parser.add_argument('--batch_size', type=int, default=256)
    parser.add_argument('--lr', type=float, default=0.001)
    parser.add_argument('--device', type=str, default='cuda' if torch.cuda.is_available() else 'cpu')
    parser.add_argument('--use_adversarial', action='store_true', default=True,
                        help='启用对抗训练')
    parser.add_argument('--attack', type=str, choices=['fgsm', 'pgd'], default='fgsm',
                        help='对抗攻击类型')
    parser.add_argument('--lambda_adv', type=float, default=0.5,
                        help='对抗损失权重')
    parser.add_argument('--epsilon', type=float, default=0.01,
                        help='对抗扰动幅度')
    parser.add_argument('--output_dir', type=str, default='.')
    args = parser.parse_args()

    device = torch.device(args.device)
    print(f"[INFO] 使用设备: {device}")

    # 加载数据
    X, y, le = load_cic_data(args.data_dir)
    print(f"[INFO] 加载数据: X={X.shape}, 类别={NUM_CLASSES}")

    # 划分训练/验证/测试
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=y
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp
    )

    # 统计类频次用于分层损失
    from collections import Counter
    class_freqs = Counter(y_train)

    # 数据集
    scaler = StandardScaler()
    train_ds = FlowDataset(X_train, y_train, scaler=scaler, fit_scaler=True)
    val_ds = FlowDataset(X_val, y_val, scaler=scaler, fit_scaler=False)
    test_ds = FlowDataset(X_test, y_test, scaler=scaler, fit_scaler=False)

    train_loader = DataLoader(train_ds, batch_size=args.batch_size, shuffle=True, num_workers=0)
    val_loader = DataLoader(val_ds, batch_size=args.batch_size * 2, num_workers=0)
    test_loader = DataLoader(test_ds, batch_size=args.batch_size * 2, num_workers=0)

    # 模型
    model = CNNLSTMAttentionNet(
        input_dim=len(FEATURE_COLS),
        num_classes=NUM_CLASSES,
        cnn_channels=(64, 128),
        lstm_hidden=128,
        lstm_layers=2,
        dropout=0.4,
    ).to(device)

    # 损失函数（分层自适应）
    criterion = CNNLSTMAttentionLoss(
        class_freqs={k: v for k, v in class_freqs.items() if k < NUM_CLASSES},
        num_classes=NUM_CLASSES,
    ).to(device)

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=args.epochs)

    attack_class = PGDAttack if args.attack == 'pgd' else FGSMAttack
    attack_kwargs = {'epsilon': args.epsilon}

    # 训练
    best_val_acc = 0
    log_path = os.path.join(args.output_dir, 'training_log.csv')
    with open(log_path, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['epoch', 'train_loss', 'train_acc', 'val_loss', 'val_acc', 'lr'])

    print(f"\n{'='*60}")
    print(f"{'Epoch':>6} {'Train Loss':>12} {'Train Acc':>10} {'Val Loss':>10} {'Val Acc':>10}")
    print(f"{'='*60}")

    for epoch in range(1, args.epochs + 1):
        t_loss, t_acc = train_epoch(
            model, train_loader, criterion, optimizer, device,
            use_adversarial=args.use_adversarial,
            attack_class=attack_class,
            lambda_adv=args.lambda_adv,
            attack_kwargs=attack_kwargs,
        )
        val_result = evaluate(model, val_loader, criterion, device)
        scheduler.step()

        lr_now = optimizer.param_groups[0]['lr']
        print(f"{epoch:>6} {t_loss:>12.4f} {t_acc:>10.4f} {val_result['loss']:>10.4f} {val_result['acc']:>10.4f}")

        with open(log_path, 'a', newline='') as f:
            writer = csv.writer(f)
            writer.writerow([epoch, f'{t_loss:.4f}', f'{t_acc:.4f}',
                             f'{val_result["loss"]:.4f}', f'{val_result["acc"]:.4f}', f'{lr_now:.6f}'])

        if val_result['acc'] > best_val_acc:
            best_val_acc = val_result['acc']
            torch.save(model.state_dict(), os.path.join(args.output_dir, 'best_model.pt'))
            print(f"      [BEST] 保存最佳模型 (val_acc={best_val_acc:.4f})")

    # 测试评估
    model.load_state_dict(torch.load(os.path.join(args.output_dir, 'best_model.pt')))
    test_result = evaluate(model, test_loader, criterion, device)
    print(f"\n[TEST] Loss={test_result['loss']:.4f}, Acc={test_result['acc']:.4f}")
    print("\n分类报告:")
    print(classification_report(test_result['labels'], test_result['preds'],
                               target_names=ATTACK_LABELS, digits=4))

    # 保存特征配置
    config = {
        'feature_cols': FEATURE_COLS,
        't_steps': T_STEPS,
        'num_classes': NUM_CLASSES,
        'attack_labels': ATTACK_LABELS,
        'scaler_mean': scaler.mean_.tolist(),
        'scaler_scale': scaler.scale_.tolist(),
        'input_dim': len(FEATURE_COLS),
    }
    with open(os.path.join(args.output_dir, 'feature_config.json'), 'w') as f:
        json.dump(config, f, indent=2)

    print(f"\n[INFO] 训练完成！产物已保存至 {args.output_dir}")
    print(f"       best_model.pt / feature_config.json / training_log.csv")


if __name__ == '__main__':
    main()
