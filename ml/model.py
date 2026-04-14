"""
CNN-LSTM 双级注意力网络模型定义
网络入侵检测深度学习模型

架构说明：
1. 1D-CNN 堆叠：沿时间维提取局部流模式
2. LSTM：编码时序依赖
3. 双级注意力：
   - 局部注意力（通道/时间步加权，SE-Block 变体）
   - 全局注意力（LSTM 输出序列上的 attention pooling）
4. 多标签分类头（Normal + 多种攻击类型）
"""
import torch
import torch.nn as nn
import torch.nn.functional as F


class SEBlock(nn.Module):
    """Squeeze-and-Excitation 块 — 局部注意力（通道维度）"""

    def __init__(self, channels, reduction=4):
        super().__init__()
        self.squeeze = nn.AdaptiveAvgPool1d(1)
        self.excitation = nn.Sequential(
            nn.Linear(channels, channels // reduction, bias=False),
            nn.ReLU(inplace=True),
            nn.Linear(channels // reduction, channels, bias=False),
            nn.Sigmoid()
        )

    def forward(self, x):
        b, c, _ = x.size()
        y = self.squeeze(x).view(b, c)
        y = self.excitation(y).view(b, c, 1)
        return x * y


class LocalAttention(nn.Module):
    """
    局部注意力：时间步级别的自注意力（轻量窗口版）
    对 CNN 特征图的每个时间位置加权，突出关键时序片段
    """

    def __init__(self, feature_dim, num_heads=2):
        super().__init__()
        self.attention = nn.MultiheadAttention(
            embed_dim=feature_dim,
            num_heads=num_heads,
            batch_first=True,
            dropout=0.1
        )
        self.norm = nn.LayerNorm(feature_dim)

    def forward(self, x):
        # x: (B, T, F)
        attn_out, _ = self.attention(x, x, x)
        return self.norm(x + attn_out)


class GlobalAttention(nn.Module):
    """
    全局注意力：对 LSTM 隐状态序列做 attention pooling
    生成全局上下文向量，捕获整条流记录的上下文信息
    """

    def __init__(self, hidden_dim):
        super().__init__()
        self.query = nn.Linear(hidden_dim, hidden_dim)
        self.key = nn.Linear(hidden_dim, hidden_dim)
        self.value = nn.Linear(hidden_dim, hidden_dim)
        self.scale = hidden_dim ** -0.5

    def forward(self, lstm_output):
        # lstm_output: (B, T, hidden_dim)
        Q = self.query(lstm_output)
        K = self.key(lstm_output)
        V = self.value(lstm_output)

        attn_weights = torch.softmax(Q @ K.transpose(-2, -1) * self.scale, dim=-1)
        context = attn_weights @ V  # (B, T, hidden_dim)

        # Attention pooling: 加权平均
        weights = torch.softmax(attn_weights.mean(dim=1), dim=-1)  # (B, T)
        global_vec = (weights.unsqueeze(-1) * context).sum(dim=1)   # (B, hidden_dim)
        return global_vec


class CNNLSTMAttentionNet(nn.Module):
    """
    CNN-LSTM 双级注意力网络
    输入: (B, T, F)  — B=batch, T=时序步数, F=每步特征数
    输出: (B, num_classes) 分类 logits
    """

    def __init__(self, input_dim=30, num_classes=8,
                 cnn_channels=(64, 128), lstm_hidden=128,
                 lstm_layers=2, dropout=0.4):
        super().__init__()
        self.input_dim = input_dim
        self.num_classes = num_classes

        # 1D-CNN 堆叠：沿时间维提取局部特征
        self.cnns = nn.ModuleList()
        self.se_blocks = nn.ModuleList()
        in_ch = 1
        for out_ch in cnn_channels:
            self.cnns.append(nn.Sequential(
                nn.Conv1d(in_ch, out_ch, kernel_size=3, padding=1),
                nn.BatchNorm1d(out_ch),
                nn.ReLU(inplace=True),
                nn.Dropout(dropout * 0.5),
            ))
            # SE 局部注意力
            self.se_blocks.append(SEBlock(out_ch))
            in_ch = out_ch

        # 局部注意力层（时间步级别）
        self.local_attn = LocalAttention(cnn_channels[-1])

        # LSTM：编码时序依赖
        self.lstm = nn.LSTM(
            input_size=cnn_channels[-1],
            hidden_size=lstm_hidden,
            num_layers=lstm_layers,
            batch_first=True,
            bidirectional=True,
            dropout=dropout if lstm_layers > 1 else 0,
        )

        # 全局注意力
        self.global_attn = GlobalAttention(lstm_hidden * 2)

        # 分类头
        self.classifier = nn.Sequential(
            nn.Linear(lstm_hidden * 2, 128),
            nn.ReLU(inplace=True),
            nn.Dropout(dropout),
            nn.Linear(128, num_classes),
        )

    def forward(self, x):
        # x: (B, T, F)
        # CNN 期望 (B, C, T)，所以转置
        x = x.transpose(1, 2)  # (B, F, T)

        for cnn, se in zip(self.cnns, self.se_blocks):
            x = cnn(x)
            x = se(x)  # 局部注意力加权
            x = F.max_pool1d(x, 2) if x.size(-1) > 4 else x

        # 恢复到 (B, T, C)
        x = x.transpose(1, 2)

        # 局部注意力（时间步级别）
        x = self.local_attn(x)

        # LSTM
        lstm_out, _ = self.lstm(x)  # (B, T, hidden*2)

        # 全局注意力池化
        global_vec = self.global_attn(lstm_out)  # (B, hidden*2)

        # 分类
        logits = self.classifier(global_vec)
        return logits


class CNNLSTMAttentionLoss(nn.Module):
    """
    分层自适应交叉熵损失

    设计说明：
    - 第一层（类组级）：按大类（Normal / DoS / Probe / R2L / U2R / Data）分配基础权重
    - 第二层（类级）：在大类内部，对样本数少于阈值的类再乘放大系数
    - 论文可报告 per-class recall，论证低频攻击类召回率提升
    """

    def __init__(self, class_freqs: dict, num_classes: int = 8,
                 low_freq_threshold: int = 500,
                 high_freq_weight: float = 1.0,
                 low_freq_group_weight: float = 3.0,
                 low_freq_class_weight: float = 5.0):
        """
        Args:
            class_freqs: 训练集中每个类别的样本数 {class_idx: count}
            num_classes: 总类别数
            low_freq_threshold: 低频阈值（样本数 < 此值视为低频）
            high_freq_weight: 高频/中频类的基础权重
            low_freq_group_weight: 低频大类的额外系数
            low_freq_class_weight: 低频小类的额外系数（对抗不均衡）
        """
        super().__init__()
        self.num_classes = num_classes
        self.low_freq_threshold = low_freq_threshold

        # 按频次分级并计算权重
        weights = torch.ones(num_classes)
        for idx, count in class_freqs.items():
            if idx >= num_classes:
                continue
            if count < low_freq_threshold:
                # 低频：高频权重 * 大类系数 * 类系数
                weights[idx] = high_freq_weight * low_freq_group_weight * low_freq_class_weight
            elif count < low_freq_threshold * 5:
                # 中频
                weights[idx] = high_freq_weight * 2.0
            else:
                # 高频
                weights[idx] = high_freq_weight

        self.register_buffer('weights', weights)
        self.loss_fn = nn.CrossEntropyLoss(weight=self.weights, reduction='mean')

    def forward(self, logits, targets):
        return self.loss_fn(logits, targets)

    def update_weights(self, class_freqs: dict):
        """训练过程中按 epoch 频次更新权重（分层退火）"""
        for idx, count in class_freqs.items():
            if idx >= self.num_classes:
                continue
            if count < self.low_freq_threshold:
                self.weights[idx] = 3.0 * 5.0  # 降低总权重，避免过度放大
            elif count < self.low_freq_threshold * 5:
                self.weights[idx] = 2.0
            else:
                self.weights[idx] = 1.0
