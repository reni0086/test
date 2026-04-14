"""
ac_automaton.py
纯算法模块：Aho-Corasick 多模式匹配自动机
不依赖 Django，可独立导入测试

与开题报告「改进 AC 算法」的创新点对齐。
时间复杂度: O(文本长度 + 输出次数)，一次遍历匹配所有模式
"""

from collections import deque
from typing import Dict, List, Optional


class ACNode:
    """AC 自动机结点"""
    __slots__ = ('children', 'fail', 'output', 'rule_id')

    def __init__(self):
        self.children: Dict[str, ACNode] = {}   # 字符 → 子结点
        self.fail: Optional[ACNode] = None      # 失败链接
        self.output: List[int] = []              # 输出规则 ID 列表
        self.rule_id: Optional[int] = None       # 直接存储规则 ID


class AhoCorasickAutomaton:
    """
    Aho-Corasick 多模式匹配自动机

    构建时间: O(总模式字符数) — 建一次，复用全程
    匹配时间: O(文本长度 + 输出次数) — 一次遍历，所有模式并行比对
    """

    def __init__(self):
        self.root = ACNode()
        self._pattern_to_rules: Dict[str, List[int]] = {}

    def add_pattern(self, pattern: str, rule_id: int) -> None:
        """向自动机添加一个模式串"""
        node = self.root
        for ch in pattern:
            if ch not in node.children:
                node.children[ch] = ACNode()
            node = node.children[ch]
        node.rule_id = rule_id
        node.output.append(rule_id)
        if pattern not in self._pattern_to_rules:
            self._pattern_to_rules[pattern] = []
        self._pattern_to_rules[pattern].append(rule_id)

    def build(self) -> None:
        """构建失败链接（BFS）"""
        queue = deque()

        # 第一层：根结点的直接子结点失败指向根
        for child in self.root.children.values():
            child.fail = self.root
            queue.append(child)

        # BFS 构建其余失败链接
        while queue:
            cur = queue.popleft()
            for ch, child in cur.children.items():
                queue.append(child)
                # 沿父结点的失败链接向上找最近的「有对应子字符」的结点
                f = cur.fail
                while f is not self.root and ch not in f.children:
                    f = f.fail
                child.fail = f.children.get(ch, self.root)
                # 合并输出
                child.output = child.output + child.fail.output

    def search(self, text: str) -> List[int]:
        """
        在文本 text 中搜索所有模式，返回匹配到的规则 ID 列表
        时间复杂度: O(len(text))
        """
        node = self.root
        results = []
        for ch in text:
            while node is not self.root and ch not in node.children:
                node = node.fail
            node = node.children.get(ch, self.root)
            results.extend(node.output)
        return results

    @property
    def pattern_count(self) -> int:
        return len(self._pattern_to_rules)

    def __repr__(self):
        return f"AhoCorasickAutomaton(patterns={self.pattern_count})"
