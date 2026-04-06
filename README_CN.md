<div align="center">

# pdfsani

**确定性 PDF 提示词注入清洗工具，专为 LLM 和 RAG 管道打造。**

[![CI](https://github.com/Harry-Zhang121/pdfsani/actions/workflows/ci.yml/badge.svg)](https://github.com/Harry-Zhang121/pdfsani/actions/workflows/ci.yml)
[![Release](https://github.com/Harry-Zhang121/pdfsani/actions/workflows/release.yml/badge.svg)](https://github.com/Harry-Zhang121/pdfsani/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Rust](https://img.shields.io/badge/Rust-stable-orange.svg)](https://www.rust-lang.org)

[English](README.md) | [中文](README_CN.md)

---

通过 PDF 进行的间接提示词注入正在成为一种日益增长的攻击手段。攻击者在 PDF 中嵌入不可见的指令——白底白字、1pt 微型字体、零宽 Unicode 字符、隐藏图层、元数据载荷——当 AI 系统读取该 PDF 时，会默默执行攻击者的指令而非用户的。`pdfsani` 在字节层面物理剥离 PDF 中所有已知的攻击面，在内容传递给 AI 系统之前彻底消除此类攻击的可能性。

</div>

## 亮点

<table>
<tr>
<td width="33%" valign="top">

### 确定性

无 ML 模型，无启发式算法，无概率评分。相同输入永远产生相同输出。物理级结构截除 + 严格字符黑名单 = **100% 可预测的结果**。

</td>
<td width="33%" valign="top">

### 极速

仅 **2.5MB** 的静态优化 Rust 二进制文件，处理典型 PDF 仅需**个位数毫秒**。无运行时依赖，无解释器，无容器。

</td>
<td width="33%" valign="top">

### Agent 开箱即用

内置 **Agent 技能文件**，让 AI 编程助手自动调用 `pdfsani`。放入技能目录，你的 AI 读取的每一份 PDF 都会自动清洗——**零配置**。

</td>
</tr>
</table>

## 安装

### 下载预构建二进制文件

从 [GitHub Releases](https://github.com/Harry-Zhang121/pdfsani/releases) 下载适合你平台的最新版本：

<details>
<summary><b>Linux (x86_64)</b></summary>

```bash
curl -LO https://github.com/Harry-Zhang121/pdfsani/releases/latest/download/pdfsani-x86_64-unknown-linux-gnu.tar.gz
tar xzf pdfsani-x86_64-unknown-linux-gnu.tar.gz
sudo mv pdfsani /usr/local/bin/
```

</details>

<details>
<summary><b>macOS (Apple Silicon)</b></summary>

```bash
curl -LO https://github.com/Harry-Zhang121/pdfsani/releases/latest/download/pdfsani-aarch64-apple-darwin.tar.gz
tar xzf pdfsani-aarch64-apple-darwin.tar.gz
sudo mv pdfsani /usr/local/bin/
```

</details>

<details>
<summary><b>macOS (Intel)</b></summary>

```bash
curl -LO https://github.com/Harry-Zhang121/pdfsani/releases/latest/download/pdfsani-x86_64-apple-darwin.tar.gz
tar xzf pdfsani-x86_64-apple-darwin.tar.gz
sudo mv pdfsani /usr/local/bin/
```

</details>

<details>
<summary><b>Windows (x86_64)</b></summary>

从 [Releases 页面](https://github.com/Harry-Zhang121/pdfsani/releases) 下载 `pdfsani-x86_64-pc-windows-msvc.zip`，解压后添加到 PATH。

</details>

### cargo install

```bash
cargo install pdfsani
```

### 从源码构建

```bash
git clone https://github.com/Harry-Zhang121/pdfsani.git
cd pdfsani
cargo build --release
# 二进制文件位于 target/release/pdfsani
```

## Agent 技能

> **推荐使用方式** —— 让你的 AI 助手自动处理 PDF 清洗。

`pdfsani` 内置了一个 Agent 技能文件，能教会 AI 编程助手在读取 PDF 之前自动进行清洗。安装方法：

```bash
cp -r .agents/skills/pdfsani ~/.agents/skills/
```

安装后，当你让 AI 助手读取、总结或分析 PDF 时，它会自动调用 `pdfsani` 进行清洗——无需任何手动操作，即可防御提示词注入攻击。

该技能涵盖：何时清洗、使用哪个子命令、如何解读清除报告、datamark 纵深防御、错误处理及管道集成模式。

## 快速开始

```bash
# 提取清洗后的纯文本
pdfsani extract input.pdf -o clean.txt

# 提取为 JSON 格式，包含完整清除报告
pdfsani extract input.pdf --format json -o result.json

# 输出清洗后的 PDF（保留可视内容，移除威胁）
pdfsani clean input.pdf -o sanitized.pdf

# 添加 datamark 边界标记，增强 LLM 提示词的纵深防御
pdfsani extract input.pdf --datamark -o safe.txt

# 从 stdin 读取，输出到 stdout
cat input.pdf | pdfsani extract -

# 详细模式（处理细节输出到 stderr）
pdfsani extract input.pdf -v -o clean.txt
```

## 清除内容

`pdfsani` 在三个层面进行防御，确保没有攻击向量能够存活：

<details open>
<summary><b>结构层 —— 截除危险的 PDF 对象</b></summary>

| 清除对象 | 原因 |
|---------|------|
| 元数据 (/Info, /Metadata, XMP) | 可携带隐藏指令 |
| 表单 (/AcroForm) | 可包含可执行内容 |
| 书签和批注 | 可携带隐藏文本载荷 |
| 隐藏图层 (OCG visibility=OFF) | 对人不可见，但解析器可读 |

</details>

<details open>
<summary><b>内容流层 —— 过滤不可见文本</b></summary>

| 攻击手法 | 检测方式 | 风险 |
|---------|---------|------|
| 白色文本 | RGB > 0.90 | 白底上不可见 |
| 微型字体 | 字号 < 3pt | 人眼无法阅读 |
| 页外文本 | 超出 MediaBox | 放置在可视区域外 |
| 隐藏图层文本 | OCG BDC/EMC 标记 | 位于关闭的图层中 |

</details>

<details open>
<summary><b>字符层 —— 剥离危险 Unicode 字符</b></summary>

| 类别 | 范围 |
|------|------|
| 零宽字符 | U+200B-200F, U+2060-2064, U+FEFF, U+00AD, U+180E |
| Unicode 标签块 | U+E0000-E007F |
| RTL/双向控制字符 | U+202A-202E, U+2066-2069 |
| 私有使用区 (PUA) | U+E000-F8FF |
| C0 控制字符（保留 \n \r \t） | U+0000-001F |
| C1 控制字符 | U+0080-009F |

所有文本经过 NFKC 标准化（全角转半角、同形异义字解析）。

</details>

## JSON 输出

使用 `--format json` 获取包含清除统计的结构化输出：

```json
{
  "success": true,
  "text": "清洗后的文本内容...",
  "removed": {
    "metadata": true,
    "forms": 0,
    "annotations": 5,
    "hidden_layers": 1,
    "characters": {
      "zero_width": 3,
      "unicode_tags": 0,
      "bidi_control": 0,
      "private_use_area": 0,
      "control_chars": 1
    },
    "content_filtered": {
      "white_text": 2,
      "micro_text": 0,
      "offpage_text": 1,
      "ocg_text": 1
    }
  },
  "processing_time_ms": 42
}
```

> `content_filtered` 中的非零值是提示词注入攻击的强烈信号。

## 许可证

MIT
