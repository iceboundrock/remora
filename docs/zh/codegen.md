# 代码生成：重新生成协议模块

> 英文原版：[docs/codegen.md](../codegen.md)

`src/wireseq/proto/` 下除 `_meta.py` 和 `__init__.py` 以外的所有文件，以及 `packages/wireseq-*` 扩展发行版中的所有 `wireseq/proto/` 模块，都是**生成产物**。每对生成的 `.py`/`.pyi` 文件开头都包含一个五行指纹头：

```text
# wireseq-fingerprint: v1
# tshark: 4.6.10
# dump-sha256: <sha256 of the canonicalized `tshark -G fields` dump>
# env: plugins=sha256:<12 hex of the `tshark -G plugins` name/version/type columns>
# generator: wireseq <version>
```

（`_extras.py`——供 `wireseq.proto.__init__` 消费的“模块 → 扩展包”映射表——同样是生成产物。）CI 的 `codegen-drift` 任务会在每个 pull request 和每次向 `main` 的推送时重新运行生成器，并将结果与已提交的字节逐一比对，因此手工编辑生成文件必然会导致 CI 失败。

整个工具链的唯一事实来源是仓库根目录下的 **`codegen.toml`**：

- `[tshark] version` — 固定的 tshark 版本（跟随 `ppa:wireshark-dev/stable` 为 noble——即 CI 固定的 `ubuntu-24.04` 镜像——发布的版本）。该固定版本只出现在这里；CI 和文档都以它为准。
- `[generate] protocols` — 已提交的核心协议集合；`multi` — 手工维护的多值字段缩写（abbrev）列表（`-G fields` 本身不包含多重性信息）。
- `[extras.<name>] protocols` — 由 `packages/` 下独立的 `wireseq-<name>` 发行版提供的协议（仅接受 `wireless`、`industrial`、`telecom` 三个名称）。一个协议只能归属于核心包*或*某一个扩展包，绝不能同时归属两者。

## 检查与重新生成

```sh
uv run python -m wireseq.codegen check   # diff committed artifacts vs a fresh regeneration
uv run python -m wireseq.codegen write   # regenerate in place (core + extras packages)
```

两个命令启动时都会先将解析到的 tshark 版本与 `[tshark] version` 比较，如果不一致则**直接以退出码 2 退出，且不修改任何文件**：

```text
error: installed tshark 4.6.7 does not match the pinned 4.6.6 in codegen.toml;
install the pinned version or update the pin and regenerate every artifact
```

在开发者机器上看到这个结果是正常的——本地安装的 Wireshark 几乎不会恰好等于固定版本。不要为了匹配固定版本而折腾本地安装，请直接使用下面的 Docker 方案。

通过版本检查后，`check` 会对每个产生漂移的文件打印 unified diff 并以退出码 1 退出（同时为任何缺失文件以及任何*孤立文件*——磁盘上仍存在但当前 `codegen.toml` 不再生成的带指纹文件——输出一行提示）。`write` 会覆盖所有目标文件并以退出码 0 退出；但如果 `codegen.toml` 中的某个协议缩写不在 dump 中，两个命令都会以退出码 2 显式失败，而不是静默跳过。两者都支持 `--config`、`--proto-dir`、`--packages-dir` 和 `--tshark` 参数来指定其他路径；默认值假设你在仓库根目录运行。

重新生成是**架构无关**的（issue #97）：可以直接在宿主机的原生架构上运行。这依赖于两点。其一，在同一个固定 tshark 版本下，规范化后的 `-G fields` dump 在两种架构上是完全相同的文本——在原生 arm64 上运行固定版本 tshark 能复现已提交产物的 `dump-sha256`（首次在 4.6.6 上实测），而 CI 的 amd64 `codegen-drift` 任务也独立验证了这一点。其二，`env:` 行仅对每条 `-G plugins` 记录的 `(name, version, type)` 三列计算哈希，绝不包含第四列（路径列）；路径列中嵌入了 multiarch 三元组（`/usr/lib/x86_64-linux-gnu/...` 与 `aarch64-linux-gnu`），过去正是它把复现限制在了 amd64 上。PPA 为两种架构发布相同的 tshark 修订版，因此在任一架构上都能获取该固定版本。

`.github/workflows/codegen-arch-verify.yml` 直接对此进行实测：矩阵任务 `probe` 分别在 GitHub 托管的 `ubuntu-24.04`（x86_64）和 `ubuntu-24.04-arm`（aarch64）上原生运行，然后由 `compare` 任务对两份结果执行 diff，以任务状态直接给出结论。只有两个矩阵分支会运行 `.github/scripts/codegen_arch_probe.py`——各自在其原生架构上执行，并将报告作为 artifact 上传；`compare` 本身不运行 tshark 也不运行探针，它只下载两份报告，除非二者的 `tshark`、`dump-sha256` 和 `env` 行完全一致，否则失败（`machine:` 预期不同）。探针会从 `codegen.toml` 读取固定版本，如果安装的 tshark 不是该版本，则**直接以退出码 2 退出而不执行探测**——在未固定工具链下收集的证据比较的是两个本就不相同的构建。

该工作流有两个触发器。`workflow_dispatch` 允许针对任意 ref 按需运行。带路径过滤的 `pull_request` 触发器则会在 PR 修改了架构无关性所依赖的文件（`src/wireseq/codegen/fingerprint.py`、探针脚本、`codegen.toml` 或工作流文件本身）时自动运行，从而确保指纹方案或固定版本的任何变更在合并前都在两种架构上重新验证该结论。其他所有 PR 都不会触发它。它用于收集证据，并不是已提交字节的守卫；守卫职责由 `ci.yml` 中的 `codegen-drift` 承担。

这里有一个有意接受的权衡：同版本插件在不同架构上的行为差异不会再翻转 `env:`。但只要这种差异影响了协议解析，它仍会改变 `-G fields` dump，从而被 `dump-sha256` 捕获——`env:` 只是第二道防线。

请在原生架构下运行容器；不要模拟异构架构，那不仅很慢，而且也证明不了原生运行无法证明的东西：

```sh
docker run --rm -v "$PWD":/work -w /work ubuntu:24.04 bash -c '
  set -e
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --no-install-recommends software-properties-common curl ca-certificates
  add-apt-repository -y ppa:wireshark-dev/stable
  apt-get install -y tshark
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$PATH"
  export UV_PROJECT_ENVIRONMENT=/tmp/wireseq-venv
  uv run python -m wireseq.codegen write
'
```

`UV_PROJECT_ENVIRONMENT` 用于把容器的虚拟环境放在挂载的工作目录之外——如果不设置，`uv run` 会找到宿主机的 `.venv`，发现其中的解释器在容器内不存在，然后重建它，导致宿主机环境损坏。在 Linux 宿主机上，重新生成的文件会归属 root（事后执行 `sudo chown -R "$(id -u):$(id -g)" src packages`）；macOS 上的 Docker Desktop 会自动映射文件属主。

整个运行耗时一两分钟：标准 4.6.x 构建的 `tshark -G fields` dump 约有 27 万行，所有已配置的协议都会从该 dump 生成。

随后运行常规门禁检查，并将重新生成的文件与触发这次变更的修改一并提交：

```sh
uv run ruff check . && uv run ruff format --check . \
  && uv run mypy --strict src tests && uv run pytest
```

## 当 CI 漂移检查失败时

`codegen-drift` 失败意味着已提交的字节 ≠ 固定工具链重新生成的结果。可根据分支修改的内容排查：

| 你修改了 | 处理方式 |
|---|---|
| 代码生成发射器（`src/wireseq/codegen/emit.py`）、名称改写策略（`mangle.py`）或 `fingerprint.py` 交给发射器的字段顺序（自 #70 起按 abbrev 排序） | 使用上面的 Docker 方案通过 `write` 全部重新生成；在同一 PR 中提交重新生成后的目录树。这三者都是冻结契约——改动任意一个都会重写所有产物，因此预期会有较大的 diff。 |
| `codegen.toml`：新增协议、维护 `multi` 条目、在核心包与扩展包之间移动协议 | 同样通过 `write` 重新生成并提交。在目标位置之间移动协议会在旧位置遗留旧文件——执行 `git rm` 删除，否则 `check` 会将其报告为孤立文件。 |
| `codegen.toml`：移除协议 | `write` 不会删除任何文件。请手动删除过时的 `.py`/`.pyi` 文件对，然后重新运行 `check`，直到孤立文件报告为空。 |
| 有意修改 `[tshark] version` | 在新的固定版本下用 `write` 重新生成；版本升级与重新生成后的产物必须放在同一个 PR 中，绝不能拆开提交。 |
| 什么都没改——检查在 `main` 上突然失败 | PPA 发布了高于固定版本的新 tshark，导致漂移检查任务中的 tshark 与固定版本不匹配，`check` 在版本检查处以退出码 2 退出。将 `[tshark] version` 升级为 PPA 当前发布的版本，用 `write` 重新生成，并将版本升级与生成产物作为同一个 PR 提交。 |

如果重新生成的文件仅在 `env:` 行存在差异，说明你的 tshark 插件集合与固定版本不同——插件本身不同，或者插件*版本*不同，因为自 #97 起 `env:` 只哈希这两项。原因不会是 CPU 架构：`env:` 已经不再读取插件路径。

## 实操示例：使用 `psdsl gen` 生成非核心协议

已提交的协议集合覆盖日常常用协议；其余协议——包括只有*你的* tshark 才有的插件和 Lua 解析器——可以使用 `psdsl gen` 在本地生成。它运行同一套 dump → parse → emit → fingerprint 流水线，但直接使用当前已安装的 tshark，**不检查版本固定，也不使用 `codegen.toml`**：指纹头只是记录实际生成这些文件的环境信息。MQTT 既不在 `[generate] protocols` 中，也不在任何 `[extras.*]` 中，因此很适合作为示例：

```sh
uv run psdsl gen --protocols mqtt --out ./gen
```

tshark 按 `--tshark`、`$TSHARK`、`PATH`、Homebrew 的顺序解析。该命令会写入 `gen/mqtt.py` 和对应的存根 `gen/mqtt.pyi`，并报告执行结果：

```text
wrote gen/mqtt.py
wrote gen/mqtt.pyi
wrote 2 artifact(s) under tshark 4.6.7
```

真实的 dump 中通常会包含少量格式异常或重复的记录，因此 stderr 上出现 `warning: -G fields line <n>: ...` 是正常现象，不会影响生成的协议。错误会以单行信息显式报告并返回退出码 2——例如 `error: protocol 'nosuchproto' not found in the -G fields dump` 或 `error: tshark not found at ...`。

**维护多重性。** `-G fields` 不包含多重性信息，因此多值字段集合需要手工提供。一个 TCP 段可以承载多条 MQTT 控制消息，tshark 会逐一解析它们，因此 `mqtt.topic` 和 `mqtt.msg` 在同一个数据包中确实可能出现多次。可以这样声明它们：

```sh
uv run psdsl gen --protocols mqtt --multi mqtt.topic mqtt.msg --out ./gen
```

列在 `--multi` 中的字段会成为 `MultiField` 属性；其余字段保持为标量，仅解析首次出现项。差异在存根中一目了然——注意代码块语言标记：`.pyi` 示例必须标记为 ```` ```pyi ````，因为 ruff 会把 Markdown 中的 ```` ```python ```` 代码块当作 `.py` 源码进行格式化，从而拒绝存根语法。

```pyi
class MQTT(ProtocolBase):
    topic: MultiField[str]  # tuple[str, ...] on instance access
    msg: MultiField[bytes]
    msgid: Field[int]  # int | None on instance access
```

属性名来自冻结的名称改写策略，而不是直接使用 abbrev 原文：协议前缀会被剥离，每个非字母数字字符会替换为 `_`，因此 `mqtt.topic` → `topic`、`mqtt.property.content_type` → `property_content_type`、`mqtt.clientid_len` → `clientid_len`。若名称以数字开头则添加 `f_` 前缀，若以 `_` 开头则添加 `f` 前缀，若是 Python 关键字则在末尾添加 `_`。请始终查看生成的 `.pyi` 以确认所需属性名，不要凭猜测——该映射不可逆，且 `--multi` 接收的是 **tshark abbrev**（`mqtt.topic`），而不是属性名。

**导入生成结果。** `gen/` 的父目录必须在导入路径上（当 `gen/` 位于项目根目录且从该目录运行 Python 时会自动满足），且运行环境中必须已安装 `wireseq`。无需 `__init__.py`：

```python
from gen.mqtt import MQTT

from wireseq import Capture

for pkt in Capture("broker.pcap").filter(MQTT.topic == "sensors/temp"):
    print(pkt[MQTT].topic)  # tuple[str, ...] — mqtt.topic was declared multi
```

`MQTT.topic == "sensors/temp"` 会编译为显示过滤器 `mqtt.topic == "sensors/temp"`，并像内置协议一样下推给 tshark；多值字段的任意出现项匹配语义保持不变。

本地生成的模块归你自己管理——它们不会提交到本仓库，`uv run python -m wireseq.codegen check` 也会忽略它们（该命令只检查 `codegen.toml` 指定的目标路径）。如果某个协议值得随仓库发布，请将其加入 `[generate] protocols`（或某个 `[extras.*]` 集合），在固定版本下重新生成并提交产物。

关于本节面向用户的版本——输出目录布局、仓库外输出时的 `mypy_path` 配置——请参阅 [README 的本地生成章节](../../README.md#local-generation-psdsl-gen)。
