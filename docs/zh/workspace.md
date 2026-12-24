# DuckDB 工作区

> 英文原版：[docs/workspace.md](../workspace.md)

`Capture` 每次迭代都会重新解析 pcap。**工作区（workspace）**则只解析一次，将字段存入 DuckDB 列中，随后所有查询都直接从这些列回答——使用的是同一套 `Expr` 树，只是编译成 SQL 谓词而不是显示过滤器。这种权衡换来了低几个数量级的扫描成本，以及显示过滤器完全无法表达的聚合查询；代价是你需要维护一个文件，确保它对自己来源于哪个抓包文件、哪个过滤器和哪个 tshark 保持诚实。

物化需要 TShark 4.6.0 或更高版本。显式传入 `tshark_version` 可跳过探测，但仍受同一最低版本限制；如果字符串不是合法版本号，则抛出 `ValueError`。在不执行物化的前提下读取已缓存的行不需要安装 TShark。

本文档讨论的正是这种“诚实性”：文件里存了什么、没存什么，什么会使其失效，它如何加锁，表如何离开它，以及缓存路径的语义在哪些地方与 pcap 路径完全一致、又在哪些地方显式报错拒绝。行集合绝不会静默分叉：缓存路径与 pcap 路径唯一可能回答不同的地方是正则表达式，而在那里它会直接抛错而不是给出错误答案。出于同一原因，两种语法结构会被直接拒绝——RE2 无法运行的 `matches` 模式，以及 `BLOB` 列上的 `contains`。

通过 `workspace` 扩展安装：`pip install 'remora[workspace]'`（会安装 duckdb 2.0 或更高版本）；与 remora 其他部分一样，需要 Python 3.13 或更高版本。`remora.workspace` 是导入纯净的：导入它绝不会导入 duckdb，只有真正打开连接时才会加载。

## 快速开始

物化一个抓包文件、查询列并导出表：

```python
from remora import IP, TCP
from remora.workspace import Workspace

with Workspace("capture.duckdb", mode="rw") as ws:
    result = ws.materialize("capture.pcap", [IP.src, IP.dst, TCP.port])
    print(result.outcome, result.row_count, "rows")

    for row in ws.query().filter(TCP.port == 443).select(IP.src, TCP.port):
        print(row.frame_number, row.get(IP.src), row.get_all(TCP.port))

    ws.export_parquet("pkts", "pkts.parquet")
```

```text
materialized 3 rows
1 10.0.0.1 (51234, 443)
```

这段代码会在每次 pull request 和每次向 `main` 的推送时由 CI 对照测试 pcap 执行（`tests/test_workspace_docs.py`），因此不会腐烂。

从中读出四件事：

- `Workspace(path, mode="rw")` 是上下文管理器。`"ro"` 是默认值；`"rw"` 才会创建文件并写入数据。
- `materialize()` 接收字段*引用*——就是构建过滤器的那个 `IP.src`——并把每一个转换成列。未列出的字段不会生成列。
- `ws.query()` 是 `Capture` 在缓存侧的对应物：不可变、可链式调用、惰性求值，仅在迭代时真正执行。返回值通过 `row.get(IP.src)` / `row.get_all(TCP.port)` 读取，而非 `pkt[IP].src`——见[行不是数据包](#行不是数据包)。
- `export_parquet()` 是表离开工作区的方式。它是派生物，绝不是原始数据。

## 是缓存，不是归档

**工作区文件不包含你的抓包文件。** 它只包含你要求物化的列，别无其他：

| 文件内包含 | 文件内不包含 |
| --- | --- |
| 每个选中数据包一行 `pkts`，以 `frame_number` 为键 | 任何形式的数据包载荷 |
| 每个在 `materialize()` 中指明的字段对应一列 | 所有未指明的字段——即便 tshark 已经解析了它们 |
| `frame_number` / `frame_time` 行键骨架 | 原始帧字节，因此无法重新解析 |
| 一旦运行 `build_streams()`，包含 `streams` 汇总 | 未来更高版本 tshark 才可能新增解析的内容 |
| `annotations`——你的分析结论，属于可变部分 | pcap 本身，或保证仍然有效的路径 |
| `meta` 目录：schema 版本、字段注册表、缓存键 | — |

因此规则非常直白：**请保留原始 pcap。** 如果要问一个从未物化过的字段，就必须回到抓包文件——要么发起一次 `Capture` 查询，要么重新物化以新增该列（见[重复物化](#重复物化命中回填拒绝)，它会回填而非重建）。一旦原始抓包文件丢失，工作区就永久只能回答其现有列能覆盖的问题。

同样的规则向下一层也适用于 Parquet：导出文件只包含一张表的列，别无其他——没有载荷、没有未投影字段、没有 `meta` 目录——因此它是“抓包文件缓存”的派生物。pcap 始终是唯一事实来源。

另外两个值得说明的推论：

- **一个工作区只存一个抓包文件。** `pkts` 没有抓包文件列；*文件本身*就是抓包文件身份，由 `meta.cache_keys` 记录它对应哪个抓包文件。第二个抓包文件应放入第二个工作区文件，通过 [`attach()`](#跨抓包关联attach) 关联而非合并。
- **`pkts` 没有 `PRIMARY KEY`。** `frame_number` 的唯一与递增由约定保证而非数据库约束——DuckDB 会用 ART 索引来支撑主键，那会直接拖慢物化所依赖的批量追加路径。

## 缓存键与失效条件

一个工作区恰好记录**一个**缓存键，用于描述 `pkts` 当前所代表的物化结果。复用决策基于该键进行，键覆盖了所有能改变 tshark 输出的因素：

| 组成部分 | 内容 | 说明 |
| --- | --- | --- |
| 抓包文件指纹 | `st_size`、`st_mtime_ns`，以及**首尾各 64 KiB** 的 sha256 | 渲染为 `fp1:size=…:mtime=…:probe=…`。并非全文件摘要——见下文盲区 |
| 投影字段集合 | 请求的 tshark abbrev，**排序并去重** | 因此投影顺序不会改变键，且子集测试是规范化的 |
| 显示过滤器 | 编译后的 `-Y` 字符串，或 `None` | `None` 与 `""` 的摘要**不同** |
| tshark 版本 | 实际运行二进制的版本字符串 | 除非传入 `tshark_version=`，否则通过 `tshark --version` 探测 |
| **完整有效 argv** | 每一个参数，**按原文且顺序敏感** | 人们最容易忽略的部分；见下文 |

各组成部分在计算哈希前会先加长度前缀，因此 `-rcap.pcap` 绝不会与 `-r cap.pcap` 得到相同摘要；摘要本身带有 `ck1:` 方案前缀，以便未来方案变更时能显式使旧键失效。抓包文件*路径*会存下来供诊断使用，但**不参与哈希**——argv 已经包含传给 tshark 的路径，而指纹通过字节标识文件本身，因此移动或重命名同一个抓包文件仍视为同一个文件。

### argv 陷阱

**`-X lua_script:`、`-d` 和 `-o` 会改变相同字节的解析方式。** 一个 Lua 解析器、一条 `-d tcp.port==8080,http` decode-as 规则，或一个 `-o` 偏好覆盖，都会让 tshark 对完全相同的文件产出不同的字段——如果缓存忽略它们，就会在*另一种*解释下返回看似完全合法的数据行。这正是导致缓存静默出错的典型遗漏，因此 argv 是整体哈希的，而不是只挑一个“感兴趣选项”的白名单。

复用比对时仅放宽其中恰好三个参数，而且仅仅因为另有组件已经负责它们：

| 参数 | 比对方式 | 归属组件 |
| --- | --- | --- |
| `-e <abbrev>` | 不比对 | 投影字段集合 |
| `-r <path>` | 不比对 | 抓包文件指纹 |
| `-Y <filter>` | 不比对 | 显示过滤器 |
| 其余所有内容，包括 `argv[0]` | **逐字比对** | 无——必须完全一致 |

### 读取器变更可能使所有旧键失效

`-E separator=` 和 `-E aggregator=` 是有效 argv 的一部分，而 issue #74 为了防止携带控制字节的值破坏列分帧，把列分隔符从 `0x1f` 改成了 `0x0b`。由于整个 argv 都参与哈希，这会改变所有投影的缓存键：由旧版 remora 物化的工作区在复用时会抛出 `MaterializationMismatchError` 并指明 argv 不一致，需要重新物化到一个新的工作区文件。

这是有意做出的选择，而不是把分隔符参数从键里豁免出去。转义与分帧决定了如何把 tshark 的字节变成落入列中的值，因此分帧不同的两个 remora 未必存下了相同的内容——豁免它们与忽略 `-d` 犯的是同一类错误。显式拒绝的代价是一次重新物化；静默命中的代价则是失去对缓存的信任。

### 解析器变更可能改变已存储值的含义

缓存键描述的是 tshark 打印了什么，而不是 remora 如何解释它。issue #117 修正了从 tshark 的 epoch 秒数文本解析 1970 年前带小数时间戳的方式：tshark 把纪元前半秒打印为 `-1.500000000`，含义是 -1 s 加 0.5 s，而旧版 remora 把它读成了 -1.5 s（早了一秒）。每个工作区都会把 `frame.time_epoch` 存为 `frame_time`，且 argv 与 tshark 版本都没有变化，因此修复前写入的工作区在面对新请求时仍会命中或被回填，同时却保留着提前一秒的错误时间。

因此这次修复将工作区 schema 版本从 2 提升到了 3，任何版本 2 的文件无论是以 `rw`、`ro` 打开还是被挂载，都会以 `SchemaVersionError` 拒绝。这会拒绝所有版本 2 文件，包括那些不包含 1970 年前帧的抓包文件，因为已存储的行无法替自己作证：请把抓包文件重新物化到一个新的工作区文件中。

issue #69 属于同类情形，只是变更的是列类型而非解析逻辑。它将 `FT_GUID` 字段类型改为 `uuid.UUID`（存为 `UUID` 列），将 `FT_EUI64` 字段类型改为 8 字节的 `bytes`（存为 `BLOB` 列）；而版本 3 把二者都存成 `VARCHAR` 文本。版本 3 文件的字段注册表和它的列彼此自洽，除了版本号之外没有任何线索能区分它们，继续复用就会在协议存根如今承诺 `UUID` 或 `bytes` 的地方返回文本。因此 schema 版本升到了 4，版本 3 文件同样会被拒绝。

### DuckDB 版本与文件格式

工作区需要 DuckDB 2.0 或更高版本。**在 DuckDB 2.x 上创建的工作区无法被 DuckDB 1.x 打开**：duckdb 1.5.6 会以关于文件版本号的 `IOException` 拒绝由 2.0.1 写入的文件。

在 1.x 上创建的工作区无需重建。Remora 自身的布局在两者上完全相同，因此 schema 版本没有变化。以下是用 duckdb 1.5.6 创建工作区、再用 2.0.1 打开的实测结果：

| 在 duckdb 2.0.1 上执行 | 结果 | 之后能否用 1.5.6 打开 |
| --- | --- | --- |
| 查询、命中复用、标注、回填、`build_streams()` | 原地正常工作 | 能 |
| `compact()` | 正常工作，并以 2.x 格式写出新文件 | **不能** |

因此，与仍在使用 DuckDB 1.x 的程序共享的文件，只有在被压缩整理之前才能继续在那里读取。

### 指纹的盲区

指纹之所以采用 `size + mtime_ns + 首尾各 64 KiB`，是因为物化数 GB 的抓包文件不应该在开始时就先把整个文件读两遍。其代价是一个真实存在的盲区，此处如实说明而非掩盖：**对大文件中部进行的原地修改，若既不改变文件长度也不改变 mtime，就会算出完全相同的指纹。** `tests/test_workspace_cachekey.py::TestFingerprint::test_middle_change_does_not_flip` 固定了这一行为，使其作为已知权衡留存，而不是演变成事故。

回填会以更尖锐的方式继承这一盲区：回填按帧号把重新扫描的结果对齐到已有行上，这只建立了*行对齐*，并不能证明它没有重新扫描的那些列仍然来自同一批字节。如果上述原地修改还保持了帧编号不变，回填就可能在一个看起来合法的缓存键下，把从修改后抓包文件读出的新字段值拼到从原始文件读出的旧列旁边。`tests/test_workspace_cache.py::TestInheritedFingerprintBlindSpot` 端到端固定了这一后果，旁边还有对照测试证明*可见*修改仍会被拒绝。如果你无法排除原地修改，请物化到一个新的工作区文件中。

### 重复物化：命中、回填、拒绝

当指纹、过滤器、版本和其余 argv 全部一致时，由字段集合决定结果：

| 结果 | 条件 | 代价 |
| --- | --- | --- |
| `"hit"` | 请求字段 ⊆ 已物化字段 | 完全不启动解析用 tshark——只是 SQL 中的一次 `list_has_all` 检查。除非传入 `tshark_version=`，否则仍会运行 `tshark --version` 探测，因为版本是比较组件之一 |
| `"backfilled"` | 其他情况——至少有一个请求字段尚无对应列 | 仅重扫一次，只投影 `frame.number` 和*新增*字段，通过 `UPDATE` 填充新列。不会重写任何已有列，且不再请求的字段仍保留其列 |
| `MaterializationMismatchError` | 其他任何组件不同 | 不写入任何内容；错误信息逐个列出发生变化的组件 |

```python
from remora import IP, TCP
from remora.proto import UDP
from remora.workspace import MaterializationMismatchError, Workspace

with Workspace("capture.duckdb", mode="rw") as ws:
    first = ws.materialize("capture.pcap", [IP.src, TCP.port])
    assert first.outcome == "materialized"

    # Subset of what is stored: no tshark dissection at all.
    again = ws.materialize("capture.pcap", [IP.src])
    assert again.outcome == "hit"

    # A new field: one rescan that fills just the new column.
    wider = ws.materialize("capture.pcap", [IP.src, TCP.port, UDP.srcport])
    assert wider.outcome == "backfilled"
    print([record.abbrev for record in wider.added_fields])

    try:
        ws.materialize("other.pcap", [IP.src])
    except MaterializationMismatchError as exc:
        print("refused:", exc)
```

回填的实现保证了其结果与一次性请求全部字段不可区分——记录下来的键会基于并集字段集合以及等效一次性运行*原本会使用*的 argv 重新计算，且旧键行会被删除而不是累积。选择拒绝而非原地重新物化是有意为之：重新物化会丢弃你可能已经添加过标注的数据行。

`frame.number` 和 `frame.time` 自始至终都是特例：它们构成 `pkts` 的行键，因此请求它们不会新增列，但它们仍然计入缓存键的字段集合——只新增这两个字段的请求会在不做任何重扫的情况下扩大缓存键，并报告为命中。

## 模式与加锁

DuckDB **每个文件同一时间只允许一个写入者**，且读写连接在打开期间会一直持有排他锁。这一个事实塑造了整套 API。

| | `mode="ro"`（默认） | `mode="rw"` |
| --- | --- | --- |
| 连接生命周期 | 一条连接，与工作区生命周期相同 | 操作之间**不持有连接** |
| 持有的锁 | 持续持有共享读锁 | 每次 `write()` **以及每次 `read()`** 语句块期间持有排他锁 |
| 持续时长 | 程序生命周期 | 单次操作期间——而 `materialize()` 会持续到 tshark 结束 |
| 其他进程 | 读进程不受影响；写进程被阻塞 | 操作间隙自由可用 |
| 文件不存在时 | 报错并提示 `mode="rw"` | 创建文件并初始化 schema |
| 写 API | 抛出 `WorkspaceModeError` | 正常可用 |

**为什么默认是 `ro`。** 一条长期打开的读写连接会在整个程序运行期间阻塞所有其他进程的*读取*——工作区是共享的分析产物，常见场景是查询它而非写入它。`ro` 模式改用共享锁，因此任意数量的读取方可以共存。

**`rw` 实际做了什么。** 它在操作之间不保留任何连接。每次 `write()` 都会围绕恰好一个事务打开一条短生命周期的读写连接：正常退出时提交，异常时回滚，无论哪种情况都会关闭。每个写方法（`materialize`、`build_streams`、`add_annotation` 等）都是恰好这样一个事务，回滚与及时释放锁都来源于此。请在你自己的代码里遵循同样纪律——**保持写入简短**——因为锁持有在整个 `with` 语句块期间，而不只是单条语句。

```python
from remora import IP
from remora.workspace import Workspace

# Read-mostly: the default, and the one that lets other processes read too.
with Workspace("capture.duckdb") as ws:
    for row in ws.query().filter(IP.src == "10.0.0.1"):
        print(row.frame_number)

# Writing: keep the transaction body short — the exclusive lock spans it.
with Workspace("capture.duckdb", mode="rw") as ws:
    ws.add_annotation("packet", 1, "verdict", "retransmission storm")

    with ws.write() as con:  # raw SQL, still exactly one transaction
        con.execute("DELETE FROM main.annotations WHERE key = 'scratch'")

    ws.compact()  # reclaims what those deletes left behind; needs sole access
```

两个容易让人意外的推论：

- **`rw` 模式下的*读取*同样持有排他锁。** `rw` 模式的 `read()` 会打开一条*按读写配置*的连接，因为 DuckDB 不允许同一进程对同一文件同时持有两条配置不同的活动连接，而读取操作可能会嵌套在 `write()` 内部。因此在 `mode="rw"` 下执行长读取会像写入一样把其他进程锁在外面。以读为主的调用方应使用 `mode="ro"`。
- **嵌套在 `write()` 内部的读取运行在它自己的连接上**，因此看不到外层事务尚未提交的行。

**`materialize()` 的持锁时间与 tshark 运行时间相同。** 整次运行——启动进程、读取输出、追加所有批次——都在同一个事务内部，正是这一点保证了一旦失败，所有行*和*所有新增列都会一起回滚。在大型抓包文件上这是一次较长的排他锁；请提前规划，在把文件交给其他读取方之前完成物化。

**`Query` 迭代故意不采用流式读取**：整个结果集会在一个 `read()` 语句块内全部取出，随后再解码，因此迭代到一半停下来不会持有连接，在 `rw` 模式下也不会持有锁。如果分页流式读取，锁就会一直拖到*消费方*的循环结束。代价是峰值内存与结果的原始元组总量成正比；可以加强过滤条件，或改用 `arrow()`，或直接使用 `read()` 提供的连接。

### `compact()`

DuckDB 的 checkpoint 只会截断**末尾**的空闲块。因此清空整张表基本能自动缩小文件，而*分散*的删除——删除标注、反复重新运行 `build_streams()`——会留下永久保留在文件内部的空闲块。`compact()` 用于回收这些空间：它把所有 schema、表和行重写到工作区旁边的临时数据库中，再通过对原文件进行原子重命名替换进来——POSIX 上用 `os.replace`，Windows 上用具备 POSIX 语义的 `FileRenameInfoEx` 重命名（`remora.workspace.swap.replace_file`）。每次压缩整理都会先在工作区旁创建专属的暂存目录 `remora-compact-<16 hex digits>`（保证名称未被其他任何东西占用），并在其内部写入一个指明工作区的 `remora-compact` 标记文件。该名称不依赖工作区文件名，因此文件名接近文件系统 255 字节上限的工作区也能压缩整理；且决定暂存目录归属哪一个工作区的是标记文件而非目录名。在 POSIX 上，临时库写在该目录内部，名为 `compact.duckdb`，仅目录属主可进入。在 Windows 上，该目录仅用于占位保留名称：临时库是位于它旁边的 `remora-compact-<16 hex digits>.tmp` 文件，如果该路径或其 `.wal` 路径上已存在任何内容，压缩整理会直接拒绝，而不是使用或删除它。单纯探测到“名称空闲”并不能证明什么，因为另一个程序可能在下一刻就在那里创建文件，因此压缩整理会以独占方式（`O_CREAT | O_EXCL`，若已存在则失败而不是打开它）亲自把临时库创建为一个空的 DuckDB 数据库，并在仍持有文件句柄时，在暂存目录的 `temp-claim` 文件中记录该临时库的文件身份。如果在挂载（attach）之后或交换之前，该临时库不再是那个文件，压缩整理会拒绝继续。由于在 detach 和交换之间没有任何句柄占用该临时库，另一个程序可能在任何按名检查之后立刻在该路径上替换它；因此交换过程会通过执行重命名所用的句柄本身（打开期间不共享删除权限）校验正在重命名的文件身份，删除临时库的每一次操作同样如此。随后临时库从该处被原子替换进来，并在替换后删除暂存目录。由于名称为本次压缩整理独享，删除它不会波及已经在新文件上启动的另一次压缩整理的暂存目录。

`compact()` 只删除它能证明归自己所有的东西：无论成功还是失败，都会删除自己的临时库和暂存目录；此外，一旦拿到锁（从而确保该工作区没有正在运行的压缩整理），它还会清理此前被强杀的同工作区压缩整理遗留的暂存目录——前提是它是精确匹配 `remora-compact-<16 hex digits>` 名称的真实目录、在 POSIX 上归当前用户所有、包含指向本工作区的标记文件，且内部只有压缩整理自己写入的文件。在 Windows 上，临时库位于该目录之外，因此仅凭名称无法证明归属：压缩整理（无论是本次失败还是清理残留）仅当通过执行删除的句柄核实其文件身份与 claim 记录一致且为常规文件时，才会删除它。如果压缩整理在创建临时库之后、写入 claim 之前被杀掉，该临时库会留待手动删除；而如果在交换将临时库移走之后、或在运行期间被替换导致该路径出现了其他文件，则不会碰它。Windows 临时库的 `.wal` 是位于派生名称下的独立文件，由 DuckDB 自行创建和删除，不受 claim 覆盖，因此压缩整理绝不会删除它：该名称上的文件可能是 detach 删除原临时库后由其他程序创建的。复制中途被硬杀遗留的残留 `.wal` 也需手动删除。工作区旁的其他任何内容无论叫什么名字都不会被触碰：符号链接、其他程序的文件或目录、另一个工作区（哪怕它起得像暂存目录的名字），以及混入了任何多余文件的暂存目录。这也包括比 #147 更早的 remora 在压缩整理中断时遗留的 `<name>.compacting` 和 `<name>.compacting.wal`；没有任何证据能证明它们属于 compact，因此请手动删除。

| 属性 | 行为 |
| --- | --- |
| 模式 | 仅支持 `rw`；在 `ro` 下抛出 `WorkspaceModeError` |
| 并发 | 需要**独占访问**。任何其他连接——包括另一进程中的只读读取方，或本进程中打开同一文件的 `ro` 模式 `Workspace`——都会使其在锁上快速失败，且**不修改任何内容** |
| 进程内 | 如果*任何*指向该文件的 `Workspace` 上有正在进行的 `write()` 或 `rw` 模式 `read()`，会抛出 `WorkspaceError`；在压缩整理期间，其他写入者和 `rw` 模式读取者也会同样快速失败 |
| 中断 | 原文件被整体替换，因此任何时刻崩溃都不会损坏原文件，最坏情况下只是在交换前崩溃时留下带标记的残留暂存目录（含临时库及其 `.wal`），下一次压缩整理拿到锁后会将其清理。在 Windows 上，若崩溃发生在独占创建临时库之后、写入 claim 之前的一瞬，或者无论有无 claim 残留的临时库 `.wal`，都无法证明归属 compact，需手动删除。失败的压缩整理会在释放锁之前删除自己的产物。如果本工作区的某个残留暂存目录无法删除（例如其属主将权限改为只读），压缩整理会抛出指明该路径的 `WorkspaceError`，工作区保持不变 |
| 符号链接 | 压缩整理的是*解析后的*目标文件，因此符号链接本身仍保留为符号链接。**硬链接**无法在原子交换后保持绑定：被替换的名字会指向新 inode，另一个名字仍指向旧 inode，二者自此分叉 |
| 权限 | 压缩后的文件保留原工作区文件的访问限制：权限位，在 Windows 上还包括 DACL 及其继承设置（#132）。`0o640` 的工作区仍保持 `0o640`，共享文件夹内设为私有的 Windows 文件仍保持私有。这些权限在临时库还是空数据库、尚未复制任何行之前就已设置好：POSIX 上在 `ATTACH` 后立即在私有暂存目录内按路径设置；Windows 上在 `ATTACH` 前通过创建并认领该临时库的描述符设置，因此只会作用于该文件本身，绝不会误触共享目录中同名替换的其他程序文件。若设置失败，`compact()` 会抛出 `WorkspaceError`，工作区保持不变。文件属主跟随新文件。在临时库及其 `.wal` 存放数据行期间，POSIX 上靠 `0o700` 暂存目录隔绝其他用户（因为创建后再改权限无法撤销之前已打开的描述符，且 `.wal` 从不继承数据库文件权限），Windows 上靠 DuckDB 打开二者时不共享读写权限（#147）。以上均不覆盖工作区自己的 `.wal`：见[文件权限](#文件权限目录才是安全边界) |
| 平台 | POSIX，以及 Windows 10 1607 / Server 2016 或更高版本上的 **Windows**（DuckDB 以 `FILE_SHARE_DELETE` 打开数据库，从而允许在 compact 持有独占连接的同时重命名覆盖它）、NTFS（ReFS 未验证）。共享冲突（Windows 错误 32，即存在不带删除共享的句柄）或不支持 POSIX 重命名语义的卷会让 `compact()` 抛出指明要求的 `WorkspaceError`，工作区保持不变（#85）。拒绝访问（Windows 错误 5）会以原始 `PermissionError` 传播：它可能意味着工作区文件及其目录缺少删除权限，而非共享冲突。Windows 上超过 260 字符的路径未经验证 |

何时运行：大量删除标注之后、反复重新物化之后，或在归档工作区之前——不要作为日常例行操作，也绝不要在还有其他连接打开时运行。

### 文件权限：目录才是安全边界

真正隔绝其他用户访问工作区数据的，是工作区**所在目录**的权限，而不是 `.duckdb` 文件自身的 mode 或 ACL。仅执行 `chmod 0600 ws.duckdb` 并不能让工作区变得私有。

DuckDB 会先将已提交的行写入伴随文件 `<name>.wal`，再在 checkpoint 时刷入数据库文件；而创建该伴随文件时使用的是进程默认权限，而不是数据库文件的权限。在 duckdb 2.0.1 上实测：umask 为 `022` 时，把 `0o600` 的 `ws.duckdb` 放在 `0o755` 目录中，每次提交的 `write()` 都会创建权限为 `0o644` 的 `ws.duckdb.wal`，已提交的行就躺在里面，直到下一次 checkpoint（默认在连接关闭时）前任何本地用户都可以读取。崩溃遗留的 `.wal` 会一直保持这个状态。在 Windows 上，`.wal` 会继承目录的 ACL；DuckDB 以不共享读取权限的方式打开它并在正常关闭时删除，因此只有崩溃遗留的 `.wal` 才可能被读取。

remora 无法从 DuckDB 外部修复这一点。在 DuckDB 创建 `.wal` 和向其中写入行之间没有任何挂钩点，事后 `chmod` 无法撤销在此期间其他用户已打开的文件描述符，而修改进程 `umask` 是进程全局操作且不是线程安全的。这是 DuckDB 的局限，跟踪于 #147；`tests/test_workspace_permissions.py` 用严格 `xfail` 固定了它，一旦未来某个 DuckDB 版本改为按数据库文件权限创建 `.wal`，该测试就会开始失败。

因此，请把敏感工作区放在只有属主可进入的目录中，例如 POSIX 上的 `0o700` 或 Windows 上带有私有 ACL 的文件夹。这能一并保护数据库文件、两个 `.wal` 伴随文件、`compact()` 的临时库以及崩溃遗留的一切产物。remora 绝不会修改该目录的权限：需由你自己设置。`compact()` 自己的临时库在 POSIX 上无需额外依赖这一点，因为它放在独立的 `0o700` 暂存目录里（见上表权限一行）。

## Parquet 导出

Parquet 是 remora 的**导出**格式，绝不是它的存储格式。活动工作区保持 DuckDB 原生格式，因为它是*可变*的（标注正是原因所在）；Parquet 则是表离开工作区以供交付、归档或下游 Spark/Athena 加载的方式。将 Parquet 导入回工作区以及分区数据集布局均不在支持范围内。

整个导出过程就是一条 DuckDB `COPY … TO … (FORMAT PARQUET)` 语句，因此任意大小的表都能直接流式写入磁盘，无需让任何一行经过 Python。它属于*读取*操作：在 `mode="ro"` 下即可运行，绝不会打开写连接。它**不需要** pyarrow——pyarrow 仅用于 `Query.arrow()`，属于独立的 `remora[arrow]` 扩展。

可导出的表有且仅有三张，集合是封闭的——表名不能作为绑定参数，因此其他任何名字都会被拒绝而不是转义：

| `table=` | 内容 |
| --- | --- |
| `"pkts"` | 每个已物化数据包一行：行键加上所有字段列 |
| `"streams"` | 每个 `(protocol, stream_id)` 会话汇总一行 |
| `"annotations"` | 你的分析标注 |

**绝不要把导出目标指向工作区文件本身。** `COPY` 会覆盖目标路径上的任何内容，因此指向数据库文件等于删除它——而指向其 `.wal` 伴随文件则是*静默*删除，因为 DuckDB 在打开时会重放预写日志，被覆盖成 Parquet 的日志连同其中尚未刷盘的所有已提交行都会被直接丢弃。因此，在写入任何内容之前，会按文件**身份**（`st_dev`、`st_ino`，从而能穿透符号链接和硬链接）将目标路径与数据库文件及其 `.wal` 比对，一旦匹配就抛出 `WorkspaceError`。导出本身先写入目标旁私有的 `0700` 目录，再重命名到位，因此 `COPY` 打开的文件在检查后无法被替换成链接，且失败的导出会让原有文件保持原样而不是变成截断文件。仍存在的边界：信任目标路径所在的目录，且不防御外部进程在导出中途把数据库文件移动到目标路径上的行为。

导出不含 `ORDER BY`，因此不要将导出文件视为有序。[docs/zh/ordering.md](ordering.md) 定义了消费方可要求的各种顺序，以及如何对文件排序或校验。

### 两个有意的类型分歧

大部分类型原样透传——`UINTEGER` IPv4 保持 `uint32`，窄整型保持原位宽，`TIMESTAMP` 为 `timestamp[us]`，`BLOB` 为 `binary`，`UUID` 保留 Parquet 的 `UUID` 逻辑类型，多值 `T[]` 保持 `list<T>`。只有恰好两种存储类型无法被 DuckDB 的 Parquet 写入器精确表示，此处宁可显式记录类型变化，也绝不静默损坏数据：

| 存储类型 | Ftype | 导出为 | 原因 | 读回方式 |
| --- | --- | --- | --- | --- |
| `UHUGEINT` | `FT_IPv6` | `string`（精确十进制文本） | duckdb 会把 128 位整数写成 **`double`**——用 53 位尾数装 128 位地址，导致 `7fff:…:ffff` 与 `8000::` 发生碰撞且无法恢复 | `IPv6Address(int(text))`，或 `CAST(col AS UHUGEINT)` |
| `INTERVAL` | `FT_RELATIVE_TIME` | `string`（`'00:00:00.001234'`） | Parquet 自身的 interval 逻辑类型只有毫秒精度，原生写入会把 1234µs 截断成 1000µs | `CAST(col AS INTERVAL)` |

这两项改写同样适用于列表深度，因此多值 `UHUGEINT[]` 会导出为 `list<string>`。在 DuckDB 中读回文件：

```sql
SELECT CAST(ipv6_src AS UHUGEINT) AS ipv6_src,
       CAST(rtt AS INTERVAL) AS rtt
FROM 'pkts.parquet';
```

`Query.arrow()` 上同样存在 `UHUGEINT` 经 Arrow 传输的陷阱，处理方式相同——DuckDB 通过 Arrow 导出 `UHUGEINT` 时会变为**有符号**的 `decimal128(38, 0)`，导致所有最高位为 1 的地址（整个 `fe80::/10` 和 `ff00::/8`）都变成负数。`arrow()` 会在 SELECT 列表中将这些列 `CAST` 为 `VARCHAR`；存储类型不受影响，DuckDB 原生迭代路径仍直接解码为 `IPv6Address`。`FT_GUID` 列不需要 cast，但在传输中确实会改变类型：DuckDB 通过 Arrow 将 `UUID` 导出为规范文本，因此 `arrow()` 返回 `string` 列，而迭代返回 `uuid.UUID`。

## 语义：NULL 与正则

**[docs/zh/semantics.md](semantics.md)（英文原版：[docs/semantics.md](../semantics.md)）是这两项语义的唯一权威来源**，且受自动化检查保护——只是保护方式并不均匀，值得把细节说清。其缺失字段真值表会由 `tests/test_semantics_docs.py` 直接*从英文 markdown 中解析出来*，并与共享语义表（`tests/test_semantics_table.py`）在全部三个后端上实际运行的运算符集合比对。其正则矩阵不会被解析：测试检查的是文档中是否写明了来自 `remora.compile.re2` 的真实 RE2 重复上限与真实环视前缀，以及是否引用了 `remora.compile.sql` 实际发出的可移植文本守卫条件（全部从代码读取而非复制）。因此真值表不可能漂移；而矩阵中围绕这些常量的说明文字仍有可能漂移。

本节只列出缓存路径用户必须牢记在心的要点，不重复真值表本身。

**缺失值。** 缺失字段在标量列中为 `NULL`，在多值列中为 `[]`。所有正向运算符在缺失字段上都为 False，所有取反运算符都为 True——在全部三个后端上（包括本后端）皆然。SQL 唯一需要推动才能对齐的地方是针对 `NULL` 标量的取反：在三值逻辑中 `NOT ("col" = ?)` 结果为 `NULL`，这会*丢弃* Wireshark 和 Python 谓词后端都会保留的行。因此 SQL 后端会**且仅在 `Not` 即将对其取反时**，在叶子节点（而非整棵子树）上将可为 `NULL` 的叶子包裹在 `coalesce(<leaf>, FALSE)` 中。所以 `TCP.port != 80` 在 pcap 和工作区上选出完全相同的行，包括没有 TCP 层的数据包。

**正则。** `matches` 会到达三个不同的引擎：PCRE2（显示过滤器）、作用于字节的 Python `re`（谓词）和作用于 rune 的 Google RE2（DuckDB）。Remora 宁可拒绝也不产生分歧，分两层把关：

- **模式侧**（SQL 编译时）：环视、超过 1000 的有界重复（按嵌套路径上的因子乘积计算），以及**任意非 ASCII 模式字符**，都会抛出 `UnsupportedSqlExprError`。这些限制只在这里拒绝，不在 `Expr` 构造时拒绝，以便 pcap 路径继续保留 PCRE2 与 Python `re` 行为完全一致的语法结构。
- **值侧**（查询运行时）：编译后的 `matches` 遇到任何非 ASCII、含换行符或含垂直制表符的值（这三种值形态对应引擎间真正产生分歧的四种机制：rune 与字节计数、Unicode 大小写折叠、`$` 锚定和 `\s` 定义）时，都会抛出指明列名的 DuckDB 错误。该守卫只检查值本身，因此拒绝的是一个超集：哪怕在根本观察不到差异的模式下，垂直制表符也会被拒绝。

`UnsupportedSqlExprError` 也覆盖 `BLOB` 列上的 `contains`——在字节字段上 `contains` 意味着字节*子序列*，而 DuckDB 没有针对 `BLOB` 的子序列匹配。这是关于后端本身的声明，而非关于你的工作区的错误，它会原样向上传播。

```python
from remora import IP, TCP
from remora.expr import ValueRange
from remora.proto import HTTP

# Identical row sets on both paths: no occurrence equals 80, absent field included.
not_port_80 = TCP.port != 80

# Compiles to BETWEEN over the integer address column — the subnet test, and the
# reason the workspace stores addresses as integers rather than as text.
private = IP.src.in_([ValueRange("10.0.0.0", "10.255.255.255")])

# Fine on the pcap path; UnsupportedSqlExprError on the workspace path.
lookahead = HTTP.request_uri.matches("^/api/(?!internal)")
```

其余所有情况都必须在全部三个后端上选出相同的行，并且这是实测验证而非空口断言：`tests/test_sql_duckdb.py` 在通过真实编解码器写入的 DuckDB 上运行共享语义表，`tests/integration/workspace/test_parity_matrix.py` 则在同一个抓包文件上逐个运算符对比 `Capture` 与 `Query`。

### 行不是数据包

缓存路径有意与 `pkt[IP].src` 区分开来。协议视图是定义在原始 tshark *文本*之上的，而存储行并不含文本——`FT_ETHER` 列存的是字节，`FT_ABSOLUTE_TIME` 列存的是时间戳——把值重新渲染成 tshark 打印的样子只是一次没人需要的有损往返。因此 `Row` 不是 `RawPacket`，访问方式是通过字段引用：

| 数据包路径 | 工作区路径 |
| --- | --- |
| `pkt[IP].src` → `IPv4Address \| None` | `row.get(IP.src)` → `IPv4Address \| None` |
| `pkt[TCP].port` → `tuple[int, ...]` | `row.get_all(TCP.port)` → `tuple[int, ...]` |
| — | `row.frame_number`、`row.frame_time`（带时区 UTC） |

返回形状遵循描述符契约，且在访问时会检查多重性：对多值字段调用 `get()` 会直接抛错而不是丢弃其余出现项。有三种拒绝错误值得认识：`FieldNotMaterializedError`（没有对应列；需包含该字段重新物化）、`FieldNotProjectedError`（列存在，但当前查询的 `.select()` 未包含它）以及 `FieldDeclarationMismatchError`（引用的 ftype 或多重性与已存储目录不一致，表明工作区与查询它的协议模块存在版本偏差）。三者都会指明字段名，但触发时机并不相同。`FieldNotMaterializedError` 是关于*存储*的错误。`Query` 是惰性的，因此它在查询执行时——调用 `sql()`、迭代或调用 `arrow()` 时——构建执行计划阶段抛出，且仍发生在任何生成的 SQL 到达 DuckDB 之前，因为过滤树与投影中的每个引用都会先对照 `meta.fields` 校验。`.filter()` 和 `.select()` 本身绝不会抛出它；它们只构建查询。`FieldNotProjectedError` 是关于*本次查询*的错误，它在行访问时从 `row.get()`/`row.get_all()` 解码数据库已返回的结果时抛出：只有在你索取投影遗漏的字段时，投影才算错。

`FieldDeclarationMismatchError` 在**两条**路径上都会触发，因为字段引用既是列地址，也是静态类型。在构建查询计划时，字面量编码依赖这份声明，因此过时的声明会按错误的列形态编译谓词；在行访问时，访问器的返回类型检查依赖它，因此仅按列名查找就会把 `IPv4Address` 通过 mypy 标注为 `str | None` 的访问器返回出去。同一条规则（`_declaration_mismatch`）被应用在引用被使用的这两个地方。

## 标注（Annotations）

标注是工作区中可变的那一半，也是存储选择 DuckDB 原生格式而不是一堆不可变 Parquet 的原因。标注可以指向一个数据包（按帧号），也可以指向一条流（按 `streams` 的主键 `(protocol, stream_id)` 对——`tcp` 和 `udp` 各自从 0 开始为会话编号，因此裸 id 会同时指向两行）。因此 `add_annotation` 对 `scope="stream"` *要求*传入 `protocol`，对 `scope="packet"`（帧号本身即唯一）则*拒绝*传入 `protocol`。

孤立标注策略采用**保留但标记**：标注是分析人员的结论，因此物化路径中的任何操作都不会删除它。一条标注可能指向当前工作区中并不存在的行——例如被物化过滤器排除的帧，或 `build_streams()` 尚未构建或在重建时删掉的流——而 `list_annotations()` 会在读取时通过对 `pkts`/`streams` 执行 `EXISTS` 动态派生 `AnnotationRecord.orphaned` 而非落盘存储，因此该标记始终反映当前内容，只有显式调用 `delete_orphan_annotations()` 才会真正删除它们。

注意这**并不**意味着你可以换一个不同的过滤器重新物化本工作区来扩大或缩小标注所指向的范围。`materialize()` 会将请求的 dfilter 与已存储的缓存键比对，只要有任何变化就抛出 `MaterializationMismatchError` 并提示使用新的工作区文件——原地重新物化会删掉调用方可能已经标注过的行，这与孤立标注策略其实是同一个道理的两面。放宽过滤器意味着创建新工作区，且旧标注不会自动迁过去。`remove_annotations()` 会拒绝没有任何过滤条件的调用——清空全部结论的破坏性太强，不应该成为“零参数”的默认含义。标注 id 来自单调递增的高水位线，且**绝不复用**，因此过时的 id 不会匹配到任何东西，而不会误指另一条结论。

## 流：`build_streams()`

会话聚合是显示过滤器无法表达的标志性能力：过滤器选出*数据包*，而该方法聚合每个数据包所属的*会话*。`ws.build_streams()` 会为每个 `(protocol, stream_id)` 对写入一行 `streams`，包含端点、`first_frame`/`last_frame`、`pkt_count`、`byte_count` 以及 `first_time`/`last_time`。它在同一个事务中对每种协议各执行一条分组 `INSERT … SELECT`，重复运行时会替换旧汇总而不是追加重复行。

它从 `pkts` 读取 9 个列，规则是**两个协议的全部 9 个列要么齐全，要么直接拒绝**——如果分开各自验证，一个没有 UDP 流量的抓包文件就会“成功”，把遗漏推迟到下一个抓包文件才暴露。只要有缺失，就会在任何 SQL 触碰 `pkts` 之前抛出 `MissingStreamFieldsError` 并列出确切的 abbrev。请提前物化它们：

```python
from remora.fields import FieldRef
from remora.proto import IP, TCP, UDP

# frame.len has no generated protocol module (frame is not in codegen.toml's
# protocol set), so name it directly.
FRAME_LEN: FieldRef[int] = FieldRef("frame.len", "FT_UINT32", False)

STREAM_FIELDS = [
    FRAME_LEN,
    IP.src,
    IP.dst,
    TCP.stream,
    TCP.srcport,
    TCP.dstport,
    UDP.stream,
    UDP.srcport,
    UDP.dstport,
]
```

`byte_count` 对 **`frame.len`** 求和——即数据包在线路上的总长度（含链路层头部），有意与 tshark 自身的 `-z conv,tcp` Bytes 列定义保持一致，而不是载荷字节或 `ip.len`。端点取自流内按帧号排序的第一帧，四个字段在同一次聚合中读取以确保它们描述同一个数据包：`src` 是发起方，`dst` 是响应方，匹配 tshark 会话表的 A/B 顺序，后续反向数据包绝不会翻转它们。

**地址仅限 IPv4，且 `NULL` 就是信号。** `src_addr`/`dst_addr` 来自 `ip.src`/`ip.dst`，因此恰好当流的第一帧不含 IPv4 头部时为 `NULL`。*端口*不受影响——它们是传输层字段——因此 IPv6 流的行仍携带真实的端口、流 id、计数和时间戳，只是缺少地址。这类行会被保留而不是丢弃；如需仅选出地址完整的流，文档推荐的写法是 `WHERE src_addr IS NOT NULL`。真正的 IPv6 支持需要 `UHUGEINT` 列和地址族判别列——那属于存储格式变更，已作为后续工作跟踪。

## 跨抓包关联：`attach()`

关联两个抓包文件是存储采用 DuckDB 原生格式的另一个原因。`attach()` 会把另一个工作区文件挂载到某个别名下，且**无论哪种模式都以只读方式挂载**——`ATTACH` 始终带有 `(READ_ONLY)`，由 DuckDB 强制执行，因此跨工作区写入在机制上是不可能的，而不只是“不去尝试”。在挂载时会校验别名并检查被挂载文件的 schema 版本，因此外来或过时的文件会在路径检查时就被拒绝，而不会拖到之后变成 binder 错误。

挂载记录会被保存，并在工作区每次打开新连接时重放，因此它能够跨越 `rw` 模式使用的短生命周期连接。重放发出的每一条 `ATTACH` 都会经过验证，且验证发生在文件打开*之后*——因此检查的就是实际挂载上的那个文件，期间在同路径被替换掉的伴随工作区会被拒绝而非信任。磁盘上的任何伪装（相同 inode、恢复的时间戳）以及卡在检查时机上的文件替换都无法把外来或过时文件蒙混过去，因为没有任何决策是在打开前根据文件元数据做出的。只要某次重放失败，它就会卸载此前已成功挂载的所有别名，确保失败的操作不会留下半成品挂载状态。

需要注意的一个推论：挂载绑定的是它所打开的**文件本身**，而不是路径名。在别名存活期间（`ro` 模式下全程有效，`rw` 模式下在单个语句块期间有效），替换该路径上的文件不会改变该别名提供的数据，且 `attachments` 报告的路径当前内容可能与你的查询所见不一致。要获取替换后的新文件，请先 `detach()` 再重新 `attach()`；这会重新验证新文件。

而且因为重放会在每次打开连接时执行，一旦某个挂载变得 DuckDB 无法继续履约——例如对端文件被删除，或被另一进程以读写模式打开——你接下来执行的任何操作都会失败，即便该操作完全没有提及该别名；这会被包装为指明别名、路径和补救方法（`detach()` 它）的 `WorkspaceError`，绝不会裸抛原始 duckdb 异常。

```python
from remora import IP
from remora.workspace import Workspace

with Workspace("today.duckdb") as ws:
    ws.attach("yesterday.duckdb", "peer")

    # A query against the attached workspace: its pkts, its meta.fields.
    for row in ws.query(alias="peer").filter(IP.src == "10.0.0.1"):
        print(row.frame_number)

    # A cross-capture *join* is ordinary SQL over the connection read() hands out.
    with ws.read() as con:
        rows = con.execute(
            "SELECT p.ip_src, count(*) FROM main.pkts p "
            'JOIN "peer".main.pkts q USING (ip_src) GROUP BY 1'
        ).fetchall()
    print(rows)
```

`Query` 有意保持单表设计；join 就是直接通过 `read()` 提供的连接执行普通 SQL。挂载的代价是：只要携带该挂载的连接还开着，就会在对端文件上持有一把共享读锁。在 `ro` 模式下该连接持续打开，因此在卸载前对端文件无法以读写模式打开；在 `rw` 模式下该挂载仅存在于每次 `read()`/`write()` 语句块期间，操作间隙对端文件仍可正常以读写模式打开。

## 规则检查位置

| 规则 | 强制检查位置 |
| --- | --- |
| 缺失字段真值表、正则矩阵、可移植文本守卫 | [docs/zh/semantics.md](semantics.md)（英文：[docs/semantics.md](../semantics.md)）、`tests/test_semantics_docs.py`、`tests/test_sql_duckdb.py` |
| 缓存键组成与指纹盲区 | `tests/test_workspace_cachekey.py`、`tests/test_workspace_cache.py` |
| 命中 / 回填 / 拒绝 | `tests/test_workspace_materialize.py`、`tests/test_workspace_cache.py` |
| 模式、加锁、`compact()` 协调 | `tests/test_workspace_lifecycle.py` |
| `compact()` 的原子交换原语、Windows 重命名语义 | `tests/test_workspace_swap.py` |
| `compact()` 的权限继承与 POSIX 暂存目录、Windows DACL、工作区 `.wal` 权限 | `tests/test_workspace_permissions.py` |
| 导出目标安全性与两项类型改写 | `tests/test_workspace_export.py` |
| 三种查询期拒绝错误及其各自触发时机 | `tests/test_workspace_query.py` |
| pcap 路径 / 缓存路径一致性 | `tests/integration/workspace/test_parity_matrix.py` |
| 本文档（英文原版）的代码块 | `tests/test_workspace_docs.py` |
