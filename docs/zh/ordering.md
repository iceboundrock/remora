# 数据包顺序与数据类型

> 英文原版：[docs/ordering.md](../ordering.md)

本页说明 wireseq 数据行的消费方可以依赖哪些契约：存在哪些顺序、每种顺序由什么排序键定义、如何标识抓包文件/数据包/流，以及存储类型会对排序产生什么影响。本文描述的是工作区及其 Parquet 导出的现状，不新增 API、不更改 schema，也不会让任何导出自动排序。

这里的顺序都是**逻辑**顺序，即数据行之上的排序键。**物理**顺序则指数据行在表或文件中的实际存放位置。Wireseq 为下面每一种顺序都提供了键列，但只在唯一一处保证物理行序：`Query` 的结果，其 SQL 末尾固定带有 `ORDER BY frame_number`。

## 身份标识

| 对象 | 键 | 说明 |
| --- | --- | --- |
| 抓包文件（Capture） | 一个工作区文件，或由你分配的 `capture_id` | `pkts`、`streams` 及其导出文件都不包含抓包文件列 |
| 数据包（Packet） | `(capture_id, frame_number)` | 由约定保证唯一，而非数据库约束；`NULL` 或重复的 `frame_number` 属于无效行，且[顺序检查可能漏检](#示例四种顺序与文件校验) |
| 流（Stream） | `(capture_id, protocol, stream_id)` | `protocol` 为小写的 `'tcp'` 或 `'udp'` |

**在合并两个抓包文件的行之前，先分配 `capture_id`。** 每个抓包文件都会从 1 开始给帧编号、从 0 开始给流编号，因此没有它，第一个抓包文件的 0 号 TCP 流就会与第二个抓包文件的 0 号 TCP 流混到一起。不要使用工作区指纹（`meta.cache_keys.pcap_fingerprint`）充当这一标识：它包含文件的 mtime，所以抓包文件的副本可能得到不同的指纹，而且它只采样文件首尾（见[指纹的盲区](workspace.md#指纹的盲区)）。请使用你自己可控的名称；如果要求“字节相同即标识相同”，请使用整个文件的 SHA-256。

**流索引是 tshark 分配的，而不是五元组。** TCP 和 UDP 各自独立编号，因此索引 0 通常在两者中同时存在。流索引仅在“同一个抓包文件 + 同一个 tshark 版本 + 同一套偏好设置”的解析结果内部才可比较。显示过滤器不会重新对帧或流编号。

**并非每个数据包都恰好属于一条流。** ARP 不属于任何流，因此它的两个流列都是 `NULL`；若分组时不加 `IS NOT NULL`，就会把所有这类包归进一条虚假的流。隧道包则可能属于多条流：VXLAN 内的 TCP 同时带有 `udp.stream` 和 `tcp.stream`。对流排序应基于成员关系（每个“数据包—流”对一行），如下面的示例所示。

## 四种顺序

| 顺序 | 全排序键 | 含义 |
| --- | --- | --- |
| 捕获顺序（Capture order） | `capture_id, frame_number` | 数据包在文件中存储的先后顺序 |
| 事件时间（Event time） | `frame_time NULLS LAST, capture_id, frame_number` | 按时间戳排序，相等时以捕获顺序打破平局 |
| 流主序（Stream-major） | `capture_id, protocol, stream_id, frame_number` | 每条流连续存放，流内部按捕获顺序排列 |
| 按键交错序（Interleaved per-key） | 无全局键：在每个 `(capture_id, protocol, stream_id)` 内 `frame_number` 递增 | 各条流交错混合，但每条流自身的行保持有序 |

只有一个抓包文件时，去掉 `capture_id` 即可；此时事件时间键为 `(frame_time, frame_number)`。

- **捕获顺序不等于事件时间。** 时钟可能回拨，合并后的抓包文件或多接口抓包文件也可能出现时间戳乱序。两种顺序无所谓谁更“正确”，按你的问题选择对应的那一种。
- **仅靠 `frame_time` 不是排序键。** 相同的时间戳很常见，缺少平局打破键会导致每次运行给出不同的顺序。
- **前两个键对数据包是全序的。** 在成员关系中，同一个数据包可能出现两行，因此需要在这两个键末尾追加 `protocol, stream_id`。
- **跨抓包文件的事件时间只受限于时钟本身。** 该键给出的是确定性顺序，并不能证明哪个包在物理世界先发生。
- **帧号可能存在空洞。** 带过滤条件的物化会保留原始帧号。请始终检查“递增”，绝不要检查“前一行 + 1”，也不要把帧号空洞解读为丢包。
- **捕获顺序满足按键交错序。** 流主序同样满足它。但一旦某条流内部出现时钟回拨，事件时间就不再满足按键交错序。
- **流汇总混用了两种顺序。** `first_frame`、`last_frame` 和端点取自帧号顺序，而 `first_time` 和 `last_time` 分别是最小和最大时间戳。发生时钟回拨后，`first_time` 不一定是 `first_frame` 的时间。

## 何时可以合理使用 `assume_sorted`

`assume_sorted` 代表这样一类选项：调用方承诺输入已经排好序，消费方据此跳过排序。Wireseq 没有这类选项，也绝不会替你设置它。一旦承诺有误，通常不会报错，而是静默产出错误结果。

这一承诺必须指明具体的排序键，且仅当以下**两条同时成立**时才合理：

1. 所承诺的键正是消费方需要的键。按捕获顺序排列的行不能支持对事件时间的承诺。
2. 要么产出这些行的语句本身以按该键的 `ORDER BY` 结尾且此后没有任何操作重排行序，要么当前这份文件已在消费方读取它的顺序下经过校验。

| 输入 | `assume_sorted` |
| --- | --- |
| 迭代 `Query` 或 `Query.arrow()`，要求捕获顺序 | 合理：语句以 `ORDER BY frame_number` 结尾 |
| 同一结果，要求按键交错序 | 合理：适用于按键维护状态的消费方 |
| 同一结果，要求事件时间或流主序 | 需排序或校验 |
| 已排序文件，整文件且按文件顺序读取 | 经校验后合理 |
| `export_parquet()` 导出的文件 | 需排序或校验：导出不含 `ORDER BY` |
| 不带 `ORDER BY` 的 `SELECT ... FROM pkts` | 需排序 |
| 多个文件合在一起读取（即便每个文件本身有序） | 需排序：拼接不是归并 |
| 经过 join、重分区、shuffle 或并行读取后的行 | 需排序，或在之后重新校验 |

未排序的导出文件通常*看起来*像是有序的，因为物化按帧顺序追加写入。但这只是对单个文件的观察，不是契约保证。在 duckdb 2.0.1 上，更新某一行的列表列会把该行移动到表的末尾（见[下文实测](#复现)）。

## 影响排序或键的数据类型

| 值 | 工作区存储类型 | Parquet 中类型 | 注意事项 |
| --- | --- | --- | --- |
| `frame_number` | `BIGINT` | `int64` | |
| `frame_time` | `TIMESTAMP`，无时区 UTC | `timestamp[us]`，无时区 | 截断到微秒 |
| `pkts.tcp_stream`、`pkts.udp_stream`、`frame.len` | `UINTEGER` | `uint32` | 无符号：做减法前先扩宽 |
| `streams.stream_id` | `BIGINT` | `int64` | 与上面是同一索引，但有符号：join 需要类型一致时请先转换一侧 |
| 整数列的 `sum()` | `HUGEINT` | `double` | 写入前先 `CAST` 为 `BIGINT` |
| IPv4 地址 | `UINTEGER` | `uint32` | 数值顺序即地址顺序 |
| IPv6 地址 | `UHUGEINT` | 十进制 `string` | 文本顺序不是地址顺序：排序前先转换 |
| MAC 地址 | `BLOB` | `binary` | 按字节顺序 |

**时间戳。** 抓包文件可能带有纳秒精度。微秒以下的数字会被直接截断而不是四舍五入，因此相隔 800 ns 的两个包可能平局。截断永远不会交换两个包的顺序，所以 `(frame_time, frame_number)` 与原始时间戳顺序一致，仅在同一个微秒内部退回到捕获顺序。丢弃的纳秒位无法从工作区恢复。

**无符号长度。** 在 DuckDB 中用较小的 `frame_len` 减去较大的 `frame_len` 会报越界错误，而其他工具可能会发生回绕。请先写 `CAST(frame_len AS BIGINT)`。`frame.len` 是链路层线上总长度（包含链路头），而不是载荷长度。

**NULL。** 缺失的标量字段存为 `NULL`，缺失的多值字段存为 `[]`，绝不会存为 `NULL`。`NULL` 不等于 0：流 0 和端口 0 都是真实值。请显式写出 `NULLS LAST`，因为不同引擎的默认行为不一。仅当 tshark 未报告时间时 `frame_time` 才可能为 `NULL`，但该数据包仍具有帧号。

**重复字段。** 多值列按 tshark 输出的顺序保留出现项，因此在隧道包中第一项是外层头部。不同列的列表之间没有对齐关系：一列的第 2 个出现项不一定对应另一列的第 2 个出现项。若一个声明为标量的字段在同一包中出现两次，物化会以 `ValueError` 失败；请将其声明为多值，例如 `FieldRef("ip.src", "FT_IPv4", True)`，并显式选择需要的出现项。

**地址。** IPv4 和 IPv6 的整数空间存在重叠（`0.0.0.1` 和 `::1` 的数值都是 1），因此混合二者的排序键必须额外包含地址族列。

## 示例：四种顺序与文件校验

下面构造两个合成抓包文件，它们共享帧号和流索引。抓包文件 `a` 包含时间戳平局（帧 1 和 2）、时钟回拨（帧 4）、不属于任何流的包（帧 5）以及同时属于两条流的包（帧 7）。抓包文件 `b` 经过过滤，因此缺少帧 2。

`out_of_order` 就是本页要求的顺序检查函数。它按物理顺序读取单个 Parquet 文件，统计在给定键下没有严格排在前一行之后的行数。返回 0 表示该顺序成立，且没有任何两行共享**完整**的键。

但这并不能保证数据包唯一。同一帧号在不同时间戳下重复出现时，它们的事件时间键不同，因此会通过检查。`invalid_packets` 则单独基于 `(capture_id, frame_number)` 检查身份唯一性。请在展开为流成员关系之前对数据包级行运行它：展开过程会把同时属于两条流的包重复成两行，并丢弃不属于任何流的包。

```python
import tempfile
from pathlib import Path

import duckdb

# capture_id, frame_number, second, tcp_stream, udp_stream
PACKETS = [
    ("a", 1, 10.0, 0, None),
    ("a", 2, 10.0, 1, None),
    ("a", 3, 11.0, None, 0),
    ("a", 4, 9.5, 0, None),
    ("a", 5, 12.0, None, None),
    ("a", 6, 12.0, 1, None),
    ("a", 7, 13.0, 2, 1),
    ("b", 1, 10.5, 0, None),
    ("b", 3, 11.5, 0, None),
]

STREAM = "capture_id, protocol, stream_id"
# Appended wherever a packet can have two rows, so that every key stays total.
MEMBER = "protocol, stream_id"
ORDERS = {
    "capture": "capture_id, frame_number",
    "event time": "frame_time, capture_id, frame_number",
    "stream-major": f"{STREAM}, frame_number",
}

con = duckdb.connect()
con.execute(
    "CREATE TABLE packets (capture_id VARCHAR, frame_number BIGINT, frame_time TIMESTAMP,"
    " tcp_stream UINTEGER, udp_stream UINTEGER)"
)
con.executemany(
    "INSERT INTO packets VALUES (?, ?, make_timestamp((? * 1e6)::BIGINT), ?, ?)", PACKETS
)

# One row per packet and stream: frame 5 has none, frame 7 has two.
con.execute("""
    CREATE VIEW members AS
    SELECT capture_id, 'tcp' AS protocol, tcp_stream AS stream_id, frame_number, frame_time
    FROM packets WHERE tcp_stream IS NOT NULL
    UNION ALL
    SELECT capture_id, 'udp', udp_stream, frame_number, frame_time
    FROM packets WHERE udp_stream IS NOT NULL
""")


def out_of_order(path: Path, key: str, per: str = "") -> int:
    """Rows of one Parquet file not strictly after the previous row under key."""
    partition = f"PARTITION BY {per} " if per else ""
    row = con.execute(
        f"""
        SELECT count(*) FILTER (WHERE previous >= current OR frame_number IS NULL)
        FROM (
            SELECT frame_number, row({key}) AS current,
                   lag(row({key})) OVER ({partition}ORDER BY file_row_number) AS previous
            FROM read_parquet(?, file_row_number = true)
        )
        """,
        [str(path)],
    ).fetchone()
    assert row is not None
    return int(row[0])


def invalid_packets(path: Path) -> int:
    """Rows of one packet-level Parquet file with a NULL or already used identity."""
    row = con.execute(
        """
        SELECT count(*) - count(DISTINCT row(capture_id, frame_number))
                          FILTER (WHERE capture_id IS NOT NULL AND frame_number IS NOT NULL)
        FROM read_parquet(?)
        """,
        [str(path)],
    ).fetchone()
    assert row is not None
    return int(row[0])


for name in ("capture", "event time"):
    rows = con.execute(f"SELECT capture_id, frame_number FROM packets ORDER BY {ORDERS[name]}")
    print(f"{name:13}", *(f"{capture}{frame}" for capture, frame in rows.fetchall()))
rows = con.execute(f"SELECT {STREAM}, frame_number FROM members ORDER BY {ORDERS['stream-major']}")
print(f"{'stream-major':13}", *(f"{c}/{p}{s}:{f}" for c, p, s, f in rows.fetchall()))

# Write the same rows in several physical orders, then ask which orders each holds.
LAYOUTS = {**ORDERS, "shuffled": "md5(concat(frame_number, capture_id))"}
print()
print(f"{'rows out of order':18}", *(f"{name:>13}" for name in (*ORDERS, "per stream")))
with tempfile.TemporaryDirectory() as directory:
    for layout, sort in LAYOUTS.items():
        path = Path(directory) / f"{layout}.parquet"
        con.execute(f"COPY (SELECT * FROM members ORDER BY {sort}, {MEMBER}) TO '{path}'")
        counts = [out_of_order(path, f"{key}, {MEMBER}") for key in ORDERS.values()]
        counts.append(out_of_order(path, "frame_number", per=STREAM))
        print(f"{layout:18}", *(f"{count:13}" for count in counts))

    # Repeat frame a3 at a later time: event time still holds, packet identity does not.
    again = (
        "SELECT * REPLACE (frame_time + INTERVAL 5 SECOND AS frame_time) FROM packets"
        " WHERE capture_id = 'a' AND frame_number = 3"
    )
    sources = {"packets": "FROM packets", "a3 repeated": f"FROM packets UNION ALL {again}"}
    print()
    print(f"{'packet rows':18}", f"{'event time':>13}", f"{'identity':>13}")
    for name, source in sources.items():
        path = Path(directory) / "packets.parquet"
        con.execute(f"COPY (SELECT * FROM ({source}) ORDER BY {ORDERS['event time']}) TO '{path}'")
        counts = [out_of_order(path, ORDERS["event time"]), invalid_packets(path)]
        print(f"{name:18}", *(f"{count:13}" for count in counts))
```

```text
capture       a1 a2 a3 a4 a5 a6 a7 b1 b3
event time    a4 a1 a2 b1 a3 b3 a5 a6 a7
stream-major  a/tcp0:1 a/tcp0:4 a/tcp1:2 a/tcp1:6 a/tcp2:7 a/udp0:3 a/udp1:7 b/tcp0:1 b/tcp0:3

rows out of order        capture    event time  stream-major    per stream
capture                        0             2             1             0
event time                     3             0             3             1
stream-major                   2             3             0             0
shuffled                       5             3             4             3

packet rows           event time      identity
packets                        0             0
a3 repeated                    0             1
```

在第一张表中，每一行代表“按此方式物理排布的文件”，每一列代表“所做的有序承诺”。只有值为 0 的单元格才能支撑对应承诺。按捕获顺序排列的文件可以支持“每流有序”的承诺，但不能支持“流主序”；按事件时间排列的文件则会打破“每流有序”，因为帧 4 的时钟发生了回拨。

第二张表统计按事件时间排序的数据包级文件中的无效行数。重复出现帧 `a3` 不会破坏事件时间顺序，只有身份校验能发现它。

乱序计数只是对“单文件且按文件顺序读取”的校验。它不能说明把文件拆分给多个 worker 的读取器会怎样，也不能保证下一次导出的顺序。

## 示例：对导出文件排序

如果消费方需要一个已排序的文件，请把导出结果再排序写入第二个文件。这样可以保留导出时做的类型改写；若直接手工从 `pkts` 执行 `COPY`，就必须把这些类型改写自己重做一遍。该示例需要 TShark 和 `capture.pcap`。

```python
import duckdb

from wireseq.fields import FieldRef
from wireseq.proto import TCP
from wireseq.workspace import Workspace

FRAME_LEN: FieldRef[int] = FieldRef("frame.len", "FT_UINT32", False)

with Workspace("ordering.duckdb", mode="rw") as ws:
    ws.materialize("capture.pcap", [FRAME_LEN, TCP.stream])
    ws.export_parquet("pkts", "pkts.parquet")

with duckdb.connect() as con:
    con.execute("""
        COPY (
            SELECT 'site-a' AS capture_id, * FROM 'pkts.parquet'
            ORDER BY frame_time NULLS LAST, frame_number
        ) TO 'by_time.parquet' (FORMAT PARQUET)
    """)
    for row in con.execute("SELECT capture_id, frame_number FROM 'by_time.parquet'").fetchall():
        print(*row)
```

## 复现

在仓库检出目录中运行。所有输入均为合成数据：`tests/fixtures/ordering.pcap` 由 `tests/fixtures/make_fixtures.py` 使用固定字节和私有地址生成，单元测试则使用手工构造的数据行。

```bash
uv sync
uv run pytest tests/test_ordering_docs.py -m "not integration" -v
uv run pytest tests/test_ordering_docs.py tests/integration/test_ordering_integration.py -m integration -v
```

第一条 `pytest` 命令不需要 tshark。第二条需要 TShark 4.6.0 或更高版本（可用 `TSHARK=/path/to/tshark` 指定路径）。

更新列表列导致行位置移动的复现命令：

```bash
uv run python -c "
import duckdb
con = duckdb.connect()
con.execute('CREATE TABLE t AS SELECT range + 1 AS frame_number, [0] AS ports FROM range(6)')
con.execute('UPDATE t SET ports = [7] WHERE frame_number = 2')
print(con.execute('SELECT frame_number FROM t').fetchall())"
```

2026-12-24 在 Linux 上使用 CPython 3.13.18 实测结果。tshark 相关各行使用 TShark 4.6.10 测得，末尾两行 DuckDB 结果使用 duckdb 2.0.1 测得：

| 观察项 | 结果 |
| --- | --- |
| tshark 输出的 `ordering.pcap` 帧号 | 按顺序为 1 到 7，尽管帧 4 比帧 3 早 1.5 s |
| 加上 `-Y "tcp.stream == 1"` 后的同一文件 | 2 和 6，仍位于流 1 |
| 帧 1 与帧 2（相隔 800 ns） | `frame_time` 相等 |
| VXLAN 内的 TCP（帧 7） | `tcp.stream` 为 2、`udp.stream` 为 1，`ip.src` 出现两次且外层在前 |
| 上述列表列更新 | `1, 3, 4, 5, 6, 2`；若换为 `INTEGER` 列则仍保持 `1` 到 `6` |
| `54::UINTEGER - 60::UINTEGER` | `Out of Range Error` |

## 局限性

- **不强制唯一性。** `pkts` 没有主键，排序和顺序检查也都无法发现所有重复帧号。请像 `invalid_packets` 那样直接校验 `(capture_id, frame_number)`。
- **仅测试了 DuckDB 的读取器。** 其他引擎是否按文件顺序返回单文件的行，由该引擎自身的契约决定，不在本文保证范围内。
- **Parquet 文件不记录排序键。** Wireseq 不会写入任何排序元数据，因此消费方必须被告知排序键，或自行校验。
- **校验并非零成本。** 它会读取整个文件的键列并按行位置排序。直接重新排序往往更简单。
- **时钟质量不在讨论范围内。** 本文不负责修正时钟回拨，也不对齐两个抓包文件的时钟。

## 规则检查位置

| 规则 | 检查位置 |
| --- | --- |
| 上述示例及其打印输出 | `tests/test_ordering_docs.py` |
| 平局、时钟回拨、帧号空洞、跨文件流索引复用、打乱导出、类型 | `tests/test_ordering_docs.py` |
| 经过真实 tshark 的相同场景 | `tests/integration/test_ordering_integration.py` |
| `Query` 以 `ORDER BY frame_number` 结尾 | `tests/test_workspace_query.py` |
| 列类型与 NULL 编码 | `tests/test_workspace_types.py` |
| Parquet 类型改写 | `tests/test_workspace_export.py` |
