# Boofuzz 会话恢复（session resume）行为分析报告

- 分析对象：本仓库 boofuzz（`pyproject.toml` 版本 `0.4.2`，快照提交 `41a808e`）
- 分析日期：2026-12-03
- 分析方式：完整走读恢复/编号/阈值/结果库相关代码，并用**确定性最小复现程序**驱动真实 `Session` / `import_file` / `export_file` / `FuzzLoggerDb` 代码路径进行验证（无网络、无真实目标、无 Web 端口）。复现关键输出见第 9 节。
- 结论性质：本报告只做代码分析与行为验证，未修改任何源码。

---

## 0. 结论速览

“从会话文件恢复后，保存进度与显式编号范围、崩溃阈值状态互相覆盖，导致重复最后一个变异或执行范围外变异”这一现象在当前代码中**可以稳定复现**，根因是恢复逻辑把“已完成水位”当成了“本次过滤起点”，并且恢复时会从协议图根节点重新生成全部变异序列再按编号过滤。具体有四个相互叠加的问题：

1. **续跑起点 off-by-one，重复最后一个变异（已验证，载荷级证据）。**
   会话文件保存的 `total_mutant_index` 是**最后一个已执行用例**的编号（`export_file()` 在每个用例结束后的 `finally` 中写入，`boofuzz/sessions/session.py:1473`）。恢复时 `import_file()` 直接执行 `self._index_start = data["total_mutant_index"]`（`session.py:430`），而主循环的跳过条件是 `if self.total_mutant_index < self._index_start: continue`（`session.py:1073`）——即编号 `< S` 才跳过，编号 `== S` 的最后一个用例**会被再次执行**。实测：首跑执行编号 1–5（载荷 `A…E`），恢复后显式要求 `index_start=6, index_end=10`，实际执行 `[5,6,7,8,9,10]`，首个发出的载荷仍是 `E`——最后一个变异被原样重放一次。

2. **保存进度无条件覆盖显式 `index_start`，且 `index_end` 不持久化，形成“保存起点 + 显式终点”的混合区间。**
   `Session.__init__` 先按构造参数设置 `self._index_start = max(index_start, 1)`（`session.py:151`），随后在构造末尾调用 `self.import_file()`（`session.py:243`）；只要会话文件可读，构造参数 `index_start` 就被文件游标覆盖（`session.py:430`），没有任何 `max()`/交集/冲突校验。而 `index_end` 既不写入会话文件也不被恢复（`export_file` 字段表 `session.py:385-398` 中没有它），恢复后仍使用本次构造的显式值。实测三种冲突方向：
   - 显式 `[6,10]`、文件水位 5 → 实际 `[5..10]`（重放边界 + 多跑前缀）；
   - 显式 `[10,12]`、文件水位 5 → 实际 `[5..12]`（显式起点被忽略，执行了 5–9）；
   - 显式 `[1,5]`、文件水位 12 → 实际只执行 `#12` 后因 `12 >= 5` 立即 break（**跑到显式终点之外**的边界用例）。

3. **崩溃阈值“配置被旧文件接管、计数状态却清零”，阈值连续性断裂。**
   会话文件只持久化请求级阈值 `_crash_threshold_node`（导出键名 `crash_threshold`，`session.py:393`；恢复于 `session.py:437`），它会覆盖本次构造传入的 `crash_threshold_request`（实测构造传 `2`，文件里是 `3`，恢复后生效值为 `3`）。但真正的崩溃计数 `self.crashing_primitives`（`session.py:239`，在 `session.py:591-592` 累加）**从不序列化**；元素级阈值 `_crash_threshold_element`（`session.py:159`）也不持久化。于是恢复后：旧文件的阈值上限生效（新传阈值被静默忽略），而每个请求/元素的崩溃计数从 0 重新累计——原本应触发“耗尽本请求/本元素”的预算被重置，会继续执行原连续跑法中本应被跳过的变异。此外，阈值耗尽时会用 `get_num_mutations() - mutant_index` 把全局游标**向前跳号**（`session.py:607-627`），使保存游标落在合成的“请求末尾”；恢复过滤的 inclusive 边界又会把该末尾变异重放一次（实测 N=20、请求阈值=3、每次必崩：首跑只执行 `[1,2,3]` 但保存 `total_mutant_index=20`；恢复后仅执行 `#20`，且崩溃计数为 1、阈值不再触发）。

4. **结果库（SQLite）与会话文件（pickle）是两套无关联的分段存储，跨恢复产生编号重叠/分裂。**
   结果库路径默认是每次构造都用新 UTC `run_id` 生成的 `boofuzz-results/run-<run_id>.db`（`session.py:174-184`），会话文件中**不记录** `db_filename`/`run_id`。不传 `db_filename` 恢复时会新建一个结果库，新库中写入的是重放后的全局编号切片（实测新库 `cases.number = [5..10]`，旧库为 `[1..5]`，边界 `5` 在两个库各有一份）。若显式复用同一 DB，则 `cases` 表没有任何唯一约束（`fuzz_logger_db.py:46`），边界编号 `5` 出现两行、其 `steps` 合并为 24 条（正常用例 12 条）；`FuzzLoggerDbReader.get_test_case_data(5)` 用 `SELECT ... WHERE number=?` 取**第一行** case 却返回该编号下**全部 steps**（`fuzz_logger_db.py:63-87, 244-272`）；`SessionInfo.total_mutant_index` 直接 `SELECT COUNT(*) FROM cases`（`session_info.py:50-52`），实测行数 11 而 `MAX(number)=10`。

5. **会话文件是“zlib 压缩的 pickle protocol 2”，读取即反序列化，对不可信/旧文件没有安全与兼容边界。**
   已实测：构造恶意 pickle 可在 `Session(...)` 构造期间执行任意代码（在 scratch 中写入标记文件成功）；缺少必需键的旧/残文件触发未被捕获的 `KeyError: 'total_mutant_index'`；引用不存在模块的旧格式触发 `ModuleNotFoundError`；字段类型被篡改（游标为字符串）可通过导入、却在主循环比较时抛 `TypeError`；损坏字节流被 `except (IOError, zlib.error, pickle.UnpicklingError)`（`session.py:426`）静默吞掉，会话以构造参数全新开始，而第一个用例结束后 `export_file()` 会**无备份覆盖**原文件；文件内部的 `session_filename` 还会反向覆盖构造路径（`session.py:431`），把后续写入重定向到任意可写路径（实测重定向写入成功）。仓库 `unit_tests/` 中没有任何针对 `import_file`/`export_file`/`session_filename`/恢复流程的测试。

---

## 1. 分析范围与方法

### 1.1 涉及的核心代码

| 职责 | 位置 |
|---|---|
| 会话参数（范围/阈值/文件/结果库） | `boofuzz/sessions/session.py:109-268`（`Session.__init__`） |
| 进度序列化 | `boofuzz/sessions/session.py:375-402`（`export_file`） |
| 进度反序列化 | `boofuzz/sessions/session.py:414-441`（`import_file`） |
| 全量 fuzz 入口与编号重置 | `boofuzz/sessions/session.py:935-966`（`fuzz`） |
| 主循环范围过滤/终点 break | `boofuzz/sessions/session.py:1051-1121`（`_main_fuzz_loop`，关键行 1073、1089） |
| 用例执行与每用例落盘 | `boofuzz/sessions/session.py:1384-1473`（`_fuzz_current_case`，`export_file` 在 1473） |
| 编号生成与自增 | `boofuzz/sessions/session.py:1150-1163`（`_generate_n_mutations_for_path`，自增在 1162） |
| 请求内 `mutant_index` | `boofuzz/sessions/session.py:1241-1266`（`_generate_mutations_for_request`，重置 1254、自增 1257） |
| 崩溃计数与阈值跳号 | `boofuzz/sessions/session.py:569-632`（`_process_failures`） |
| 结果 SQLite 写入/读取 | `boofuzz/fuzz_logger_db.py:33-231`（`FuzzLoggerDb`）、`233-289`（`FuzzLoggerDbReader`） |
| 只读会话信息（Web/`boo open`） | `boofuzz/sessions/session_info.py:6-87` |
| Web 仪表盘读取会话状态 | `boofuzz/web/app.py:26-161` |
| CLI 编号范围解析（无会话文件选项） | `boofuzz/cli.py:124-153` |
| 编号范围语义的历史说明 | `CHANGELOG.rst:306`（“`skip` argument replaced with `index_start` and `index_end`”） |

### 1.2 验证方法

编写了一个最小复现程序（分析用，放在工作区临时目录 `.analysis_scratch/`，报告完成后已清理），其中：

- `Counted(Fuzzable)`：确定性地产生恰好 N 个单字节变异（N=12 或 20），使编号↔载荷映射完全已知；
- `FakeConnection`：实现 `open/close/send/recv/info`，记录每个用例实际发出的字节，无网络；
- `AlwaysCrashMonitor(BaseMonitor)`：`post_send()` 恒返回 `False` 并给出崩溃摘要，用于驱动阈值分支；
- 所有 `Session` 均传 `web_port=None`、`fuzz_loggers=[]`、`restart_sleep_time=0`、显式 `db_filename` 与 `session_filename`，直接调用真实的 `Session.fuzz(max_depth=1)`；
- 通过实例包装 `_fuzz_current_case` 记录**真正进入执行**的 `total_mutant_index`（被范围过滤 `continue` 的用例不会进入该函数），并直接用 `sqlite3` 查询结果库。

复现程序运行退出码为 0，关键输出原样收录在第 9 节。

---

## 2. 恢复链路的实际数据流

```
用户脚本/示例
  Session(session_filename="audits/xxx.session",
          index_start=?, index_end=?,
          crash_threshold_request=?, crash_threshold_element=?,
          db_filename=?)
        │
        ▼
Session.__init__
  ├─ self._index_start = max(index_start, 1)        session.py:151   ← 显式范围（初值）
  ├─ self._index_end  = index_end                   session.py:152   ← 显式终点（不持久化）
  ├─ self._crash_threshold_node    = crash_threshold_request  :158
  ├─ self._crash_threshold_element = crash_threshold_element  :159
  ├─ self._run_id = <新 UTC 时间戳>                 :174
  ├─ self._db_filename = db_filename or
  │      boofuzz-results/run-<run_id>.db            :175-180        ← 结果库分段起点
  ├─ self._db_logger = FuzzLoggerDb(self._db_filename) :182-184
  ├─ self.crashing_primitives = {}                  :239            ← 崩溃计数（不持久化）
  └─ self.import_file()                             :243
        │  文件存在且可解压/反序列化：
        │   data = pickle.loads(zlib.decompress(open(...).read()))  :425
        │   失败仅捕获 (IOError, zlib.error, pickle.UnpicklingError) :426 → 静默 return
        ▼
  import_file 无条件覆盖：
    self._index_start          = data["total_mutant_index"]   :430  ← ★保存水位覆盖显式起点
    self.session_filename      = data["session_filename"]     :431  ← ★回写路径可被文件重定向
    self.sleep_time / restart_* / web_port / web_address       :432-436
    self._crash_threshold_node = data["crash_threshold"]      :437  ← ★旧请求阈值覆盖新参数
    self.total_num_mutations   = data["total_num_mutations"]  :438
    self.total_mutant_index    = data["total_mutant_index"]   :439  ← 随后会被 fuzz() 清零
    self.monitor_results       = data["monitor_results"]      :440
    self.is_paused             = data["is_paused"]             :441
        │
        ▼
  用户调用 session.fuzz(max_depth=1)
    self.total_mutant_index = 0                      session.py:953  ← ★恢复的游标被清零
    self.total_num_mutations = self.num_mutations(...)        :956
    self._main_fuzz_loop(self._generate_mutations_indefinitely(...))
        │
        ▼
  生成器从 root 开始重新遍历协议图，每产出一个非重复变异上下文：
    self.total_mutant_index += 1                     session.py:1162  ← 编号按重放序列重建
  主循环对每个上下文：
    if self.total_mutant_index < self._index_start: continue  :1073-1074  ← 范围过滤
    ...
    self._fuzz_current_case(ctx)                     :1085          ← 只有这里真正发包/写库
    self.num_cases_actually_fuzzed += 1              :1087
    if self._index_end is not None and
       self.total_mutant_index >= self._index_end: break           :1089-1090
        │
        ▼
  _fuzz_current_case 的 finally：
    self._process_failures(target)                   :1471  ← 崩溃计数/阈值跳号
    self._fuzz_data_logger.close_test_case()        :1472  ← 写 SQLite
    self.export_file()                              :1473  ← 重写 .session（每用例一次）
```

两个关键事实决定了所有症状：

- **会话文件里的游标是“已完成水位”，但被当作“本次起始编号（含）”使用。** 导出时 `"index_start"` 与 `"total_mutant_index"` 写的是同一个值（`session.py:387` 与 `:395`），而 `import_file` 根本不读 `data["index_start"]`，只把 `data["total_mutant_index"]` 赋给 `_index_start`（`:430`）。文件中那个名为 `index_start` 的键是一个**误导性的死字段**。
- **恢复不是 seek，而是“从头重放 + 编号过滤”。** `fuzz()` 把 `total_mutant_index` 归零（`:953`），生成器不保存也不恢复“当前在哪个请求/哪个元素/哪个组合深度”的位置；`import_file` 恢复的 `total_mutant_index`（`:439`）在 `fuzz()` 入口即被覆盖，真正起过滤作用的只有被改写后的 `_index_start`。

---

## 3. 专题一：续跑起点与显式编号范围的优先级

### 3.1 字段级覆盖关系

| 状态/参数 | 构造函数显式值 | 会话文件是否持久化 | `import_file` 后谁生效 | 优先级事实 |
|---|---|---|---|---|
| 起始编号 `_index_start` | `index_start`（默认 1，`max(...,1)`） | 以 `total_mutant_index` 形式保存最后执行编号 | **文件游标**（`session.py:430`） | 存在可读文件时，**保存进度 > 显式 `index_start`**；无文件/文件不可读时显式值生效 |
| 终止编号 `_index_end` | `index_end`（默认 None） | **不保存** | 构造参数 | 显式 `index_end` 始终生效，与文件游标无任何合并 |
| 请求阈值 `_crash_threshold_node` | `crash_threshold_request`（默认 12） | 保存为 `crash_threshold` | **文件值**（`:437`） | 旧文件阈值 > 本次构造参数（无法通过传参调整恢复后的阈值） |
| 元素阈值 `_crash_threshold_element` | `crash_threshold_element`（默认 3） | **不保存** | 构造参数 | 每次恢复都用本次传入/默认值 |
| 崩溃计数 `crashing_primitives` | `{}` | **不保存** | 空字典 | 恢复后计数从零开始 |
| 结果库路径 `_db_filename` | `db_filename` 或新 run-id 默认库 | **不保存** | 本次构造值（默认新库） | 会话文件与结果库无绑定 |
| `session_filename` 自身 | 构造参数 | 文件内部也存一份 | **文件内值**（`:431`） | 可被旧/篡改文件重定向写入路径 |
| `sleep_time`/`restart_*`/`web_*`/`is_paused`/`monitor_results`/`total_num_mutations` | 构造/默认 | 保存 | 文件值（`:432-441`） | 旧文件整体接管运行配置快照 |

### 3.2 实际执行集合的精确语义

设重放序列重建出的全局编号为 `i = 1,2,…,N`（含阈值跳号造成的合成增量），文件水位为 `S`（= 上次最后执行用例的编号；若上次发生过阈值耗尽，`S` 可能是跳号后的合成末尾），本次显式终点为 `E`。主循环的实际执行集合近似为：

```
执行 ⇔ (i ≥ S) 且 (E is None 或 i ≤ E)
```

但有两个实现细节使边界进一步失真：

1. 跳过谓词是 `i < _index_start` 且 `_index_start = S`，所以 `i = S` **不跳过**——正确的“从下一个未执行用例续跑”应当是 `_index_start = S + 1`（或谓词改为 `i <= S` 跳过）。这就是“重复最后一个变异”的直接原因。
2. 终点检查 `i >= _index_end`（`session.py:1089`）位于 `_fuzz_current_case(...)` **之后**；被 `continue` 跳过的编号在 `:1074` 就进入下一轮，**永远不会触发终点 break**。因此当 `S > E` 时，前 `S-1` 个编号全部以“跳过”方式重放（只生成上下文、不发包），编号 `S` 的边界用例被执行一次，随后才因 `S ≥ E` break——即会执行一个**落在显式区间 `[1,E]` 之外（编号大于 E）**的变异。

此外，编号过滤是 `_main_fuzz_loop` 的全局行为，并不区分入口：

- `Session.fuzz(name="请求名")` 走 `_fuzz_single_node_by_path`（`session.py:983-994`，同样先 `total_mutant_index = 0` 再进同一主循环）；
- `Session.fuzz(name="路径:元素:index")` 走 `_generate_test_case_from_named_mutations`（`session.py:959-966, 1268-1280`，只产出 1 个上下文且编号置 1）。

若会话文件来自一次全量长跑（`S` 很大），随后用户用 `name=` 定向重跑某个小请求或单个命名用例，其重建编号通常都 `< S`，会被**全部跳过**（零用例执行，且正常结束路径不调用 `export_file`，旧游标保持不变）。CLI 的 `--test-case-index`（`cli.py:32, 124-138`）本身不传入 `session_filename`（`cli.py:142-153` 的 `Session(...)` 构造没有该参数），所以 CLI 路径目前不触发恢复；问题出在脚本化用法——仓库自带示例 `examples/fuzz_trillian_jabber.py:40`、`examples/fuzz_trend_control_manager_20901.py:20`、`examples/fuzz_trend_server_protect_5168.py:68` 都固定使用 `session_filename` 且启动即 `sess.fuzz()`，其中 `examples/iso8385.py:121-130` 则在启动前 `os.remove` 会话文件来规避恢复——这正说明恢复语义缺乏统一、显式的控制面。

### 3.3 实测：四种优先级组合

最小协议：单请求 `ReqA`，含 1 个确定性元素 `cnt`，恰好 12 个变异，编号 `i` 对应载荷字母 `chr(0x41+i-1)`。

| 实验 | 首跑（写入文件） | 恢复时构造参数 | 恢复后生效 `_index_start/_index_end` | 恢复实际执行编号 | 证据 |
|---|---|---|---|---|---|
| EXP1 正常续跑 | `start=1,end=5` → 执行 `[1..5]`，载荷 `A..E`，文件 `S=5` | `start=6,end=10` | `5 / 10`（起点被文件覆盖） | **`[5,6,7,8,9,10]`**，载荷 **`E,F,G,H,I,J`** | 边界 `#5/E` 与首跑最后一个变异完全重复；`#6..#10` 为预期新变异 |
| EXP1b 显式起点更靠后 | 同上（独立文件，`S=5`） | `start=10,end=12` | `5 / 12` | **`[5,6,7,8,9,10,11,12]`** | 显式 `start=10` 被忽略，`#5..#9` 属显式范围外的前缀重放 |
| EXP1c 文件水位超过显式终点 | `start=1,end=12` → 执行 `[1..12]`，`S=12` | `start=1,end=5` | `12 / 5` | **`[12]`** | 唯一执行的 `#12` 超出显式终点 `5`；执行后立即 break |
| EXP1fix 对照（仅把恢复起点改为 `S+1`） | `end=5`，`S=5` | `start=6,end=10`，并强制 `_index_start=6` | `6 / 10` | **`[6,7,8,9,10]`** | 证明 `S+1` 单点修正即可消除重复且不丢用例 |

复现程序原始输出见第 9 节第 1–27 行。

### 3.4 推荐的优先级语义（目标设计）

当前是“**文件游标单方面覆盖显式起点、显式终点单方面保留、两者不做合并**”的隐式规则，用户无法从调用处推断实际区间。建议明确为单一合并规则，并在启动日志/返回信息中打印最终区间：

1. 会话文件代表“上次已确认完成的水位 `S`”（且应区分“已完整执行”与“阈值跳过”两种水位，见第 4 节）。
2. 显式 `index_start/index_end` 代表“本次允许执行的窗口”。推荐合并：
   - 恢复模式（文件存在且校验通过）：`effective_start = max(S + 1, explicit_index_start or 1)`；`effective_end = explicit_index_end`（若用户显式给出）；
   - 若 `effective_start > effective_end`：属于用户显式窗口与进度冲突，应**明确报错或按用户意图选择“重放窗口”**（例如提供 `resume=False`/`force_range=True` 开关），而不是静默执行边界外用例；
   - 不提供会话文件时：完全使用显式范围（现状）。
3. 或者让显式范围成为最高优先级：当调用方传入 `index_start/index_end` 时，会话文件只用于恢复阈值/崩溃状态等非编号状态，游标仅用于日志与 Web 进度。两种语义任选其一，但必须消除当前的静默覆盖。
4. CLI 若未来暴露 `--session-file`，`--test-case-index` 的解析结果应作为显式窗口参与同一合并规则。

---

## 4. 专题二：编号连续性与崩溃阈值状态

### 4.1 三套编号不要混淆

| 编号 | 定义/自增点 | 作用域 | 持久化 |
|---|---|---|---|
| `Session.total_mutant_index` | 每产出一个**非重复** `MutationContext` 自增（`session.py:1162`）；阈值耗尽时人工 `+= skipped`（`:612, :626`）；各入口 `fuzz*` 开头归零（`:953, :929, :991, :1014`） | 全局，跨请求/路径/组合深度 | 作为游标写入会话文件，但恢复后被 `fuzz()` 清零重建 |
| `Session.mutant_index` | `_generate_mutations_for_request` 中每批请求内变异自增（`:1257`），进入每个请求路径时重置为 0（`:1254`）；阈值跳号时同步 `+= skipped`（`:613, :627`） | 当前请求内的变异批次 | **不持久化**；Web 元素级进度条使用它（`web/app.py:102-103`） |
| SQLite `cases.number` | 仅在 `_fuzz_current_case → open_test_case(index=total_mutant_index)` 时写入（`session.py:1400-1407` 调用；`fuzz_logger_db.py:89-91`） | 结果库内的用例序号 | 持久化在 `.db`，但与 `.session` 无外键/无 run 关联 |

被主循环 `continue` 跳过的编号**不会**调用 `open_test_case`，因此不产生任何 DB 记录；阈值跳号合成出来的编号（如 EXP3 的 4–20）也从不对应真实用例。这意味着“编号连续”在存储层本来就允许空洞，而恢复过滤又假设重建序列与上次完全一致。

### 4.2 普通中断恢复的编号时间线（EXP1）

```
首跑进程 A：  生成 i=1..12（协议确定性）
              实际执行 1,2,3,4,5（index_end=5，执行 #5 后 break）
              每个用例 finally 都 export_file()；最后文件 S = 5
              DB-A(cases): number 1,2,3,4,5

恢复进程 B：  import: _index_start = 5（覆盖构造的 6）
              fuzz(): total = 0；生成器重新产出 i=1..12
              主循环：i=1..4 → i < 5 跳过（不发包、不写库）
                      i=5   → 不跳过 → 执行（★重复 A 的 #5，载荷 E）
                      i=6..10 → 执行（index_end=10 后 break）
              DB-B(新库): number 5,6,7,8,9,10
              会话文件更新 S = 10
```

若用户在 #5 之后、#6 之前能够优雅中断，文件水位仍是 5（#5 的导出已完成）；所以 off-by-one 不是竞态，而是确定性的边界语义错误。对照实验把恢复起点改为 `S+1=6` 后，执行序列精确为 `[6..10]`（第 9 节第 25–27 行）。

### 4.3 崩溃阈值状态：配置覆盖与计数丢失

`_process_failures` 在每个有崩溃摘要的用例后（`session.py:586-629`）：

```python
self.crashing_primitives[self.fuzz_node.mutant] = ... + 1   # 元素级计数（键为对象） :591
self.crashing_primitives[self.fuzz_node]        = ... + 1   # 请求级计数（键为对象） :592
...
if self.fuzz_node.mutant is not None
   and self.crashing_primitives[self.fuzz_node] >= self._crash_threshold_node:   # :603-606
    skipped = max(0, self.fuzz_node.get_num_mutations() - self.mutant_index)      # :607
    self._skip_current_node_after_current_test_case = True
    self.total_mutant_index += skipped ; self.mutant_index += skipped              # :612-613
elif ... self.crashing_primitives[self.fuzz_node.mutant] >= self._crash_threshold_element:  # :614-617
    skipped = max(0, self.fuzz_node.mutant.get_num_mutations() - self.mutant_index)  # :621
    self._skip_current_element_after_current_test_case = True
    self.total_mutant_index += skipped ; self.mutant_index += skipped              # :626-627
```

持久化/恢复矩阵（EXP3 实测）：

| 阈值相关状态 | 是否进会话文件 | 恢复后行为 | 实测 |
|---|---|---|---|
| 请求阈值上限 `_crash_threshold_node` | 是（键 `crash_threshold`） | 文件值覆盖构造参数 | 首跑 `crash_threshold_request=3` 写入文件；恢复时构造传 `2`，`sess._crash_threshold_node == 3` |
| 元素阈值上限 `_crash_threshold_element` | 否 | 永远用本次构造值/默认 3 | 恢复会话中该值为构造传入的 100 |
| 请求/元素崩溃计数 `crashing_primitives` | 否 | 恒为 `{}`，预算重置 | 首跑结束 `{Counted对象: 3, Request对象: 3}`；恢复后首个崩溃后 `{Counted对象: 1, Request对象: 1}` |
| 崩溃摘要映射 `monitor_results` | 是（`session.py:396, 440`） | 恢复旧键，新崩溃继续追加 | 恢复后键为 `[1,2,3]`，恢复用例 `#20` 崩溃后变为 `[1,2,3,20]`；但它**不参与**阈值判定，无法据此重建计数 |
| 当前迭代位置（请求路径/元素/深度） | 否 | 从 root 重放 | 见 4.1 |

后果：

- **阈值上限的控制权被旧文件劫持**：用户在恢复命令/脚本中调整 `crash_threshold_request` 不生效，且没有任何提示；`crash_threshold_element` 却相反地只认新参数。两个阈值的持久化策略不对称。
- **崩溃计数不连续**：一个已因连续崩溃接近/达到阈值的请求，恢复后获得完整的新一轮崩溃预算。以“每次都崩、请求阈值 12”的真实场景推演：连续跑法在全局 `#12` 耗尽该请求；若在 `#4` 后中断（计数 4 已落盘到 `monitor_results` 但计数丢失、`S=4`），恢复后 off-by-one 重放 `#4`（计数 1），之后要再累计 12 次崩溃才在重放编号约 `#15` 处触发耗尽——`#12..#15` 这些在原连续跑法中本应被阈值跳过的变异会被实际发送给目标。这正是“崩溃阈值状态互相覆盖”导致范围外变异的机制。
- `crashing_primitives` 以**活对象为键**（`self.fuzz_node` / `self.fuzz_node.mutant`），即使将来直接 pickle 该字典也会连带序列化协议对象（其中可能含生成器/运行时状态），正确做法是改为以“请求限定名 + 元素 qualified_name”等稳定标识为键并持久化计数。

### 4.4 阈值跳号与恢复边界的叠加（EXP3）

N=20 的单元素请求、请求阈值=3、监控器每次报告崩溃：

- 首跑：`#1/#2/#3` 均执行且各计一次崩溃；`#3` 后请求阈值达到，`mutant_index=3`、`fuzz_node.get_num_mutations()=20`，`skipped=17`，于是 `total_mutant_index` 由 3 跳到 **20**，置“跳过整个请求”标志；生成器在产出 `#3` 后 break，整个单请求序列结束。`export_file()` 写入 `S=20`。注意 DB 中只有 `cases.number=1,2,3`，`20` 是合成水位。
- 恢复：`_index_start=20`；重放序列编号 1..20；`i<20` 全部跳过；**`i=20`（该请求最后一个变异，即阈值耗尽时被记为“剩余跳过”的第 20 号变异）被实际执行一次**；该次崩溃使新计数为 1（阈值 3 未达），运行结束，文件仍写 `S=20`。

也就是说，阈值跳号把“已通过阈值策略消耗掉的尾部编号”编码成了水位，而 inclusive 恢复边界又把水位点本身重放，形成“重放一个本应被阈值跳过的末尾变异 + 阈值计数清零”的组合缺陷。

### 4.5 组合（combinatorial）模式下的计数语义错配（附加隐患）

默认 `Session.fuzz(max_depth=None)`（库默认；CLI 在 `--combinatorial` 默认开启时传 `max_depth=None`，见 `cli.py:119-122, 163`）会按 depth=1,2,3… 生成多变异组合（`session.py:1132-1142`），此时 `total_num_mutations=None`（`:455-457`），`total_mutant_index` 统计**所有深度的非重复上下文**；但阈值跳号公式使用的 `self.fuzz_node.get_num_mutations()` 是请求的 **depth-1 单变异数量**，`self.mutant_index` 也只在 `_generate_mutations_for_request` 中按 depth-1 批次计数并在每个请求重置。两者量纲不同，阈值触发时 `skipped = max(0, depth1总数 - depth1批次数)` 被加到全局组合编号上，跳号量可能不正确（偏小或被 `max(0,...)` 截断）。这会进一步破坏会话文件水位与重放编号的对应关系，使恢复过滤在组合模式下更难保证一致性。该问题在本次报告中按代码路径确认，未单独构造组合模式复现。

---

## 5. 专题三：结果库分段

### 5.1 两类持久化产物的职责

| 产物 | 格式 | 内容 | 生命周期/路径 |
|---|---|---|---|
| 会话文件 `session_filename`（如 `audits/*.session`） | zlib 压缩的 pickle protocol 2 **dict**（12 个键） | 游标 `total_mutant_index`、请求阈值、若干运行配置、`monitor_results` 崩溃摘要快照、`is_paused`、`total_num_mutations` | 每个用例结束覆写一次；路径由用户脚本指定；文件内还存了一份自身路径 |
| 结果库 `db_filename`（SQLite） | SQLite，表 `cases(name,number,timestamp)`、`steps(test_case_index,type,description,data,timestamp,is_truncated)`（`fuzz_logger_db.py:46-50`） | 每个**实际执行**用例的名称/编号/时间戳与全部步骤（发送/接收/检查/失败等，含 BLOB） | 显式指定则用该文件；否则每次 `Session(...)` 用新 `_run_id` 建 `./boofuzz-results/run-<UTC>.db`（`session.py:174-180`）；`boo open <db>` / `open_test_run` 只读打开它（`cli.py:169-193`、`session_info.py:13-14`） |

两者之间**没有任何关联字段**：会话文件不记录 `db_filename`、`_run_id` 或结果库路径；结果库也不记录会话文件路径或运行标识。一次“恢复”在存储层实际是两个独立决定的拼接。

### 5.2 三种结果库复用方式的实测（EXP1/EXP2）

| 恢复时 `db_filename` 用法 | 结果库行为 | 实测 |
|---|---|---|
| 不传（默认） | 新建 `boofuzz-results/run-<新时间戳>.db`；恢复用例以重放全局编号写入 | 旧库 `run1.db`：`number=[1..5]`（5 行）；新库 `run2.db`：`number=[5..10]`（6 行）。**编号切片跨库分段且在边界 `5` 重叠**；旧库中 `#5` 的完整记录与新库中重放的 `#5` 分处两个文件 |
| 传一个**新的**显式路径 | 同上，只是路径可控 | 与上相同（EXP1 即用 `run2.db`） |
| 传**同一个**旧库 | 表已存在则不重建（`fuzz_logger_db.py:41-50` 仅在文件不存在时建表），直接追加 | `cases.number = [1,2,3,4,5, 5,6,7,8,9,10]`；重复编号 `(5, 2 行)`；`steps` 中 `test_case_index=5` 有 **24 条**（两次 `#5` 各 12 条），其余编号各 12 条；`COUNT(*) FROM cases = 11` 而 `MAX(number)=10` |

代码层面没有任何防重措施：`cases.number` 无 `UNIQUE` 约束、插入是普通 `INSERT`（`fuzz_logger_db.py:90`）；类文档字符串自己也警告“Using an existing database requires more graceful exits to prevent case number duplication”（`fuzz_logger_db.py:36-37`），但恢复路径既不检查也不去重。

读取侧的歧义因此具体化：

- `FuzzLoggerDb.get_test_case_data(index)`（写库后端，`fuzz_logger_db.py:60-87`）与 `FuzzLoggerDbReader.get_test_case_data`（`244-272`）都用 `next(c.execute("SELECT * FROM cases WHERE number=?", [index]))` 取**第一条** case 行，而 steps 用 `SELECT * FROM steps WHERE test_case_index=?` 取**该编号下全部步骤**。复用同库恢复后查看 `#5`：case 元数据来自首跑（实测名称 `ReqA:[ReqA.cnt:4]`，即首跑第 5 个变异），steps 却混入恢复重放的另一组 12 条——Web 用例详情页呈现“张冠李戴”的拼接记录。
- `SessionInfo.total_mutant_index` 返回 `SELECT COUNT(*) FROM cases`（`session_info.py:50-52`），在有重复行/仅保留近 N 条通过用例等场景下不等于最大编号，也不等于真实游标；`SessionInfo` 其余进度属性多为 `None`/`0`（`session_info.py:46-86`），`boo open` 只能做历史浏览，无法表达恢复水位。
- 实时 Web 仪表盘（`boofuzz/web/app.py`）在恢复进程中使用 `app.session`（即活的 `Session`）：崩溃列表 `_crash_summary_info()` 遍历的是**从 pickle 恢复的 `session.monitor_results`**（`web/app.py:148-161`），而点击崩溃用例详情走 `app.session.test_case_data(crash_id)` → 当前进程的 `_db_logger`（`web/app.py:38`、`session.py:1543-1552`）。若恢复时用了新库，旧崩溃键（如 EXP3 的 `1,2,3`）在新库中没有对应 `cases` 行（`get_test_case_data` 返回 `None`），形成“崩溃列表来自旧会话快照、用例详情来自新结果库”的分裂视图；只有边界重叠编号（如 `5`/`20`）能取到数据，且可能取到重放记录。

### 5.3 对“结果库分段”的结论

- 结果库事实上按“每次 `Session` 构造”分段（默认 run-id），会话文件不是结果库的索引；跨恢复的完整结果需要人工把多个 `.db` 与同一个 `.session` 对应起来，而当前文件不提供这种关联。
- 同库复用看似“合并结果”，但在当前编号语义下会产生重复编号与步骤串并；不同库则产生编号重叠的切片。两种方式都不能得到连续、无歧义的结果时间线。
- 阈值跳号/范围跳过造成的编号空洞进一步使 `number` 不能被当作连续行号使用。

---

## 6. 专题四：不可信旧会话文件的兼容边界

### 6.1 格式事实与信任边界

当前 `export_file()` 写入的是：

```python
data = {  # session.py:385-398
    "session_filename": ..., "index_start": self.total_mutant_index,
    "sleep_time": ..., "restart_sleep_time": ..., "restart_interval": ...,
    "web_port": ..., "web_address": ...,
    "crash_threshold": self._crash_threshold_node,
    "total_num_mutations": ..., "total_mutant_index": ...,
    "monitor_results": {...}, "is_paused": ...,
}
fh.write(zlib.compress(pickle.dumps(data, protocol=2)))   # session.py:400-401
```

即 **zlib 压缩 + pickle protocol 2 的普通 dict**，全部值在正常写出时都是 builtin 类型（int/str/float/bool/None/dict/int-key→list[str]）。但读取侧 `pickle.loads(zlib.decompress(f.read()))`（`session.py:425`）没有任何反序列化白名单、完整性校验、版本号或 schema 校验。会话文件通常位于脚本约定的 `audits/` 目录（见三个 trend/trillian 示例），可能来自旧版本、其他机器、共享目录或被人为修改——因此它必须被视为**不可信输入**。

### 6.2 实测的故障与安全矩阵（EXP4 + 类型混淆实验）

| 用例 | 构造的文件 | 实际结果（本环境 Python 3.12） |
|---|---|---|
| 4a schema 缺键 | 合法 zlib+pickle，dict 仅含 `session_filename` | `Session(...)` 构造直接抛 **`KeyError: 'total_mutant_index'`**（`session.py:430` 下标访问未受保护），恢复流程中止 |
| 4b 损坏字节 | 非 zlib 的随机字节 | `zlib.error` 被 `except` 捕获，`import_file` 静默返回；构造参数 `index_start=3` 保留，会话可全新开始；随后调用 `export_file()`，**原损坏文件被合法新内容覆盖**，无备份、无日志 |
| 4c 旧版本/外部类引用 | zlib 包裹 pickle 字节码 `cno_such_legacy_module_xyz\nOldSessionState\n.`（GLOBAL 引用不存在模块） | 抛 **`ModuleNotFoundError: No module named 'no_such_legacy_module_xyz'`**，不在捕获元组内，构造失败。若旧版 Sulley/boofuzz 曾 pickle 整个 `Session` 对象或已迁移类路径，恢复即可能以 `ImportError/AttributeError` 崩溃，而非降级为新跑 |
| 4d 恶意 pickle | 自定义类 `__reduce__` 返回 `(builtins.exec, ("写标记文件…",))` | `pickle.loads` 期间**任意代码执行**：scratch 中标记文件被写入 `MARKER-WRITTEN-BY-PICKLE`；随后因反序列化结果为 `None` 在 `data["total_mutant_index"]` 处抛 `TypeError`。代码执行发生在任何 schema 检查之前 |
| 4e 路径重定向 | dict 内 `session_filename` 指向 `…/redirected_writes/hijacked.session`（目录已存在） | `import_file` 执行 `self.session_filename = data["session_filename"]`（`:431`），后续 `export_file()` 把 pickle 内容写到**被文件指定的任意路径**（实测写入成功）；若目标父目录不存在，`open(..., "wb+")` 抛 `FileNotFoundError`（`export_file` 不创建父目录，与 `__init__` 中对 db 路径调用 `mkdir_safe` 不同，`:176`） |
| 类型混淆 | `total_mutant_index`/`_index_start`/`crash_threshold` 为字符串 `"5"`/`"12"` | 导入“成功”且无校验；`fuzz()` 把 `total_mutant_index` 归零后，主循环 `0 < "5"` 抛 **`TypeError: '<' not supported between instances of 'int' and 'str'`**；若发生崩溃，阈值比较 `int >= "12"` 同样抛 `TypeError`。异常被 `_main_fuzz_loop` 的 `except Exception` 捕获后会尝试再次 `export_file()` 并 re-raise（`:1116-1119`） |
| 附加：`is_paused=True` | 篡改文件置 `is_paused` 为真 | 恢复后首个执行用例进入 `_pause_if_pause_flag_is_set()` 的无限等待（`session.py:494-505, 1395`）；若未启用 Web（`web_port=None` 或无浏览器切换），进程将永久挂起且无提示 |

### 6.3 当前“兼容边界”的准确描述

代码事实上的兼容边界非常窄：**仅支持“当前版本 `export_file()` 刚写出的、未损坏、键齐全、类型正确、且 pickle 中不引用任何非 builtin 可还原对象的会话文件”，并且信任其内容与路径。** 具体而言：

- 异常降级边界只有三类：`IOError`（文件打不开）、`zlib.error`（解压失败）、`pickle.UnpicklingError`（pickle 流本身损坏）。解压成功但内容是“结构不对的 dict / 缺键 / 错类型 / 引用缺失类 / 恶意 reduce”均不在边界内，会以 `KeyError/TypeError/ModuleNotFoundError/AttributeError` 或任意代码执行的形式突破。
- 没有**版本字段**：12 个键的 schema 演进无法区分新旧文件；`CHANGELOG.rst:33` 记录的 “Split sessions.py into multiple files” 等重构会改变任何被 pickle 引用的类路径（虽然当前 dict 格式不引用类，但历史文件/第三方文件未必如此）。
- 静默吞错 + 立即覆写意味着“损坏的旧文件”在第一次落盘后永久丢失，用户得不到“未恢复”的反馈；`import_file` 甚至没有 `logging` 调用。
- 安全边界不存在：pickle 是反序列化即执行的格式，配合 zlib 压缩还可掩盖内容特征；在 CI/共享工作区/处理他人提供的 `.session` 文件时风险明确。

### 6.4 建议的兼容与安全边界

1. **停止用 pickle 存储状态**：改为 JSON（或 SQLite 状态表）承载游标、阈值、计数、配置与 `monitor_results`，并加 `schema_version`、协议定义指纹（请求名/元素限定名/变异数量的哈希）、可选 HMAC/校验和。JSON 天然消除代码执行。
2. 若短期保留 pickle：使用受限 `Unpickler` 重写 `find_class`，只允许 `builtins` 与白名单类型；对解压后大小设上限（防 zip-bomb）；读取全程捕获 `Exception` 并区分“不可恢复”与“格式过旧”。
3. **显式校验与降级**：校验必需键、类型与取值范围（游标为非负 int、阈值为正 int）；校验失败时记录 warning、把原文件复制为 `<name>.corrupt-<timestamp>` 备份，再以构造参数全新启动；不要在未备份时让 `export_file` 覆写。
4. **固定路径信任**：`import_file` 不应让文件内的 `session_filename` 反向覆盖本次构造的路径（或对其做规范化与目录约束）；`export_file` 写入前确保父目录存在（复用 `helpers.mkdir_safe`）。
5. **版本兼容策略**：读取时按 `schema_version` 做迁移；对无法识别的旧版本给出明确错误（“会话文件由旧版本/不同协议生成，请用原版本恢复或显式指定 `index_start` 重跑”），而不是抛栈或静默。
6. 文档与 CLI 提示：在文档中明确 `.session` 是**不可信的内部断点文件**、不保证跨协议定义/跨版本兼容，并提示与 `.db` 结果库的配套关系。

---

## 7. 根因链：两类症状如何从同一套代码产生

```
                        ┌─────────────────────────────────────────────┐
                        │ 会话文件 = 每用例后覆写的“最后执行水位 S”     │
                        │ （含阈值跳号的合成末尾；无版本/校验；pickle） │
                        └───────────────┬─────────────────────────────┘
                                        │ import_file() 无条件覆盖
                    ┌───────────────────┼──────────────────────┐
                    ▼                   ▼                      ▼
        _index_start = S        _crash_threshold_node = 旧值   session_filename = 文件内值
        （而非 S+1）            （覆盖新参数）                  （路径可重定向）
                    │                   │
                    ▼                   ▼
        fuzz() 把 total=0，      crashing_primitives={}、
        从 root 重放全部编号      element 阈值不恢复
                    │                   │
                    ▼                   ▼
        主循环 i < S 才跳过      阈值计数预算重置；跳号水位 S
        ⇒ i=S 被重放（重复最后   ⇒ 阈值耗尽的尾部变异在恢复边界
          一个变异，载荷级可证）    被重放且保护失效（范围外变异）
                    │
        index_end 仍是本次显式 E（不持久化、不合并）
                    │
        ┌───────────┴────────────┐
        ▼                        ▼
  S < 显式 start：            S > 显式 end：
  重放 S..start-1 的前缀      i=S 执行后才检查 E →
  （显式范围外变异）           执行超出 E 的边界用例
                    │
                    ▼
        编号与结果库脱节：
        新 DB 默认新 run-id（分段 + 边界重叠）；
        同 DB 复用无唯一约束（number 重复、steps 串并、COUNT 失真）；
        Web 崩溃快照(pickle) 与用例详情(当前 DB) 分裂
```

---

## 8. 修复建议（按优先级）

**P0 — 消除编号边界错误与静默覆盖（直接对应用户报告的症状）**

1. 修正续跑起点语义：`import_file` 中改为 `self._index_start = data["total_mutant_index"] + 1`（`session.py:430`），或把主循环过滤改为“`i <= self._index_start` 跳过”并统一 1-based 闭区间约定；同步修正 EXP3 类阈值跳号水位（见 P1-2）。已用对照实验验证 `S+1` 后恢复序列精确为 `[6..10]`。
2. 实现显式范围与恢复水位的单一合并规则（建议 `effective_start = max(S+1, explicit_start)`，`effective_end = explicit_end`；冲突时显式报错或提供重放开关），并在 `fuzz()`/`_main_fuzz_loop` 启动时日志打印最终区间与来源（文件/参数/默认）。不要让 `import_file` 静默覆盖构造参数而不留痕。
3. 为恢复流程新增单元测试 `unit_tests/test_session_resume.py`（当前覆盖为零）：首跑 `end=k` 后同文件恢复的执行编号序列应为 `k+1…`；显式 `[a,b]` 与水位的四种大小关系；`name=` 定向入口在有水位文件时的行为；阈值跳号后的恢复序列。

**P0 — 会话文件安全与健壮性**

4. 按 6.4 将 pickle 替换为带版本/schema 校验的 JSON 或 SQLite 状态；过渡期加白名单 `Unpickler`、解压上限、宽异常捕获、坏文件备份与显式告警；禁止文件内路径反向覆盖 `session_filename`；`export_file` 保证父目录存在。

**P1 — 阈值与状态连续性**

5. 持久化阈值运行态：以稳定标识（请求名/限定名）为键保存 `crashing_primitives` 计数、`_crash_threshold_element`、以及触发过耗尽的元素/请求状态；恢复后重建计数器。明确两个阈值参数的优先级（建议“用户显式传入优先；未传才采用文件值”，需要用哨兵区分默认值与显式传参）。
6. 修正阈值跳号的量纲：跳过量应基于与 `total_mutant_index` 同一编号空间计算（组合模式下需按当前 depth/迭代器位置核算，或在组合模式下禁用这种粗粒度跳号、改为让生成器自身 `stop_mutations()` 自然收敛——元素级分支已经使用 `stop_mutations()` 机制，`session.py:1263-1266`，可统一到该机制）。
7. 恢复时校验协议指纹（图结构、各请求 `get_num_mutations()`、关键元素限定名）；不一致则拒绝按旧游标恢复并提示重新开始，避免编号错位静默执行不同变异。

**P1 — 结果库连续性与关联**

8. 会话文件记录 `db_filename` 与 `run_id`；恢复时默认复用同一结果库（或要求显式指定），使 `.session` 与 `.db` 成对。
9. 给 `cases.number` 加唯一约束（或对恢复边界做查重/`INSERT ... ON CONFLICT`），写入前按编号去重；修正 `FuzzLoggerDb(Reader).get_test_case_data` 在重复编号下的语义（按 run_id/时间戳或 case 行 id 关联 steps）；`SessionInfo.total_mutant_index` 改用 `MAX(number)` 或独立维护计数。
10. 统一 Web 数据源：实时仪表盘的崩溃列表与用例详情应来自同一个结果库/同一份恢复状态，避免 pickle `monitor_results` 与新 DB 分裂。

**P2 — 可寻址恢复与文档**

11. 让生成器支持从保存的（路径、请求内元素、组合 depth、批次）位置直接 seek，替代“全量重放 + 编号过滤”，既消除重放开销也消除对确定性的隐式依赖。
12. 在 `docs/user/` 增加“断点续跑 / session 文件 / 编号范围 / 结果库”说明，写明优先级规则、文件不可信警告、`.session` 与 `.db` 的配套关系；评估在 `boofuzz` CLI 暴露 `--session-file` 并让 `--test-case-index` 参与统一区间合并。

---

## 9. 复现验证记录（关键原始输出）

环境：Python 3.12.3，仓库代码直接以 `sys.path` 导入（`boofuzz.__file__` 指向本仓库 `boofuzz/__init__.py`），依赖 flask/click/tornado/pytest 均可用；复现脚本与产物位于工作区 `.analysis_scratch/`（分析结束后已删除，仅保留本报告）。脚本使用确定性 `Counted`（N=12/20）、`FakeConnection`、`AlwaysCrashMonitor`，不触网。

```text
boofuzz loaded from: /srv/fb2/mei8085/0754-boofuzz-10-6d391557/boofuzz/__init__.py

================ EXP1: basic resume, explicit 6-10, NEW db ================
run1 executed indices: [1, 2, 3, 4, 5]
run1 sent payloads: ['A', 'B', 'C', 'D', 'E']
run1 session file: {'index_start': 5, 'total_mutant_index': 5, 'total_num_mutations': 12, 'crash_threshold': 12}
run1 _index_start/_index_end: 1 5
run2 after import: ctor start=6 -> effective _index_start = 5 | _index_end = 10
run2 executed indices: [5, 6, 7, 8, 9, 10]
run2 sent payloads: ['E', 'F', 'G', 'H', 'I', 'J']
run2 session file total_mutant_index: 10
run1.db case numbers: [1, 2, 3, 4, 5] rows: 5
run2.db case numbers: [5, 6, 7, 8, 9, 10] rows: 6

================ EXP1b: explicit [10,12] vs saved 5 ================
resume ctor index_start=10,index_end=12 -> effective _index_start = 5 _index_end = 12
resume executed indices: [5, 6, 7, 8, 9, 10, 11, 12]  (explicit range was 10..12)

================ EXP1c: saved ahead of explicit end [1,5] ================
run1c executed: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]  saved total: 12
resume ctor range 1..5 -> effective _index_start = 12 _index_end = 5
resume executed indices: [12]  (explicit end was 5)

================ EXP1fix: proposed +1 resume start ================
saved total: 5 -> forced _index_start = 6
fixed resume executed indices: [6, 7, 8, 9, 10]  (expected 6..10, no duplicate)

================ EXP2: resume reuses SAME sqlite db ================
executed run2: [5, 6, 7, 8, 9, 10]
same.db case numbers: [1, 2, 3, 4, 5, 5, 6, 7, 8, 9, 10]
duplicate case numbers (number, rows): [(5, 2)]
steps per test_case_index: {1: 12, 2: 12, 3: 12, 4: 12, 5: 24, 6: 12, 7: 12, 8: 12, 9: 12, 10: 12}
SessionInfo.total_mutant_index would be COUNT(cases) = 11  while MAX(number) = 10
reader.get_test_case_data(5) -> name: ReqA:[ReqA.cnt:4] | #steps returned: 24

================ EXP3: crash threshold state vs session file ================
run1 executed indices: [1, 2, 3] (node threshold=3, n=20 -> jump)
run1 monitor calls: 3
session file keys: ['crash_threshold', 'index_start', 'is_paused', 'monitor_results',
                    'restart_interval', 'restart_sleep_time', 'session_filename',
                    'sleep_time', 'total_mutant_index', 'total_num_mutations',
                    'web_address', 'web_port']
session file crash_threshold: 3  total_mutant_index: 20  total_num_mutations: 20
crashing_primitives persisted? False | element threshold persisted? False
| index_end persisted? False | db_filename persisted? False
in-memory crashing_primitives after run1: {"<Counted cnt b'X'>": 3, '<Request ReqA>': 3}
run2 ctor passed crash_threshold_request=2 -> effective node threshold after import: 3
run2 effective element threshold (ctor only): 100
run2 executed indices: [20]
run2 monitor calls: 1
run2 in-memory crashing_primitives: {"<Counted cnt b'X'>": 1, '<Request ReqA>': 1}
run2 monitor_results restored keys: [1, 2, 3, 20]

================ EXP4: untrusted / legacy session files ================
4a missing-key file -> KeyError : 'total_mutant_index'
4b corrupt file -> Session constructed; effective _index_start: 3 (constructor value 3 kept)
4b after export_file(): old garbage overwritten; new file keys: [12 keys ...]
4c missing-class file -> ModuleNotFoundError : No module named 'no_such_legacy_module_xyz'
4d evil-pickle Session ctor -> TypeError : 'NoneType' object is not subscriptable
4d code-exec marker exists: True | content: MARKER-WRITTEN-BY-PICKLE
4e after import, session_filename redirected to: .../exp4/redirected_writes/hijacked.session
4e export wrote to redirected path exists: True | original redir still exists: True

# 类型混淆补充实验（独立进程）：
constructed; _index_start = '5' total = '5' thr = '12'
main-loop skip comparison -> TypeError: '<' not supported between instances of 'int' and 'str'
```

另：现有 `unit_tests/test_session_failure_handling.py` 在本环境通过（`1 passed`）；全仓 `unit_tests/` 中检索不到 `session_filename`/`import_file`/`export_file`/恢复相关用例，恢复路径无自动化测试护栏。

---

## 10. 关键代码位置索引

- `boofuzz/sessions/session.py:151-152` — 显式 `index_start/index_end` 初值
- `boofuzz/sessions/session.py:158-159` — 两个崩溃阈值参数
- `boofuzz/sessions/session.py:174-184` — 新 `run_id` 与默认结果库路径、DB logger 构造
- `boofuzz/sessions/session.py:228-239` — 三套编号与 `crashing_primitives` 状态初始化
- `boofuzz/sessions/session.py:243` — 构造末尾调用 `import_file()`
- `boofuzz/sessions/session.py:385-402` — `export_file()` 字段表与 zlib+pickle 写入
- `boofuzz/sessions/session.py:414-441` — `import_file()` 读取、异常捕获与无条件覆盖
- `boofuzz/sessions/session.py:589-629` — 崩溃计数、阈值判定与跳号
- `boofuzz/sessions/session.py:953-957` — `fuzz()` 重置全局游标
- `boofuzz/sessions/session.py:1072-1090` — 主循环范围跳过与终点 break
- `boofuzz/sessions/session.py:1162` — 全局编号生成自增
- `boofuzz/sessions/session.py:1254-1266` — 请求内 `mutant_index` 与跳过标志消费
- `boofuzz/sessions/session.py:1400-1407, 1470-1473` — 用例开案（写 DB 编号）与 finally 落盘
- `boofuzz/fuzz_logger_db.py:36-50` — 复用 DB 的警告与建表（无唯一约束）
- `boofuzz/fuzz_logger_db.py:60-91, 200-225` — case/step 写入与提交
- `boofuzz/fuzz_logger_db.py:244-288` — Reader 按 number 取 case、按 index 取 steps、failure_map
- `boofuzz/sessions/session_info.py:50-52` — `total_mutant_index = COUNT(*)`
- `boofuzz/web/app.py:33-39, 148-161` — Web 崩溃列表（session 内存快照）与用例详情（当前 DB）
- `boofuzz/cli.py:124-153` — CLI 范围解析与 Session 构造（无 `session_filename`）
- `examples/fuzz_trillian_jabber.py:40`、`examples/fuzz_trend_control_manager_20901.py:20`、`examples/fuzz_trend_server_protect_5168.py:68`、`examples/iso8385.py:121-130` — 会话文件的实际使用方式（后者每次删除文件）

---

## 附：一句话回答任务要求的四个明确问题

1. **续跑起点与显式范围的优先级**：当前代码中，可读会话文件的保存游标 `total_mutant_index` 无条件覆盖构造参数 `index_start`（`session.py:430`），显式 `index_end` 因不持久化而继续生效，二者不做合并；且保存值是“最后执行编号”却被当作含起点过滤（`< S` 跳过），导致 `S` 被重放一次。正确语义应为 `S+1` 与显式起点取 max、与显式终点做冲突校验（详见 3.4）。
2. **编号与阈值连续性**：全局编号在恢复时从 1 重新生成、靠过滤对齐，依赖协议确定性；`mutant_index` 每请求重置；阈值计数 `crashing_primitives` 与元素阈值不持久化，请求阈值却被旧文件覆盖，造成阈值预算重置与跳号边界重放（第 4 节）。
3. **结果库分段**：`.session`（pickle 进度/崩溃快照）与 `.db`（SQLite 全量结果）无关联标识；默认每次恢复生成新 run-id 新库形成重叠编号切片，复用同库则因无唯一约束产生重复 number 与步骤串并，Web/`SessionInfo` 读取语义随之失真（第 5 节）。
4. **不可信旧会话文件的兼容边界**：当前只支持“本版本刚写出、键齐全、类型正确、可 pickle 反序列化的可信 dict”；pickle 可执行任意代码，缺键/缺类/错类型会突破仅含三种异常的捕获而中断构造，损坏文件被静默忽略并在首次落盘时被覆盖，文件内路径可重定向写入（第 6 节，含实测证据）。
