现有架构仅保留一个主python脚本，通过`--add`参数来将带有模板的clash基础配置封装进exe可执行文件



├── clash_convert_gui.py

├── clash_rules.yaml

├── build.bat



开发时直接按标准 YAML 语法编辑 `clash_rules.yaml`；打包时，PyInstaller 会将该 YAML 作为资源放入单文件 EXE。

## 下载更新后的文件

- [主程序 clash_convert_gui.py](https://jp-prod.asyncgw.teams.microsoft.com/v1/objects/0-ea-d12-c6e360300376ca0f9f84f27e4e7ac7ef/views/original/clash_convert_gui.py)
- [自动打包脚本 build.bat](https://jp-prod.asyncgw.teams.microsoft.com/v1/objects/0-ea-d9-9c76153fb04c988f4aea9e817fc6664c/views/original/build.bat)
- `clash_rules.yaml` 继续使用你现有的原始文件，无需修改格式。

------

## 新方案的工作方式

### 开发和维护阶段

目录保持为：

ClashConverter/

├── clash_convert_gui.py

├── clash_rules.yaml

└── build.bat

现在可以正常编辑：

```yaml

rule-providers:
  google:
​    type: http
​    behavior: domain
​    format: mrs
​    path: ./rules/google.mrs
​    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google.mrs
​    interval: 86400
​    proxy: Proxy
```


不再需要处理这些麻烦：

- Python 引号；
- `\n` 换行符；
- 三引号冲突；
- 字符串转义；
- `template_builtin.py`；
- YAML 与 Python 字符串同步。

### 普通 Python 运行

主程序会从脚本所在目录读取：`clash_rules.yaml`



### PyInstaller 单文件运行

PyInstaller 启动单文件 EXE 时，会把打包资源释放到临时目录。程序通过：`sys._MEIPASS`查找打包进去的：`clash_rules.yaml`

因此，发布最终 EXE 时仍然只需要：`ClashConverter.exe` 不需要另外分发 YAML。

------

## GUI 功能保持不变

GUI 仍支持：

● 使用内置 `clash_rules.yaml`

○ 使用自定义 YAML

“内置”在这里表示：

> 使用打包时通过 `--add-data` 嵌入 EXE 的 `clash_rules.yaml`。

用户也可以在运行时选择自己的：`.yaml` 配置模板，不影响内置模板。

------

# 打包方法

把三个文件放在同一目录：

ClashConverter/

├── clash_convert_gui.py

├── clash_rules.yaml

└── build.bat

``

双击：`build.bat` 脚本将执行：

```bat
python -m PyInstaller ^

  --onefile ^

  --windowed ^

  --clean ^

  --noconfirm ^

  --name ClashConverter ^

  --add-data "clash_rules.yaml;." ^

  clash_convert_gui.py
```


Windows 下 `--add-data` 参数使用分号：源文件;EXE内部目标目录

打包完成后生成：

dist/

└── ClashConverter.exe



------

## 手动打包命令

也可以在项目目录中运行：


```powershell
python -m pip install --upgrade pyinstaller PyYAML
```


然后：


```powershell
python -m PyInstaller --onefile --windowed --clean --noconfirm --name ClashConverter --add-data "clash_rules.yaml;." clash_convert_gui.py
```
参数解析：
> - `-m` 是 Python 的“运行模块”参数,使用`-m PyInstaller` 就是指定使用PyInstaller来作为执行命令程序，也就是启用其打包功能。
> - `--onefile` 指的是生成单个exe文件，将所有的运行库等依赖都打包成一个exe文件
> - `--windowed`  表示按 GUI 程序打包，不显示命令行控制台窗口,运行打包好的软件时只会看到图形界面，不会同时出现黑色 CMD 窗口
> - `--clean` 表示打包前清理 PyInstaller 的临时缓存和构建缓存
> - `--add-data` ` "clash_rules.yaml;."`  为软件导入模板文件
>- `--name` 后跟软件的名字


------

## 如何验证 YAML 确实打包进 EXE

打包完成后：

1. 将 `dist\ClashConverter.exe` 复制到一个空目录；
2. 不要复制 `clash_rules.yaml`；
3. 运行 EXE；
4. 选择“使用内置 clash_rules.yaml”；
5. 粘贴节点并生成配置。

如果能够正常生成，说明 YAML 已嵌入 EXE。

------

## 以后更新内置模板

以后只需要：

1. 正常编辑 `clash_rules.yaml`；
2. 保存；
3. 再次运行 `build.bat`；
4. 新 EXE 就会包含新模板。

不需要改动：`clash_convert_gui.py` 也不再需要维护：`template_builtin.py`

我还执行了以下检查：

- Python 语法编译通过；
- 原始 YAML 加载成功；
- `proxies:` 顶层字段存在；
- 最后一条规则为 `MATCH,Proxy`；
- 普通 Python 环境下的资源路径读取正常。