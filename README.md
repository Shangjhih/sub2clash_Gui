该项目是[sub2clash](https://github.com/Shangjhih/sub2clash)的GUI版本，代码实现略有差异，GUI版本源代码参见此项目。


---

**`clash_rules.yaml` 是yaml配置模板，你可以自行修改模板的配置内容，比如全局配置和TUN设置以及规则，默认配置足以应对各种网络场景，不知道怎么修改配置的可以直接使用。**

---

# 支持的代理协议

## 功能特性

✅ 支持多协议解析

✅ 支持多种传输层

✅ 自动识别 TLS / Reality

✅ 自动处理节点重名

✅ 保留原 YAML 配置结构

✅ 保留 Rule Provider

✅ 保留 Proxy Group

✅ 保留 DNS配置

✅ 保留 TUN 配置

✅ 生成标准 Mihomo Proxy 配置

## 支持的通信协议组合

| vless + tcp + tls | vless + tcp + reality | vless + ws + tls |
| ------------------- | ----------------------- | ------------------ |
| vless + ws + reality | vless + h2 + tls | vless + h2 + reality |
| vless + grpc + tls | vless + grpc + reality | vless + xhttp + tls |
| vless + xhttp + reality | vmess + tcp + tls | vmess + ws + tls |
| anytls + tls | vmess + xhttp + tls    | trojan + xhttp |
| trojan + ws | hysteria2 + tls        | tuic + tls |

---


# 页面截图

![](/resource/image/picture001.png)

# 手动打包命令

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
> - `--name` 后跟软件的名字

