# Chrome 多开

Ghost Proxifier 原生 Windows x64 插件。每个实例对应一个 Ghost Target，由宿主保存别名和上游节点，并用 Chrome 的 `--user-data-dir` 参数启动。插件会阻止多个自有 Target 配置同一个数据目录。

## 使用

1. 在支持 v1 Target API 的 Ghost Proxifier 1.2.2 或更高版本中，可在插件中心直接安装，或打开开发者模式选择「从本地安装」导入 `com.ghostproxifier.chrome-launcher-1.0.2.gpkg`。从 1.0.0 或 1.0.1 升级时，在插件商店点击「升级」即可。原有实例仍由 Ghost 保存，沿用原来的别名、节点和数据目录，无需重新创建或迁移。
2. 启用插件，授予 Target 管理、上游管理和代理出网权限，并勾选该插件可以使用的上游节点。
3. 打开「Chrome 多开」，点击「新建实例」。插件在 Program Files、Program Files (x86) 和 LocalAppData 下检查常见安装路径。找到 `chrome.exe` 时会自动填入，可以手动修改。填写 Target 别名和独立数据目录，选择上游节点或直连，然后保存。
4. 点击卡片上的「启动」打开一个实例，或点击「启动全部」依次启动尚未运行的实例。若 Ghost 提示审批，请分别确认。页面会显示提交数量和失败原因。
5. 列表会在页面可见时自动同步，也可以点击「刷新」。停止前请先保存浏览器中的工作，点击「停止」并确认后，Ghost 会结束该实例的进程。停止后可以编辑目录、别名或节点。

数据目录填写 Windows 本地绝对路径，例如 `D:\Chrome Profiles\Work`。应为每个实例使用专用目录，避免 Chrome 将启动请求交给已经占用该目录的会话。配置保存在 Ghost 的 Target 列表，Chrome 自行管理用户数据目录。

## 构建本地安装包

在仓库根目录用 Visual Studio 2022 C++ 工具和项目打包脚本执行以下命令。可执行程序使用静态 C++ 运行库。

```powershell
cmake -S . -B build/chrome-launcher -G "Visual Studio 17 2022" -A x64
cmake --build build/chrome-launcher --config Release
cmake --install build/chrome-launcher --config Release --prefix build/chrome-launcher/stage
python tools/plugin/gpkg.py pack --src build/chrome-launcher/stage --out build/chrome-launcher/dist --min-app-version 1.2.2
```

打包后的 `.gpkg` 在 `build/chrome-launcher/dist`。C++ 进程负责目录校验、Ghost API 调用和宿主握手，嵌入式面板通过当前进程的回环地址访问它。


## 升级兼容测试

在已安装 Chrome 的 Windows 机器上准备 Python、Playwright 和 cryptography。将 v1.0.0 和 v1.0.2 Release 中的安装包、发布描述和签名分别放入 `build/old-release/` 与 `build/dist-1.0.2/`，运行 `python tests/upgrade.py`。

测试会验签并用两个版本的插件连接本地模拟宿主，检查旧实例展示、刷新无写入、重复目录拦截、编辑、新建、批量启动、停止确认以及回退后的读取。测试不会操作真实 Ghost 中的实例。
