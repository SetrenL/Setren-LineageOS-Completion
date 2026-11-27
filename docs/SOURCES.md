# 源码来源与归属

## UniversalAuth

- 上游项目：[null-dev/UniversalAuth](https://github.com/null-dev/UniversalAuth)。
- 本项目基于原 `Aba114514/UniversalAuth` 的 `android-16-material3-chinese` 分支整合。
- 集成前提交：`c18428516704399ee72f911ba34b5f5cea069c43`，历史保留于本仓库，可查看[集成前快照](https://github.com/Aba114514/Setren-LineageOS-Completion/tree/c18428516704399ee72f911ba34b5f5cea069c43)。
- 许可证：Apache-2.0，原作者与项目归属见根目录 `LICENSE.md` 和 `NOTICE`。

## RecentsLock

- 原项目：`Aba114514/RecentsLock`，现已整合至本项目。
- 来源提交：`1a078729853028be90479fb403d2176585923b55`。
- 锁定实现保留于 [Hook.java](../app/src/main/java/com/setren/recentslock/Hook.java)，未改变原有行为。
- 许可证：MIT，完整声明见 [RecentsLock-MIT.txt](../licenses/RecentsLock-MIT.txt)。

## 集成说明

原 UniversalAuth 和 RecentsLock 仓库由本项目取代。内部保留原有识别和启动器 Hook 包名，安装包使用独立应用 ID 与认证广播名称。

UniversalAuth 的 Hook 位于 `app/src/main/java/ax/nd/universalauth/xposed`，不再构建单独的旧 Xposed APK。许可证同时保留在源码与 APK 的 assets 中。

头像位于 `app/src/main/res/drawable-nodpi/setren_avatar.jpg`，由项目作者提供；不从代码许可证推定该图片的再分发授权。

## Keybox 参考项目与外部交互

### 参考设计（独立 Java 重写，保留 MIT 声明）

- [Alan-qwq/TrickyStoreHelper](https://github.com/Alan-qwq/TrickyStoreHelper)（MIT，完整声明见 [TrickyStoreHelper-MIT.txt](../licenses/TrickyStoreHelper-MIT.txt)）：参考其多源拉取解码流程与更新备份思路，代码以纯 Java 独立重写。
- [eltavine/Duck-ToolBox](https://github.com/eltavine/Duck-ToolBox)（MIT，完整声明见 [Duck-ToolBox-MIT.txt](../licenses/Duck-ToolBox-MIT.txt)）：参考其本地自签 EC/RSA Keybox 证书链思路，代码以纯 Java 独立重写。

### 运行时外部数据源（仅由用户设备在线拉取，本仓库与 APK 不包含其源码或密钥数据）

- [Yurii0307/yurikey](https://github.com/Yurii0307/yurikey)（GPL-3.0）：仅引用其公开 raw URL 供运行时下载，不含任何 GPL 代码或派生作品。
- [KOWX712/Tricky-Addon-Update-Target-List](https://github.com/KOWX712/Tricky-Addon-Update-Target-List)（Apache-2.0）：仅引用其公开 raw URL。
- [MeowDump/MeowDump](https://github.com/MeowDump/MeowDump)（未声明许可证）：仅引用其公开 raw URL。

### 运行时外部交互目标（仅在用户已安装对应模块时通过标准文件路径交互，不包含或再分发其代码与资源）

- [5ec1cff/TrickyStore](https://github.com/5ec1cff/TrickyStore)（未声明许可证）：读写 `/data/adb/tricky_store/keybox.xml`。
- [qwq233/OhMyKeymint](https://github.com/qwq233/OhMyKeymint)（General License Agreement v4）：探测 `/data/adb/omk/config.toml`、写入 `/data/misc/keystore/omk/keybox.xml` 并通过 `/data/adb/omk/restart.keymint` 触发热重载。
