# cglight-core

cglight App 用的内核，基于 [hiddify-core](https://github.com/hiddify/hiddify-core) `3a05fb9`，
子模块 hiddify-sing-box `3a1c923`、ray2sing `c0c298d`。

## 相对上游的改动

| 编号 | 改动 | 位置 |
|---|---|---|
| C3 | 配置加密存储：App 通过设置字段 `cglight-config-key`、`Mobile.SetConfigKey` 或桌面导出函数 `setConfigKey` 交给内核一个 32 字节密钥（base64），只放在内存里。有密钥时内核写的配置文件、`data/current-config.json` 和重启用的上次启动请求都加密（`cgenc1:` 前缀，XChaCha20-Poly1305），读取时在内存解密；没有前缀的明文照常读取 | `v2/cgsecure`、`v2/config/parser.go`、`v2/config/debug.go`、`v2/hcore/start.go`、`v2/hcore/buildconfighelper.go` |
| C2 | `disable-mixed-inbound`：VPN 模式下不开本地 mixed / dns-in 端口；分享到局域网和系统代理模式不受影响 | `v2/config/builder.go` |
| 构建 | `make apple` 产出 `CglightCore.xcframework`（iOS、模拟器、macOS 切片）和 zip | `Makefile` |

## 发布

推送 `v` 开头的标签（例如 `v4.1.0-cglight.1`），`.github/workflows/release.yml` 编译
Android、Windows、macOS、Apple xcframework 并发布到同名 Release。产物名字和上游一致。

## 跟上游

```
git remote add upstream https://github.com/hiddify/hiddify-core.git
git fetch upstream <commit>
git merge upstream/<commit>   # 冲突一般只在上表列出的文件
```
