# PotatoEpicAutoAdapter

[![Potato Epic Status](https://alwayswin.bsk10ww.cyou/pechangelog/badge.svg)](https://alwayswin.bsk10ww.cyou/pechangelog)

动态调用所需 JS 的土豆史诗（PotatoEpic）HTTP 签名与 SHA-256 自动适配工具，采用 **GNU LGPL-3.0-or-later** 开源协议。

## 核心原理

每次土豆史诗版本更新，前端混淆器都会重新打乱 `mods/xzguns/bundle.js` 中签名相关函数的运算符顺序与辅助表（例如 `t.xxx` / `e.xxx`）。传统的静态 AST 形状白名单会在每次构建更新后失效。

**PotatoEpicAutoAdapter** 采用「**AST 最小依赖切片 + 隔离 VM 沙箱动态执行 + 密码学向量自校验**」方案：

1. **静态解析入口版本与完整性**：解析 `index.html` 中的 `self.POTATO_VER`，校验源文件（`index.html`、`mods/xzguns/bundle.js`、`js/account.js` / `pack*.js`）的 SHA-256 摘要。
2. **最小依赖切片（AST Slicing）**：通过 Acorn 定位 `self.__opsg`（及兼容旧版的 `pmSign`），只抽取签名所必需的不可变辅助表属性、`POTATO_VER` 绑定、`buildKey` 表达式、`sha256`、`bytesOf` 与 `pmSign` 声明（通常仅 ~4–5 KB，不执行 `bundle.js` 中任何业务或副作用代码）。
3. **沙箱动态执行（Isolated `node:vm`）**：在无网络、无文件系统、禁用动态代码生成且带严格超时的 `vm.Context` 中运行切片代码。
4. **动态调用并校验 SHA-256 与 HTTP 签名**：
   - 直接调用游戏 JS 内的 `sha256(bytes)` 跑完 10 组 FIPS 180-4 与块边界测试向量，与 `node:crypto` 逐字节核对；
   - 直接调用游戏 JS 内的 `bytesOf(str)` 校验 UTF-16 低 8 位编码；
   - 直接调用 `pmSign(msg)` 与 `self.__opsg.sign(pathname, tokenTail)`，与 `HMAC-SHA-256` 逐字节核对；
   - 一旦检测到算法常数、编码或辅助表被篡改，立即拒绝导出。

因此，无论上游如何重新混淆运算符或辅助表名称，只要签名协议仍是 `HMAC-SHA-256 + lowBytes`，本工具均可**零人工维护自动适配新版本**。

## 安装与运行

需要 **Node.js >= 20**。

```bash
npm install
npm test
```

### CLI 用法

**1. 直接在线适配指定版本（仅拉取 3 个必需文件，无需全量下载快照）：**

```bash
node bin/cli.mjs --version 57267118414848-v146847 --sign-path /api/account/me --pt 1234abcd
```

**2. 适配本地快照目录并生成 `http-signing.json` 与 `http-signing.mjs`：**

```bash
node bin/cli.mjs --snapshot /path/to/snapshots/57267118414848-v146847 --write
```

**3. 动态调用游戏内 JS 计算 SHA-256 并导出切片供审计：**

```bash
node bin/cli.mjs --version 57267118414848-v146847 --hash-text "hello potatoepic" --export-slice ./slice-audit.js
```

### JavaScript API

```js
import { adaptRemoteVersion, adaptSnapshot, writeSigningArtifacts } from 'potatoepic-auto-adapter';

// 在线自动适配
const remote = await adaptRemoteVersion('57267118414848-v146847');
console.log(remote.metadata.buildVersion, remote.metadata.buildKey);
console.log(await remote.dynamic.invoke.signHttp('/api/account/me', '1234abcd'));
console.log(remote.dynamic.invoke.sha256Hex('hello'));

// 本地快照适配并写入 sidecar 文件
const local = await adaptSnapshot('./snapshots/57267118414848-v146847');
writeSigningArtifacts('./snapshots/57267118414848-v146847', local);
```

## 开源协议

本项目基于 **GNU Lesser General Public License v3.0 or later (LGPL-3.0-or-later)** 发布，详见 [LICENSE](LICENSE) 与 [COPYING](COPYING)。
