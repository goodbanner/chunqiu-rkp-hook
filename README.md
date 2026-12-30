# 春秋 Native Check 4.7.1 RKP 读取入口与 hook 方案

本目录只包含源码、构建配置和分析记录。没有下载 NDK、APK、源码、工具链、Frida 或其他二进制，也没有执行本地编译、设备写入、应用重启、LSPosed 操作或模块安装。

## 定位结论

### 已确认的 Java 入口

前期 DEX 静态结果已经把唯一的 `X509Extension.getExtensionValue` 调用收敛到：

```text
smali/j50.smali:88
Lj50;->b(Ljava/security/cert/X509Certificate;Llw3;)V
```

证书生成和调用链为：

```text
lw3.smali:240  CertificateFactory.getInstance(...)
lw3.smali:260  CertificateFactory.generateCertificate(InputStream)
lw3.smali:269  Lj50;->b(X509Certificate;Llw3;)V
smali/j50.smali:88  X509Extension.getExtensionValue(String)
lw3.smali:487  X509Certificate.getEncoded() -> j50.format()
```

`j50.b` 的 OID 和分隔符由 `Lcom/fd/nh;->oo(J)` 动态解码；该函数首先加载 `longzevmcq`，再调用 `Lcom/ydkav/ad;->bx(J)`。因此 DEX 中不能用明文字符串搜索替代运行时定位。

### 已确认的 native/Conscrypt 路径

Android Conscrypt 的实际实现路径是：

```text
X509Certificate.getExtensionValue(String)
  -> OpenSSLX509Certificate.getExtensionValue(String)
  -> NativeCrypto.X509_get_ext_oid(...)
  -> NativeCrypto_X509_get_ext_oid(...)
  -> X509Type_get_ext_oid(...)
  -> ASN1ToByteArray<ASN1_OCTET_STRING>(..., i2d_ASN1_OCTET_STRING)
```

这条路径与已有 `rkpvb` 日志完全吻合：春秋进程命中 `i2d_ASN1_OCTET_STRING`，但命中对象是 `len=22`、头部 `04 14` 的普通 DER OCTET STRING，`no vb_state edit`。这说明断点已经落在 Conscrypt 的扩展值序列化出口，但当时没有看到 RKP provisioning CBOR 载荷；不能把该次命中误判成 RKP CBOR 入口。

RKP provisioning information extension 的公开 OID 是 `1.3.6.1.4.1.11129.2.1.30`，外层由 X.509 OCTET STRING 包住，内部是 CBOR map。公开 schema 至少包含：key `1` 为 `certs_issued`，key `4` 为认证实体，key `8` 为 `vb_state`；设备/服务扩展字段可以继续存在。设备前期观测到的负值为 `certs_issued=32`、`build_metadata=NOT_APPROVED`、`verified_boot_state=orange`。

### 地址结论

当前没有连接设备，也没有拿到该次运行的 `/proc/<pid>/maps`、`libcrypto.so` Build ID 和符号偏移，因此不能诚实地给出一个固定的 `libcrypto.so+RVA`。这里不硬编码地址，改为 hook 已注册 JNI native method `NativeCrypto.X509_get_ext_oid`：

- 老 Conscrypt 签名：`(JLjava/lang/String;)[B`。
- 新 Conscrypt 签名：`(JLjava/lang/Object;Ljava/lang/String;)[B`。
- 类名同时覆盖 `com/android/org/conscrypt/NativeCrypto` 和 `org/conscrypt/NativeCrypto`。

该入口拿到 OID 和 `X509Type_get_ext_oid` 已生成的 DER OCTET STRING，因而比对 `i2d_ASN1_OCTET_STRING` 更有上下文，也不依赖 Android 17 当前 `libcrypto.so` 的地址布局。

## 实现方案

实现为独立的 target-only Zygisk 模块，不修改现有 `rkpvb` LKM，也不修改系统证书、系统属性或 `/data` 文件。

1. `preAppSpecialize` 只匹配 `com.chunqiunativecheck`，然后通过 Zygisk `hookJniNativeMethods` 替换 Conscrypt 的 `X509_get_ext_oid`。
2. 非目标 app 不安装任何 hook，并在 `postAppSpecialize` 调用 `api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY)`。
3. `system_server` 在 `postServerSpecialize` 同样调用 `DLCLOSE_MODULE_LIBRARY`。
4. 目标 app 保持模块库常驻，因为 JNI hook 仍然指向模块代码；不会在目标进程调用 `DLCLOSE_MODULE_LIBRARY`。
5. 返回值只在 OID 等于 `.30`、外层确实是 DER OCTET STRING、内部确实是 CBOR map 且含有 RKP 形状时重写；其他扩展原样返回。
6. 重写只影响 app 从 `getExtensionValue` 收到的副本，不改 `X509` 对象本身，不改 `getEncoded()`，不伪造签名，也不改变其他 app 的 Conscrypt 行为。

当前重写规则是最小化的：

| 字段 | 当前值 | 返回给春秋的值 | 目的 |
| --- | --- | --- | --- |
| top-level key `1` | 大于 `8` | `8` | 限制 `certs_issued` 异常信号；不改变已经不高的值 |
| top-level key `8` | `orange` | `green` | 对应 `verified_boot_state` |
| top-level key `5` 内 map 的 key `1` 或 `3` | `NOT_APPROVED` | `APPROVED` | 对应设备观测到的 `build_metadata`/审批状态负值 |

CBOR 解析器拒绝 indefinite-length item，限制递归深度和扩展大小，不使用 STL、Frida、inline patch 或固定 native 地址。DER 长度会随 CBOR 重写重新编码。

### 能解决和不能解决的问题

这条 hook 能影响春秋**本地通过 Conscrypt 读取扩展值后的判断**，因此直接覆盖前期观测到的三类输入：签发计数、`NOT_APPROVED` 和 `orange`。如果春秋只通过 `getExtensionValue` 进行判断，两条 UI 异常应当同时消失。

它不能改变：

- 证书的真实签名和 `getEncoded()` 返回值；
- 服务器端 Play Integrity/RKP 判定；
- `liblongzevmcq.so` 若绕过 Conscrypt、自行从文件或 keystore 读取并解析证书的路径；
- 春秋以后改成对原始证书重新验证签名并比较扩展值的路径。

如果实机验证显示 JNI hook 没有命中而 UI 仍报错，下一步才考虑对目标进程中实际映射的 `libcrypto.so` 做只读确认，再决定是否增加仅用于确认调用路径的 PLT probe。当前不把 generic `i2d_ASN1_OCTET_STRING` 作为修改点，因为该函数没有 OID 上下文，会和现有 `rkpvb` 断点产生不必要的全局副作用。

## 文件

- `module/jni/rkp_hook.cpp`：Zygisk 生命周期、双 JNI 签名 hook、DER/CBOR 解析和最小重写。
- `module/jni/zygisk.hpp`：工程内最小 Zygisk API v5 头文件，不依赖外部下载。
- `module/jni/Android.mk`：NDK build 共享库配置。
- `module/jni/Application.mk`：只构建 `arm64-v8a` 和 `armeabi-v7a`。
- `module/module.prop`：模块元数据。
- `.github/workflows/build.yml`：仅 `workflow_dispatch`，在 GitHub runner 上构建并打包未签名 zip。

工作流没有 APK 签名步骤，也不生成 APK；输出是未签名的 KernelSU/Magisk 模块 zip。

## 待用户确认

以下动作本轮没有执行，需主会话先取得明确确认：

1. GitHub Actions 下载并运行 `actions/checkout@v4`、`android-actions/setup-android@v3`。
2. GitHub runner 下载并安装 NDK `27.2.12479018`（NDK r27c）；本机不下载、不安装。
3. 手动触发 `.github/workflows/build.yml` 并上传未签名构建产物。
4. 将未签名 zip 传到设备并安装/启用 Zygisk 模块；这是设备侧写操作，本轮未做。
5. 由主会话在用户许可后做只读验证；不使用 `force-stop`、重启、`/data/local/tmp` 脚本或 LSPosed 写操作。

## 回退与验证

### 回退

由主会话在获得许可后通过 KernelSU/模块管理器停用或卸载 `chunqiu_rkp_hook`，再按设备管理器要求重启。模块不写系统文件，不改 `rkpvb`，因此回退目标只有本模块；回退时不删除本工作目录文件，除非另行列出并获确认。

### 验证

1. 安装前保持现有 `rkpvb` 配置不变，记录当前春秋 UI 和只读 `dmesg` 状态。
2. 启用模块后由用户正常打开春秋，不由主会话发送 `force-stop` 或重启命令。
3. 只读查询目标 PID 的 `/proc/<pid>/maps`，确认 Conscrypt APEX 和目标进程库映射存在；不要写 `/data/local/tmp`。
4. 重新执行春秋自身检测，记录两条异常是否消失；同时确认其他 app 不受影响。
5. 若结果不符合预期，先停用模块并保留只读日志，再根据是否命中 `.30` 的 JNI hook 决定是否做第二阶段 PLT probe。
