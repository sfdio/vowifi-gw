# 在飞牛 NAS 上使用 VoCat 双向通话版

进入「设备」，选中 USB PC/SC 读卡器。页面显示「IMS 已注册」后，填入电话号码，点「拨打」，核对卡名和号码后确认。对方接通后点「连接音频」，允许麦克风。结束时点「挂断」。关闭音频只会释放麦克风，切换页面也不会替你挂断电话。

本版本使用 [VoCat 90c50843](https://github.com/MengMengCode/VoCat/tree/90c508432acc45e45a580f4ee7cae89b7e624ec7) 原有的 IMS 拨号和接听。它与 2d0633bc 接听版分别构建，保留各自的授权检查。双向版引入 2d0633bc 的前端依赖更新、数据连接修复和 AMR 解析器，未移植接听版的自动录音、转写和来电历史页面。请勿将新版数据库挂到早期版本。

使用前请阅读 [许可](LICENSE) 和 [声明](NOTICE)。公开条款将编译、部署和运行限定在美国境内的授权研究测试中，每次获准安装的评估期最多 14 天，测试结束或到期须停用并移除。有额外书面授权时按其范围执行。只使用有权测试的 SIM、设备及对端，实际呼叫可能产生费用。本项目不适合紧急呼叫。

## 1. 独立准备

需要 Git、Python 3、PyYAML、Docker Compose v2。飞牛宿主机应有可用的 pcscd 套接字和 TUN 设备。下列命令只下载、生成、校验源码并检查环境，不发送拨号请求，不会启动服务。

~~~sh
git clone --depth 1 -b codex/vocat-pcsc-hd https://github.com/sfdio/vowifi-gw.git vocat-lab
cd vocat-lab/vocat-pcsc
sh duplex.sh prepare
sh duplex.sh check
~~~

已有同分支最新代码时从项目的 vocat-pcsc 目录执行最后两条。准备脚本遇到现有 duplex-source 目录会停止，保留原目录与本地改动。检查项中有 CHECK 时先处理对应问题。不要用单独的 docker compose up 启动双向版，它默认指向接听版。

## 2. 构建与首次运行

先备份原网关配置和数据。满足许可测试条件后在 Bash 终端执行。构建使用本机架构，自动运行前端、编解码、IMS 和 PC/SC 测试。无需拉取第三方成品镜像。

~~~bash
sh duplex.sh check && sh duplex.sh build vocat
~~~

构建成功后释放选定的测试卡。首次初始化管理员时从终端输入密码，不要将它写进配置或提交到仓库。已初始化的双向版不需要重复创建账号。

~~~bash
read -rsp 'Admin password ' VOCAT_BOOTSTRAP_PASSWORD
printf '\n'
printf '%s\n' "$VOCAT_BOOTSTRAP_PASSWORD" | sh duplex.sh run --rm -T vocat bootstrap-admin
unset VOCAT_BOOTSTRAP_PASSWORD
~~~

确认初始化成功后再启动。双向版使用单独的 Compose 项目 vocat-pcsc-duplex 和数据卷，宿主机映射为 127.0.0.1 的 17576 端口。手机请通过可信 HTTPS 反向代理访问，确保代理支持 WebSocket。不要将端口直接开放到公网。

~~~sh
sh duplex.sh up -d --no-build vocat
sh duplex.sh ps
~~~

可选的 sing-box 与接听版共用出口配置格式。需要时先按 [出口说明](README.md#数据和代理边界) 准备 private/sing-box.json，使用下面的命令。示例的两条线路默认直连。

~~~sh
sh duplex.sh --profile egress build sing-box
sh duplex.sh --profile egress up -d --no-build
~~~

## 3. 单卡验收

- 先用一张测试卡。只有网页手动确认可以发起拨号，自动任务、Telegram 及只持有 API 令牌的请求无法使用此入口。IMS 未注册时不会转到蜂窝 AT 拨号。
- 核对设备名称和号码。支持 2 到 15 位数字，可用 + 开头。先取消确认，验证不会呼叫。随后向受控测试号码拨号，验证振铃、接通、双向语音及挂断。结果不明时先查看当前通话，避免重复收费。
- 让对端执行保持和恢复，观察语音是否正确恢复。AMR-WB · HD 表示本段 IMS 媒体已协商宽带。对端只提供 PCMA 或 PCMU 时使用 G.711。没有兼容编码时会显示呼叫失败。
- 再用另一张测试卡独立验收来电和外呼。每条线有未结束的通话时不能重复外呼。同一页面一次只使用一个麦克风。
- [构建记录](https://github.com/sfdio/vowifi-gw/actions/workflows/vocat-source.yml) 中看 VoCat duplex NAS 的镜像和浏览器测试步骤。测试使用内存模拟信令、本机音频回环及模拟网页接口，没有替代真实的卡、运营商和双向音频验收。

## 4. 退出和回退

先在网页挂断，再停止双向版。该命令保留独立数据卷，不会删除原服务的数据。确认读卡器已释放后恢复原服务与原有反向代理配置，并按许可处理评估安装。

~~~sh
sh duplex.sh --profile egress down
~~~
