# VoCat 飞牛 NAS 研究版

**需要手动拨打电话，请使用 [双向通话版安装和验收指南](DUPLEX.md)。** 双向版沿用 VoCat 90c50843 的原生 IMS 主叫和接听，网页入口在设备详情中。下表列出两版的区别。

| 版本 | 源码准备命令 | 本机端口 | 语音功能 |
|---|---|---|---|
| [双向通话](DUPLEX.md) | sh duplex.sh prepare | 17576 | PC/SC 网页手动外呼、接听、挂断 |
| 接听版 | sh prepare.sh ./source | 17575 | 手动接听、录音、来电历史与来电策略 |

两版分别使用独立镜像和数据库。请勿混用数据卷或让两个进程占用同一读卡器。

接听版的 [vocat-hd.patch](vocat-hd.patch) 直接修改 [VoCat 2d0633bc](https://github.com/MengMengCode/VoCat/tree/2d0633bcaf1fc141148fbc714e8ceb38ef61e214) 的 Go 媒体层、SIP 对话和 React 来电页面。生成的程序是 VoCat，单独使用自己的数据库。无需安装本仓库的 vowifid，也不要把现有网关的 SQLite 文件挂进新容器。

完整 [上游许可](LICENSE) 和 [声明](NOTICE) 随补丁保留。请先核对许可第 2、4、5、8、10 和 11 节。公开条款将编译、部署与运行限定在美国境内的授权研究测试中，每次获准安装最多评估 14 天，测试结束或期限到达时须停用并移除。额外书面授权以其中的地点、期限和用途为准。只接入有权用于测试的卡与设备。两版均保留各自上游的授权、设备和测试限制。接听版继续禁用外呼。

## 接听版的源码准备

在新的目录中进行。需要 Git、Python 3、PyYAML、Docker 和 Compose v2。以下命令不启动服务。

~~~sh
git clone --depth 1 -b codex/vocat-pcsc-hd https://github.com/sfdio/vowifi-gw.git vocat-lab
cd vocat-lab/vocat-pcsc
sh prepare.sh ./source
python3 verify.py
docker compose config --quiet
~~~

准备脚本会校验固定版本、上游许可和数据目录，再用 git apply 写入全新的 source 目录。遇到已有目录会退出。可以在 source 内运行 git diff --cached 查看全部变更。单独下载补丁时，仍须保留第三方声明并按 prepare.sh 生成数据和许可文件。

## 当前验证范围

[GitHub 构建日志](https://github.com/sfdio/vowifi-gw/actions/runs/50930198793) 记录了 amd64 镜像构建、前端打包、模拟本地通话、PC/SC 及服务端测试。此处没有连接到实体读卡器或运营商。验证结果不代表运营商会接受注册或协商高清通话。临时镜像完成验证后已移除，未发布到镜像仓库。

## 在飞牛 NAS 上安装接听版

1. 先备份正在使用的网关数据库、配置和 TLS 材料，确认可以恢复。旧服务在构建期间可以继续运行。不要让两个服务同时占用同一读卡器。
2. 在飞牛的 Debian 宿主机确认 pcscd 提供 /run/pcscd/pcscd.comm，且系统支持 /dev/net/tun。容器挂载宿主机的 PC/SC 目录，使用独立的网络命名空间和数据卷，不直接接管整台主机的 USB 总线。
3. 使用下方命令检查设备并构建。构建会执行前端类型检查、AMR-WB 往返、SIP 重协商、PC/SC 和服务端测试。它不会自动登录运营商。
4. 在原服务上释放选定的测试卡。先用一张卡验收，再将第二张卡添加到另一个明确指定的读卡器。确认每张卡匹配自己的来电和音频。

~~~sh
sh check-nas.sh && docker compose build vocat
~~~

首次创建管理员时在 Bash 交互终端中输入新密码。密码通过标准输入提交，不要写入仓库。以下启动步骤仅用于符合上游许可的测试环境。

~~~bash
read -rsp 'Admin password ' VOCAT_BOOTSTRAP_PASSWORD
printf '\n'
printf '%s\n' "$VOCAT_BOOTSTRAP_PASSWORD" | docker compose run --rm -T vocat bootstrap-admin
unset VOCAT_BOOTSTRAP_PASSWORD
docker compose up -d --no-build vocat
docker compose ps
~~~

宿主机映射为 127.0.0.1 的 17575 端口。手机通过已有的可信 HTTPS 反向代理访问，代理需转发 WebSocket。不要直接公开管理端口。此配置不会改写现有局域网、Tailscale 或证书配置。如果 NAS 内核限制网络能力、读卡器不可见或授权检查不通过，保留旧服务并查看错误原因。

## 验收与回退

- 浏览器打开语音检测页面。手动接听测试需将对应卡的处理策略设为允许手动接听，避免自动拒接或自动录音。出现来电后点接听，再点连接音频并允许麦克风。
- 编码显示 AMR-WB 时表示这一段 IMS 媒体协商为宽带。浏览器的 16 kHz 音频设置本身不能证明运营商全程采用高清通话。仅支持 G.711 的来电仍使用 PCMA 或 PCMU。手动接听尚未实现 AMR-NB 或 EVS。
- 验证保持、恢复、重复 re-INVITE、没有 SDP 的 re-INVITE + ACK 和拒绝不兼容提议后继续通话。暂时不要将模拟测试结果视为实卡验收。
- 来电页面可查看两张卡。一页只允许一个麦克风连接。设备切换、挂断、页面关闭或状态查询失败会清理对应音频资源。自动录音沿用上游策略。
- 可用环境变量 VOCAT_AMRWB=0 或 VOCAT_NEKOKO=0 分别关闭高清协商和运营商补充匹配。变更后在没有通话时重新创建容器。
- 停用候选服务用 docker compose --profile egress down，再恢复原网关。先保存需要保留且有权保留的数据。评估结束按许可移除测试安装。本目录不提供自动续期或解除限制。

## 数据和代理边界

运营商数据与 NekokoLPA2 的 mobilecore 提交 ef0673a5 一致，包含 676 个配置文件和 853 个选择器文件。本次转换生成 819 条规则，覆盖 299 个不同的配置标识，另有 1105 个条目未映射。转换程序只接受能保持原匹配条件的规则，处理 PLMN 专属覆盖、GID 前缀、严格 ICCID 前缀和精确 SPN，跳过无法表达的条件。保留 VoCat 已选定的 ePDG，仅补充缺失的地址，并在对端许可的模式集合内参考 AMR-WB 偏好。不导入账户、用户标识替换、鉴权或加密策略。

可选组件使用独立 [sing-box 1.14.10](https://github.com/SagerNet/sing-box/releases/tag/v1.14.10)，仅在启用 egress 配置时启动。参考 mdd-sim-gateway 的外部程序方式，未复制其源码。示例里的两条线路都是直连测试，不会自动改变现有流量。可按授权的实验网络配置独立出口。不得用于规避运营商、地区或许可限制。

~~~sh
mkdir -p private
cp -n egress/example.json private/sing-box.json
docker compose --profile egress build sing-box
docker compose --profile egress up -d --no-build
~~~

在 VoCat 原有的代理页面按卡选择本地 SOCKS5，端口分别为 19081、19082，地址均为 127.0.0.1。两者只绑定容器内回环地址，外网无法直接连接。私有配置要确保容器中的非特权用户可读，切勿上传节点信息。若只使用直连，省略这一步。

参考 [gsm-sip-bridge 的 AMR 系统依赖](https://github.com/selvakn/gsm-sip-bridge/blob/main/amr-sys/build.rs)，这里使用 VisualOn 编码和 OpenCORE 解码。补丁新增的修改说明见生成目录的 MODIFICATIONS 和 LICENSES。第三方项目各自保留原许可。
