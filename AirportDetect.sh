#!/usr/bin/env bash

# ----------------- 配置区域 -----------------
# 匹配的目标进程关键字正则（不区分大小写）
PATTERN="xrayr|v2bx|v2node|soga|heka|board-node|arinode|oxrift"

# IPv6 筛选开关 (true 为开启，false 为禁用)
ENABLE_IPV6=false

# 文件路径配置
ORIGIN_FILE="/etc/opengfw.rule.yaml.origin"
TARGET_FILE="/etc/opengfw.rule.yaml"
# --------------------------------------------

# 预先获取运行中容器的所有 eth* 网卡的 IPv4 和 IPv6 映射 (精确过滤 fe80:: 链路本地地址)
# 格式为: 容器名<TAB>协议类型(4或6)<TAB>IP地址
declare -A CONTAINER_ETH_IPS_V4
declare -A CONTAINER_ETH_IPS_V6

while IFS=$'\t' read -r c_name ip_type ip_addr; do
    [[ -z "$c_name" || -z "$ip_addr" ]] && continue
    if [[ "$ip_type" == "4" ]]; then
        CONTAINER_ETH_IPS_V4["$c_name"]+="$ip_addr "
    elif [[ "$ip_type" == "6" ]]; then
        CONTAINER_ETH_IPS_V6["$c_name"]+="$ip_addr "
    fi
done < <(
    if command -v jq >/dev/null 2>&1; then
        incus list status=running --format json | jq -r '
            .[] | .name as $name |
            .state.network // {} | to_entries[] |
            select(.key | test("^eth[0-9]*")) |
            .value.addresses[] |
            select(.scope == "global" or (.family == "inet")) |
            if .family == "inet" then
                "\($name)\t4\t\(.address)"
            elif .family == "inet6" and (.address | startswith("fe80") | not) then
                "\($name)\t6\t\(.address)"
            else empty end
        '
    elif command -v python3 >/dev/null 2>&1; then
        incus list status=running --format json | python3 -c '
import sys, json, re
try:
    data = json.load(sys.stdin)
    for c in data:
        name = c.get("name", "")
        networks = c.get("state", {}).get("network", {}) or {}
        for iface, if_info in networks.items():
            if not re.match(r"^eth\d*", iface):
                continue
            for addr in if_info.get("addresses", []):
                ip = addr.get("address", "")
                family = addr.get("family", "")
                scope = addr.get("scope", "")
                if family == "inet":
                    print(f"{name}\t4\t{ip}")
                elif family == "inet6":
                    if scope != "link" and not ip.lower().startswith("fe80"):
                        print(f"{name}\t6\t{ip}")
except Exception:
    pass
'
    else
        # 兼容备用方案：通过 incus exec / ip 命令或 csv 粗略解析
        incus list status=running -c n,4,6 --format csv | while IFS=',' read -r name ip4_col ip6_col; do
            name=$(echo "$name" | tr -d ' "')
            # 提取匹配 eth 的 IPv4
            for item in $ip4_col; do
                if [[ "$item" =~ ([0-9]{1,3}\.){3}[0-9]{1,3} ]] && [[ "$item" =~ \(eth[0-9]*\) ]]; then
                    clean_ip=$(echo "$item" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}')
                    [[ -n "$clean_ip" ]] && echo -e "${name}\t4\t${clean_ip}"
                fi
            done
            # 提取匹配 eth 的 IPv6
            for item in $ip6_col; do
                if [[ "$item" =~ \(eth[0-9]*\) ]] && [[ ! "$item" =~ fe80: ]]; then
                    clean_ip=$(echo "$item" | grep -oE '([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}')
                    [[ -n "$clean_ip" ]] && echo -e "${name}\t6\t${clean_ip}"
                fi
            done
        done
    fi
)

# 用于记录已匹配的唯一 IP 集合 (IPv4 + IPv6)
declare -A ALL_MATCHED_IPS

while read -r pid cmd; do
    # 忽略当前脚本自身
    [[ "$pid" -eq $$ ]] && continue

    # 获取可执行文件名用于判断过滤
    proc_name=$(basename "$(awk '{print $1}' "/proc/$pid/cmdline" 2>/dev/null | tr '\0' ' ')" 2>/dev/null)
    [[ -z "$proc_name" ]] && proc_name=$(awk '{print $1}' <<< "$cmd")

    # 转小写判断，过滤 supervise-daemon
    proc_name_lower="${proc_name,,}"
    cmd_lower="${cmd,,}"
    if [[ "$proc_name_lower" == *"supervise-daemon"* || "$cmd_lower" == *"supervise-daemon"* ]]; then
        continue
    fi

    # 从 cgroup 中提取容器名
    cgroup_path=$(cat "/proc/$pid/cgroup" 2>/dev/null)
    container_name=""
    if [[ "$cgroup_path" =~ lxc\.payload\.([^/]+) ]]; then
        container_name="${BASH_REMATCH[1]}"
    elif [[ "$cgroup_path" =~ incus[_-]([^/]+) ]]; then
        container_name="${BASH_REMATCH[1]}"
    elif [[ "$cgroup_path" =~ /incus/([^/]+) ]]; then
        container_name="${BASH_REMATCH[1]}"
    fi

    # 提取有效 IP 并汇总至集合 (遍历该容器所有 eth* 绑定的 IP)
    if [[ -n "$container_name" ]]; then
        # 读取绑定的所有 IPv4
        for ip in ${CONTAINER_ETH_IPS_V4[$container_name]}; do
            [[ -n "$ip" ]] && ALL_MATCHED_IPS["$ip"]=1
        done

        # 根据开关读取绑定的所有 IPv6
        if [[ "$ENABLE_IPV6" == true ]]; then
            for ip in ${CONTAINER_ETH_IPS_V6[$container_name]}; do
                [[ -n "$ip" ]] && ALL_MATCHED_IPS["$ip"]=1
            done
        fi
    fi
done < <(pgrep -i -f -a "$PATTERN")

# 检查原始文件是否存在
if [[ ! -f "$ORIGIN_FILE" ]]; then
    echo "错误: 原始文件 $ORIGIN_FILE 不存在！" >&2
    exit 1
fi

# 创建临时工作文件
new_target_tmp=$(mktemp)
trap 'rm -f "$new_target_tmp"' EXIT

# 分支判断：未匹配到 IP 时直接恢复为 ORIGIN_FILE，匹配到则插入到规则顶部
if [[ ${#ALL_MATCHED_IPS[@]} -eq 0 ]]; then
    echo "提示: 未匹配到任何目标容器的 eth* IP，正在将配置恢复为原始文件 $ORIGIN_FILE 内容。"
    cp -f "$ORIGIN_FILE" "$new_target_tmp"
else
    echo "=== 已匹配到的 eth* IP (IPv4 + IPv6) ==="
    formatted=()
    for ip in "${!ALL_MATCHED_IPS[@]}"; do
        echo "  $ip"
        formatted+=("\"$ip\"")
    done

    # 拼接 OpenGFW 标准数组格式: ["ip1", "ip2"]
    joined=$(printf ", %s" "${formatted[@]}")
    formatted_ips="[${joined:2}]"

    # 先写入顶部规则，再拼接原始文件内容
    cat <<EOF > "$new_target_tmp"
- name: '允许指定容器国内SSH'
  action: allow
  expr: geoip(ip.src, "cn") && port.dst == 22 && ip.dst in $formatted_ips	

- name: '屏蔽指定容器国内直连'
  action: block
  expr: geoip(ip.src, "cn") && ip.dst in $formatted_ips

EOF
    cat "$ORIGIN_FILE" >> "$new_target_tmp"

    echo "插入规则 (replaceIP): $formatted_ips"
fi

# 使用 cmp 对比当前配置文件与新生成的配置
if [[ -f "$TARGET_FILE" ]] && cmp -s "$new_target_tmp" "$TARGET_FILE"; then
    echo "提示: 规则文件未发生变动，无需更新与重启服务。"
else
    mv -f "$new_target_tmp" "$TARGET_FILE"
    echo "=== 配置已更新至 $TARGET_FILE，正在重启服务 ==="
    rc-service OpenGFW restart
fi